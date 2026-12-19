//! Active and passive TCP connection state, demultiplexing and segment
//! handling for [`NetStack`](super::NetStack).
//!
//! This module owns the per-port connection table, the receive window
//! advertised from the free receive-queue space and the handshake/ACK/FIN/RST
//! logic. Passive opens are kept by [`TcpListener`] (see `server.rs`); each
//! accepted connection receives a distinct ephemeral handle while sharing the
//! listening port on the wire. There is no retransmission queue, RTT
//! estimation or window scaling; out-of-order segments are acknowledged
//! (asking the peer to retransmit) but not reassembled.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::cmp;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use crate::addr::{Ipv4Addr, MacAddr};
use crate::ipv4::{IPPROTO_TCP, IPV4_MIN_HEADER_LEN};
use crate::netdev::NetDevice;
use crate::tcp::{
    TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN, TcpConnection, TcpEvent,
    TcpHeader, TcpState,
};

use super::{EPHEMERAL_PORT_END, EPHEMERAL_PORT_START, NetStack};

mod segment;
mod server;

pub use segment::tcp_checksum;
pub(super) use server::TcpListener;
pub use server::{TCP_DEFAULT_BACKLOG, TCP_MAX_BACKLOG, TcpAccepted};

use segment::{build_tcp_segment, seq_after, seq_before, tcp_checksum_valid, tcp_mss_option};

/// Maximum payload bytes queued per TCP connection.
pub const TCP_RX_QUEUE_BYTES: usize = 64 * 1024;
/// Maximum advertised TCP receive window (no window scaling is negotiated).
///
/// The actual window advertised in each segment is the free space left in
/// the receive queue, clamped to this value, so a slow reader applies
/// backpressure instead of silently dropping in-order bytes.
pub const TCP_WINDOW: u16 = 65_535;
/// First initial sequence number handed to active opens.
pub const TCP_INITIAL_SEQ: u32 = 0x1234_5678;
/// Receive MSS assumed when the peer sends no MSS option.
pub const TCP_DEFAULT_MSS: u16 = 536;
/// Hard cap for one outgoing TCP payload on an Ethernet-sized MTU.
pub const TCP_MAX_MSS: u16 = 1460;

/// Increment applied to the initial sequence number of each new connection.
const TCP_SEQ_STEP: u32 = 0x0001_0001;

/// Bounded in-order receive buffer for one TCP connection.
#[derive(Debug, Default)]
struct TcpReceiveQueue {
    data: VecDeque<u8>,
}

impl TcpReceiveQueue {
    /// Enqueue as many bytes as fit and return how many were accepted.
    fn push(&mut self, bytes: &[u8]) -> usize {
        let free = TCP_RX_QUEUE_BYTES.saturating_sub(self.data.len());
        let take = cmp::min(free, bytes.len());
        self.data.extend(bytes[..take].iter().copied());
        take
    }

    /// Free bytes available for in-order data.
    fn free(&self) -> usize {
        TCP_RX_QUEUE_BYTES.saturating_sub(self.data.len())
    }

    /// Receive window to advertise, bounded by the TCP window field.
    fn advertised_window(&self) -> u16 {
        cmp::min(self.free(), usize::from(TCP_WINDOW)) as u16
    }

    fn pop_into(&mut self, buf: &mut [u8]) -> Option<usize> {
        if self.data.is_empty() {
            return None;
        }
        let len = cmp::min(buf.len(), self.data.len());
        for (slot, byte) in buf[..len].iter_mut().zip(self.data.drain(..len)) {
            *slot = byte;
        }
        Some(len)
    }

    fn peek_into(&self, buf: &mut [u8]) -> Option<usize> {
        if self.data.is_empty() {
            return None;
        }
        let len = cmp::min(buf.len(), self.data.len());
        for (slot, byte) in buf[..len].iter_mut().zip(self.data.iter().take(len)) {
            *slot = *byte;
        }
        Some(len)
    }

    fn is_readable(&self) -> bool {
        !self.data.is_empty()
    }
}

/// Per-local-port TCP connection state.
#[derive(Debug)]
pub(super) struct TcpConnectionState {
    /// Wire-side local port (the listener port for accepted connections).
    local_port: u16,
    remote: Option<(Ipv4Addr, u16)>,
    state: TcpConnection,
    snd_nxt: u32,
    rcv_nxt: u32,
    peer_mss: u16,
    rx: TcpReceiveQueue,
    eof: bool,
    /// Last receive window advertised to the peer.
    advertised_window: u16,
    /// The application drained bytes and a window-update ACK is pending.
    window_update: bool,
}

impl TcpConnectionState {
    fn new(local_port: u16) -> Self {
        Self {
            local_port,
            remote: None,
            state: TcpConnection::new(),
            snd_nxt: 0,
            rcv_nxt: 0,
            peer_mss: TCP_DEFAULT_MSS,
            rx: TcpReceiveQueue::default(),
            eof: false,
            advertised_window: TCP_WINDOW,
            window_update: false,
        }
    }

    /// Receive window that reflects the current free queue space.
    fn available_window(&self) -> u16 {
        self.rx.advertised_window()
    }

    /// Queue in-order stream bytes, accepting only what fits in the receive
    /// buffer. `rcv_nxt` advances by the accepted count so bytes that do not
    /// fit are acknowledged later, never silently discarded.
    fn ingest_payload(&mut self, seq: u32, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        let end = seq.wrapping_add(payload.len() as u32);
        let offset = if seq == self.rcv_nxt {
            0
        } else if seq_before(seq, self.rcv_nxt) && seq_after(end, self.rcv_nxt) {
            self.rcv_nxt.wrapping_sub(seq) as usize
        } else {
            return;
        };
        if offset >= payload.len() {
            return;
        }
        let accepted = self.rx.push(&payload[offset..]);
        self.rcv_nxt = self.rcv_nxt.wrapping_add(accepted as u32);
    }

    /// Consume in-order payload and FIN from one segment, returning whether an
    /// ACK is needed. Bytes that do not fit stay unacknowledged so the peer
    /// retransmits them once the window reopens.
    fn ingest_data_and_fin(&mut self, seq: u32, payload: &[u8], has_fin: bool) -> bool {
        let mut ack_needed = false;
        if !payload.is_empty() {
            self.ingest_payload(seq, payload);
            ack_needed = true;
        }
        if has_fin {
            let fin_seq = seq.wrapping_add(payload.len() as u32);
            if fin_seq == self.rcv_nxt && !self.eof {
                self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                self.eof = true;
                let _ = self.state.on_event(TcpEvent::Fin);
            }
            ack_needed = true;
        }
        ack_needed
    }
}

impl<D: NetDevice> NetStack<D> {
    /// Allocate and reserve an ephemeral TCP port.
    ///
    /// The returned entry starts [`TcpState::Closed`] with no remote and can
    /// be used by [`tcp_bind`](Self::tcp_bind) or an active open.
    pub fn tcp_alloc(&mut self) -> KernelResult<u16> {
        let count = usize::from(EPHEMERAL_PORT_END - EPHEMERAL_PORT_START) + 1;
        for _ in 0..count {
            let port = self.next_port();
            if self.tcp_sockets.contains_key(&port) || self.tcp_listeners.contains_key(&port) {
                continue;
            }
            self.tcp_sockets.insert(port, TcpConnectionState::new(port));
            return Ok(port);
        }
        Err(KernelError::Abi(Errno::ENOBUFS))
    }

    /// Bind an explicit local TCP port; fails with `EADDRINUSE` if taken.
    pub fn tcp_bind(&mut self, port: u16) -> KernelResult<()> {
        if port == 0 {
            return Err(KernelError::InvalidArgument);
        }
        if self.tcp_sockets.contains_key(&port) || self.tcp_listeners.contains_key(&port) {
            return Err(KernelError::Abi(Errno::EADDRINUSE));
        }
        self.tcp_sockets.insert(port, TcpConnectionState::new(port));
        Ok(())
    }

    /// Release a local TCP port, listener or accepted-connection handle.
    ///
    /// Releasing a listener also drops its pending and accepted connections;
    /// releasing an accepted handle removes it from its listener's queues.
    pub fn tcp_unbind(&mut self, port: u16) {
        if let Some(listener) = self.tcp_listeners.remove(&port) {
            for handle in listener.child_handles() {
                self.tcp_sockets.remove(&handle);
            }
            return;
        }
        self.tcp_sockets.remove(&port);
        for listener in self.tcp_listeners.values_mut() {
            listener.remove_child(port);
        }
    }

    /// Perform an active open to `dst_ip:dst_port` and return the local port.
    ///
    /// The next hop must already be in the ARP cache. A miss sends an ARP
    /// request and returns [`KernelError::WouldBlock`] without reserving a
    /// port, so the caller can retry after [`poll`](Self::poll).
    pub fn tcp_connect(&mut self, dst_ip: Ipv4Addr, dst_port: u16) -> KernelResult<u16> {
        if dst_port == 0
            || dst_ip.is_unspecified()
            || dst_ip.is_broadcast()
            || dst_ip.is_multicast()
        {
            return Err(KernelError::InvalidArgument);
        }
        let mac = self.next_hop_mac(dst_ip)?;
        let port = self.tcp_alloc()?;
        if let Err(error) = self.start_connection(port, dst_ip, dst_port, mac) {
            self.tcp_sockets.remove(&port);
            return Err(error);
        }
        Ok(port)
    }

    /// Active open over a port previously reserved with [`tcp_bind`](Self::tcp_bind).
    ///
    /// On error the reserved entry is discarded. A WouldBlock from the ARP
    /// lookup leaves the entry idle (`Closed`, no remote) for a retry.
    pub fn tcp_connect_bound(
        &mut self,
        port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    ) -> KernelResult<()> {
        if dst_port == 0
            || dst_ip.is_unspecified()
            || dst_ip.is_broadcast()
            || dst_ip.is_multicast()
        {
            return Err(KernelError::InvalidArgument);
        }
        if self.tcp_listeners.contains_key(&port) {
            return Err(KernelError::Abi(Errno::EADDRINUSE));
        }
        let Some(connection) = self.tcp_sockets.get(&port) else {
            return Err(KernelError::InvalidArgument);
        };
        if connection.remote.is_some() || connection.state.state() != TcpState::Closed {
            return Err(KernelError::Abi(Errno::EISCONN));
        }
        let mac = self.next_hop_mac(dst_ip)?;
        if let Err(error) = self.start_connection(port, dst_ip, dst_port, mac) {
            self.tcp_sockets.remove(&port);
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn allocate_iss(&mut self) -> u32 {
        let iss = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(TCP_SEQ_STEP);
        iss
    }

    fn start_connection(
        &mut self,
        port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        mac: MacAddr,
    ) -> KernelResult<()> {
        let iss = self.allocate_iss();
        let Some(connection) = self.tcp_sockets.get_mut(&port) else {
            return Err(KernelError::InvalidArgument);
        };
        if connection.remote.is_some() || connection.state.state() != TcpState::Closed {
            return Err(KernelError::Abi(Errno::EISCONN));
        }
        connection.remote = Some((dst_ip, dst_port));
        connection.snd_nxt = iss.wrapping_add(1);
        connection.rcv_nxt = 0;
        connection.peer_mss = TCP_DEFAULT_MSS;
        connection.eof = false;
        connection.advertised_window = TCP_WINDOW;
        connection.window_update = false;
        connection.state = TcpConnection::new();
        connection.state.on_event(TcpEvent::ActiveOpen)?;

        let segment = build_tcp_segment(
            self.config.ip,
            dst_ip,
            port,
            dst_port,
            iss,
            0,
            TCP_FLAG_SYN,
            TCP_WINDOW,
            &[],
        );
        self.send_ipv4(mac, IPPROTO_TCP, dst_ip, &segment)
    }

    /// State of the connection bound to `port`, or `Listen` for a listener.
    pub fn tcp_state(&self, port: u16) -> Option<TcpState> {
        if self.tcp_listeners.contains_key(&port) {
            return Some(TcpState::Listen);
        }
        self.tcp_sockets.get(&port).map(|state| state.state.state())
    }

    /// Remote `(ip, port)` of the connection, if one was started.
    pub fn tcp_remote(&self, port: u16) -> Option<(Ipv4Addr, u16)> {
        self.tcp_sockets
            .get(&port)
            .and_then(|connection| connection.remote)
    }

    /// Send up to one MSS of stream data on an established connection.
    ///
    /// Returns the number of bytes accepted. The segment carries `PSH|ACK`
    /// with the mandatory TCP checksum over the IPv4 pseudo-header. There is
    /// no retransmission queue: an ARP miss returns `WouldBlock` before
    /// `snd_nxt` advances.
    pub fn tcp_send(&mut self, port: u16, data: &[u8]) -> KernelResult<usize> {
        let (local_port, remote, seq, ack, peer_mss, window) = {
            let Some(connection) = self.tcp_sockets.get(&port) else {
                return Err(KernelError::InvalidArgument);
            };
            if connection.state.state() != TcpState::Established {
                return Err(KernelError::Abi(Errno::ENOTCONN));
            }
            let Some(remote) = connection.remote else {
                return Err(KernelError::Abi(Errno::ENOTCONN));
            };
            (
                connection.local_port,
                remote,
                connection.snd_nxt,
                connection.rcv_nxt,
                connection.peer_mss,
                connection.available_window(),
            )
        };
        if data.is_empty() {
            return Ok(0);
        }
        let path_mss = self
            .device
            .mtu()
            .saturating_sub(IPV4_MIN_HEADER_LEN + crate::tcp::TCP_MIN_HEADER_LEN)
            .min(usize::from(TCP_MAX_MSS))
            .max(1);
        let mss = cmp::min(usize::from(peer_mss.max(1)), path_mss);
        let len = cmp::min(data.len(), mss);
        let mac = self.next_hop_mac(remote.0)?;
        let segment = build_tcp_segment(
            self.config.ip,
            remote.0,
            local_port,
            remote.1,
            seq,
            ack,
            TCP_FLAG_PSH | TCP_FLAG_ACK,
            window,
            &data[..len],
        );
        self.send_ipv4(mac, IPPROTO_TCP, remote.0, &segment)?;
        if let Some(connection) = self.tcp_sockets.get_mut(&port) {
            connection.snd_nxt = connection.snd_nxt.wrapping_add(len as u32);
            connection.advertised_window = window;
            connection.window_update = false;
        }
        Ok(len)
    }

    /// Copy received stream bytes for `port` without consuming them.
    pub fn tcp_peek(&mut self, port: u16, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        let Some(connection) = self.tcp_sockets.get(&port) else {
            return Err(KernelError::InvalidArgument);
        };
        Ok(connection.rx.peek_into(buf))
    }

    /// Pop received stream bytes for `port`, truncated to `buf`.
    ///
    /// `Ok(None)` means the receive queue is empty; use [`tcp_eof`](Self::tcp_eof)
    /// to distinguish a closed peer from "no data yet".
    pub fn tcp_recv(&mut self, port: u16, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        let Some(connection) = self.tcp_sockets.get_mut(&port) else {
            return Err(KernelError::InvalidArgument);
        };
        let popped = connection.rx.pop_into(buf);
        if popped.is_some() {
            let window = connection.available_window();
            let receives_data = matches!(
                connection.state.state(),
                TcpState::Established
                    | TcpState::FinWait1
                    | TcpState::FinWait2
                    | TcpState::CloseWait
            );
            if receives_data && window > connection.advertised_window {
                connection.window_update = true;
            }
        }
        Ok(popped)
    }

    /// Emit pending window-update ACKs after the application drained data.
    ///
    /// Runs from [`NetStack::poll`](super::NetStack::poll) so completions never
    /// touch the device while the process table is locked. A failed send keeps
    /// the flag set for the next poll.
    pub(super) fn flush_tcp_window_updates(&mut self) {
        let handles: Vec<u16> = self
            .tcp_sockets
            .iter()
            .filter(|(_, connection)| connection.window_update)
            .map(|(handle, _)| *handle)
            .collect();
        for handle in handles {
            let Some(state) = self.tcp_sockets.get(&handle).and_then(|connection| {
                if !connection.window_update {
                    return None;
                }
                let receives_data = matches!(
                    connection.state.state(),
                    TcpState::Established
                        | TcpState::FinWait1
                        | TcpState::FinWait2
                        | TcpState::CloseWait
                );
                if !receives_data {
                    return None;
                }
                Some((
                    connection.local_port,
                    connection.remote?,
                    connection.snd_nxt,
                    connection.rcv_nxt,
                    connection.available_window(),
                ))
            }) else {
                continue;
            };
            let (local_port, remote, snd_nxt, rcv_nxt, window) = state;
            let Ok(mac) = self.next_hop_mac(remote.0) else {
                continue;
            };
            let segment = build_tcp_segment(
                self.config.ip,
                remote.0,
                local_port,
                remote.1,
                snd_nxt,
                rcv_nxt,
                TCP_FLAG_ACK,
                window,
                &[],
            );
            if self.send_ipv4(mac, IPPROTO_TCP, remote.0, &segment).is_ok()
                && let Some(connection) = self.tcp_sockets.get_mut(&handle)
                && connection.rcv_nxt == rcv_nxt
            {
                connection.advertised_window = window;
                connection.window_update = false;
            }
        }
    }

    /// Whether the peer sent FIN (or the connection was reset).
    pub fn tcp_eof(&self, port: u16) -> bool {
        self.tcp_sockets
            .get(&port)
            .is_some_and(|connection| connection.eof)
    }

    /// Whether `port` has stream bytes or an EOF to report.
    pub fn tcp_readable(&self, port: u16) -> bool {
        self.tcp_sockets
            .get(&port)
            .is_some_and(|connection| connection.rx.is_readable() || connection.eof)
    }

    /// Whether a segment can be sent right now.
    pub fn tcp_writable(&self, port: u16) -> bool {
        self.tcp_sockets
            .get(&port)
            .is_some_and(|connection| connection.state.state() == TcpState::Established)
    }

    /// Best-effort active close: sends FIN|ACK from `Established`/`CloseWait`.
    ///
    /// There are no timers, so the entry stays allocated in `FinWait1`,
    /// `LastAck` (or later) until the caller releases the handle with
    /// [`tcp_unbind`](Self::tcp_unbind).
    pub fn tcp_close(&mut self, port: u16) -> KernelResult<()> {
        let (local_port, remote, seq, ack, window) = {
            let Some(connection) = self.tcp_sockets.get(&port) else {
                return Err(KernelError::InvalidArgument);
            };
            let state = connection.state.state();
            if state != TcpState::Established && state != TcpState::CloseWait {
                return Ok(());
            }
            let Some(remote) = connection.remote else {
                return Err(KernelError::Abi(Errno::ENOTCONN));
            };
            (
                connection.local_port,
                remote,
                connection.snd_nxt,
                connection.rcv_nxt,
                connection.available_window(),
            )
        };
        let mac = self.next_hop_mac(remote.0)?;
        let segment = build_tcp_segment(
            self.config.ip,
            remote.0,
            local_port,
            remote.1,
            seq,
            ack,
            TCP_FLAG_FIN | TCP_FLAG_ACK,
            window,
            &[],
        );
        self.send_ipv4(mac, IPPROTO_TCP, remote.0, &segment)?;
        if let Some(connection) = self.tcp_sockets.get_mut(&port) {
            connection.snd_nxt = connection.snd_nxt.wrapping_add(1);
            connection.advertised_window = window;
            connection.window_update = false;
            connection.state.on_event(TcpEvent::Close)?;
        }
        Ok(())
    }

    pub(super) fn handle_tcp(
        &mut self,
        eth_src: MacAddr,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        segment: &[u8],
    ) {
        if !tcp_checksum_valid(src, dst, segment) {
            return;
        }
        let Ok((header, payload)) = TcpHeader::parse(segment) else {
            return;
        };
        let local_port = header.dst_port;
        let reply = if self.tcp_listeners.contains_key(&local_port) {
            let Some(mut listener) = self.tcp_listeners.remove(&local_port) else {
                return;
            };
            let reply = self.handle_listener_segment(&mut listener, src, segment, &header, payload);
            self.tcp_listeners.insert(local_port, listener);
            reply
        } else {
            self.process_connection(local_port, src, segment, &header, payload)
        };
        if let Some(reply) = reply {
            let _ = self.send_ipv4(eth_src, IPPROTO_TCP, src, &reply);
        }
    }

    /// Apply one incoming segment to `handle` and return an optional reply.
    ///
    /// Used for both active connections (keyed by local port) and accepted
    /// server connections (keyed by their ephemeral handle).
    pub(super) fn process_connection(
        &mut self,
        handle: u16,
        src: Ipv4Addr,
        segment: &[u8],
        header: &TcpHeader,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        let local_ip = self.config.ip;
        let connection = self.tcp_sockets.get_mut(&handle)?;
        let (remote_ip, remote_port) = connection.remote?;
        if src != remote_ip || header.src_port != remote_port {
            return None;
        }
        let local_port = connection.local_port;

        if header.has_flag(TCP_FLAG_RST) {
            let _ = connection.state.on_event(TcpEvent::Rst);
            connection.eof = true;
            return None;
        }

        match connection.state.state() {
            TcpState::SynSent => {
                if header.has_flag(TCP_FLAG_SYN) && header.has_flag(TCP_FLAG_ACK) {
                    if header.ack != connection.snd_nxt {
                        return None;
                    }
                    connection.rcv_nxt = header.seq.wrapping_add(1);
                    connection.peer_mss =
                        tcp_mss_option(segment, header).unwrap_or(TCP_DEFAULT_MSS);
                    let _ = connection.state.on_event(TcpEvent::SynAck);
                    let window = connection.available_window();
                    connection.advertised_window = window;
                    connection.window_update = false;
                    Some(build_tcp_segment(
                        local_ip,
                        src,
                        local_port,
                        remote_port,
                        connection.snd_nxt,
                        connection.rcv_nxt,
                        TCP_FLAG_ACK,
                        window,
                        &[],
                    ))
                } else {
                    None
                }
            }
            TcpState::Established => connection
                .ingest_data_and_fin(header.seq, payload, header.has_flag(TCP_FLAG_FIN))
                .then(|| Self::connection_ack(connection, local_ip, src, remote_port)),
            TcpState::FinWait1 => {
                if header.has_flag(TCP_FLAG_ACK) && header.ack == connection.snd_nxt {
                    let _ = connection.state.on_event(TcpEvent::Ack);
                }
                connection
                    .ingest_data_and_fin(header.seq, payload, header.has_flag(TCP_FLAG_FIN))
                    .then(|| Self::connection_ack(connection, local_ip, src, remote_port))
            }
            TcpState::FinWait2 | TcpState::Closing | TcpState::CloseWait => {
                if header.has_flag(TCP_FLAG_ACK) && header.ack == connection.snd_nxt {
                    let _ = connection.state.on_event(TcpEvent::Ack);
                }
                connection
                    .ingest_data_and_fin(header.seq, payload, header.has_flag(TCP_FLAG_FIN))
                    .then(|| Self::connection_ack(connection, local_ip, src, remote_port))
            }
            TcpState::LastAck => {
                if header.has_flag(TCP_FLAG_ACK) && header.ack == connection.snd_nxt {
                    let _ = connection.state.on_event(TcpEvent::Ack);
                }
                None
            }
            TcpState::Closed | TcpState::Listen | TcpState::SynRecv | TcpState::TimeWait => None,
        }
    }

    /// Build an ACK carrying the current `rcv_nxt` and receive window.
    fn connection_ack(
        connection: &mut TcpConnectionState,
        local_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> Vec<u8> {
        let window = connection.available_window();
        connection.advertised_window = window;
        connection.window_update = false;
        build_tcp_segment(
            local_ip,
            remote_ip,
            connection.local_port,
            remote_port,
            connection.snd_nxt,
            connection.rcv_nxt,
            TCP_FLAG_ACK,
            window,
            &[],
        )
    }
}
