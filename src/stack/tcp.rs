//! Active and passive TCP connection state, demultiplexing and segment
//! handling for [`NetStack`](super::NetStack).
//!
//! This module keeps the per-port connection table, a bounded retransmission
//! queue with RTT/RTO estimation, minimal Reno-style congestion control,
//! out-of-order reassembly, peer-window tracking, keepalive, `TIME_WAIT` and
//! ICMP error delivery. Passive opens are kept by [`TcpListener`] (see
//! `server.rs`); each accepted connection receives a distinct ephemeral handle
//! while sharing the listening port on the wire.

use alloc::vec;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use crate::addr::{Ipv4Addr, MacAddr};
use crate::ipv4::{IPPROTO_TCP, IPV4_MIN_HEADER_LEN};
use crate::netdev::NetDevice;
use crate::tcp::{
    TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN, TcpEvent, TcpHeader, TcpState,
};

use super::{EPHEMERAL_PORT_END, EPHEMERAL_PORT_START, NetStack};

mod icmp_error;
mod segment;
mod server;
mod state;

pub use segment::tcp_checksum;
pub(super) use server::TcpListener;
pub use server::{TCP_DEFAULT_BACKLOG, TCP_MAX_BACKLOG, TcpAccepted};

use segment::{build_tcp_segment, syn_options, tcp_checksum_valid, tcp_options};
pub(super) use state::TcpConnectionState;
use state::{KeepaliveConfig, KeepaliveOutcome, RetransmitOutcome, TCP_SEND_QUEUE_BYTES};

/// Maximum payload bytes queued per TCP connection.
pub const TCP_RX_QUEUE_BYTES: usize = 64 * 1024;
/// Maximum advertised TCP receive window (unscaled window field).
pub const TCP_WINDOW: u16 = 65_535;
/// First initial sequence number handed to active opens.
pub const TCP_INITIAL_SEQ: u32 = 0x1234_5678;
/// Receive MSS assumed when the peer sends no MSS option.
pub const TCP_DEFAULT_MSS: u16 = 536;
/// Hard cap for one outgoing TCP payload on an Ethernet-sized MTU.
pub const TCP_MAX_MSS: u16 = 1460;
/// Maximum queued send bytes per connection before backpressure.
pub const TCP_SEND_BUFFER_BYTES: usize = TCP_SEND_QUEUE_BYTES;
/// Duration an active close stays in `TIME_WAIT`, in milliseconds.
pub const TCP_TIME_WAIT_MS: u64 = 60_000;

/// Increment applied to the initial sequence number of each new connection.
const TCP_SEQ_STEP: u32 = 0x0001_0001;

/// Snapshot of one TCP connection for diagnostics (`/proc/net/tcp` future).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpConnectionInfo {
    pub handle: u16,
    pub local_port: u16,
    pub remote: Option<(Ipv4Addr, u16)>,
    pub state: TcpState,
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub peer_window: u32,
    pub peer_mss: u16,
    pub rx_queued: usize,
    pub tx_queued: usize,
    pub retransmits: u64,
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

    fn path_mss(&self) -> u16 {
        self.device
            .mtu()
            .saturating_sub(IPV4_MIN_HEADER_LEN + crate::tcp::TCP_MIN_HEADER_LEN)
            .min(usize::from(TCP_MAX_MSS))
            .max(1) as u16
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
        let mss = self.receive_mss();
        let path_mss = self.path_mss();
        let now = self.now_ms;
        let Some(connection) = self.tcp_sockets.get_mut(&port) else {
            return Err(KernelError::InvalidArgument);
        };
        if connection.remote.is_some() || connection.state.state() != TcpState::Closed {
            return Err(KernelError::Abi(Errno::EISCONN));
        }
        connection.prepare_active(
            (dst_ip, dst_port),
            iss,
            syn_options(mss, Some(0)),
            path_mss,
            now,
        );
        let frame = connection
            .build_initial_syn(self.config.ip, now)
            .ok_or(KernelError::InvalidArgument)?;
        let tos = connection.tos;
        self.send_ipv4_tos(mac, IPPROTO_TCP, dst_ip, &frame, tos)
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

    /// Send stream data, buffering up to the MSS-sized segments.
    ///
    /// Returns the number of bytes accepted into the send queue. Segments are
    /// transmitted immediately as far as the peer window and congestion window
    /// allow; bytes that do not fit remain queued for retransmission/window
    /// updates. An ARP miss returns `WouldBlock` before accepting data.
    pub fn tcp_send(&mut self, port: u16, data: &[u8]) -> KernelResult<usize> {
        let (remote, state, queued_error) = {
            let Some(connection) = self.tcp_sockets.get(&port) else {
                return Err(KernelError::InvalidArgument);
            };
            if connection.state.state() != TcpState::Established {
                return Err(KernelError::Abi(Errno::ENOTCONN));
            }
            let Some(remote) = connection.remote else {
                return Err(KernelError::Abi(Errno::ENOTCONN));
            };
            (remote, connection.state.state(), connection.error)
        };
        if let Some(errno) = queued_error {
            if let Some(connection) = self.tcp_sockets.get_mut(&port) {
                let _ = connection.take_error();
            }
            return Err(KernelError::Abi(errno));
        }
        if data.is_empty() {
            return Ok(0);
        }
        let _ = state;
        let mac = self.next_hop_mac(remote.0)?;
        let now = self.now_ms;
        let (accepted, frames, tos) = {
            let Some(connection) = self.tcp_sockets.get_mut(&port) else {
                return Err(KernelError::InvalidArgument);
            };
            let mss = usize::from(connection.send_mss());
            let accepted = connection.queue_data(data, mss);
            if accepted == 0 {
                return Err(KernelError::WouldBlock);
            }
            let frames = connection.flush_segments(self.config.ip, now);
            (accepted, frames, connection.tos)
        };
        for frame in frames {
            self.send_ipv4_tos(mac, IPPROTO_TCP, remote.0, &frame, tos)?;
        }
        Ok(accepted)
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
                    connection.tos,
                ))
            }) else {
                continue;
            };
            let (local_port, remote, snd_nxt, rcv_nxt, window, tos) = state;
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
            if self
                .send_ipv4_tos(mac, IPPROTO_TCP, remote.0, &segment, tos)
                .is_ok()
                && let Some(connection) = self.tcp_sockets.get_mut(&handle)
                && connection.rcv_nxt == rcv_nxt
            {
                connection.advertised_window = window;
                connection.window_update = false;
            }
        }
    }

    /// Service retransmission, keepalive, `TIME_WAIT` and queued data timers.
    ///
    /// Returns `true` when a timer changed socket state or transmitted a
    /// segment, so callers can wake waiters.
    pub(super) fn flush_tcp_timers(&mut self) -> bool {
        let now = self.now_ms;
        let mut activity = false;
        let handles: Vec<u16> = self.tcp_sockets.keys().copied().collect();
        let mut due_handles = Vec::new();
        for handle in handles {
            let Some(connection) = self.tcp_sockets.get_mut(&handle) else {
                continue;
            };
            if connection.expire_time_wait(now) {
                activity = true;
            }
            if connection.remote.is_some() && connection.timer_maybe_due(now) {
                due_handles.push(handle);
            }
        }
        for handle in due_handles {
            let Some((remote, tos)) = self
                .tcp_sockets
                .get(&handle)
                .and_then(|connection| connection.remote.map(|remote| (remote, connection.tos)))
            else {
                continue;
            };
            let mac = match self.next_hop_mac(remote.0) {
                Ok(mac) => mac,
                Err(_) => {
                    if let Some(connection) = self.tcp_sockets.get_mut(&handle)
                        && connection.retransmission_expired(now)
                    {
                        connection.fail(Errno::ETIMEDOUT);
                        activity = true;
                    }
                    continue;
                }
            };
            let mut outbound: Vec<Vec<u8>> = Vec::new();
            let mut state_changed = false;
            if let Some(connection) = self.tcp_sockets.get_mut(&handle) {
                let flushed = connection.flush_segments(self.config.ip, now);
                if !flushed.is_empty() {
                    outbound.extend(flushed);
                } else {
                    match connection.retransmit_if_due(self.config.ip, now) {
                        RetransmitOutcome::Retransmit(frame) => outbound.push(frame),
                        RetransmitOutcome::TimedOut => {
                            connection.fail(Errno::ETIMEDOUT);
                            state_changed = true;
                        }
                        RetransmitOutcome::None => {}
                    }
                }
                if outbound.is_empty() && !state_changed {
                    match connection.keepalive_tick(self.config.ip, now) {
                        KeepaliveOutcome::Probe(frame) => outbound.push(frame),
                        KeepaliveOutcome::TimedOut => {
                            connection.fail(Errno::ETIMEDOUT);
                            state_changed = true;
                        }
                        KeepaliveOutcome::None => {}
                    }
                }
            }
            if !outbound.is_empty() || state_changed {
                activity = true;
            }
            for frame in outbound {
                let _ = self.send_ipv4_tos(mac, IPPROTO_TCP, remote.0, &frame, tos);
            }
        }
        if self.service_listener_timers(now) {
            activity = true;
        }
        activity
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

    /// Monotonic receive-side generation for edge-triggered poll/epoll.
    pub fn tcp_poll_activity(&self, port: u16) -> Option<u64> {
        self.tcp_sockets
            .get(&port)
            .map(|connection| connection.poll_activity)
    }

    /// Whether a segment can be sent right now.
    pub fn tcp_writable(&self, port: u16) -> bool {
        self.tcp_sockets.get(&port).is_some_and(|connection| {
            connection.state.state() == TcpState::Established
                && connection.send_queue_bytes < connection.send_buffer_limit
        })
    }

    /// Take and clear the asynchronous socket error (for `SO_ERROR`/I/O).
    pub fn tcp_take_error(&mut self, port: u16) -> Option<Errno> {
        self.tcp_sockets
            .get_mut(&port)
            .and_then(TcpConnectionState::take_error)
    }

    /// Peek the asynchronous socket error without clearing it.
    pub fn tcp_error(&self, port: u16) -> Option<Errno> {
        self.tcp_sockets
            .get(&port)
            .and_then(|connection| connection.error)
    }

    /// Configure keepalive timers for a connection.
    pub fn tcp_set_keepalive(&mut self, port: u16, idle_ms: u64, interval_ms: u64, count: u32) {
        let now = self.now_ms;
        if let Some(connection) = self.tcp_sockets.get_mut(&port) {
            connection.set_keepalive(
                Some(KeepaliveConfig {
                    idle_ms: idle_ms.max(1),
                    interval_ms: interval_ms.max(1),
                    count: count.max(1),
                }),
                now,
            );
        }
    }

    /// Disable keepalive timers for a connection.
    pub fn tcp_clear_keepalive(&mut self, port: u16) {
        let now = self.now_ms;
        if let Some(connection) = self.tcp_sockets.get_mut(&port) {
            connection.set_keepalive(None, now);
        }
    }

    /// Limit the buffered send bytes for a connection (socket buffer option).
    pub fn tcp_set_send_buffer(&mut self, port: u16, bytes: usize) {
        if let Some(connection) = self.tcp_sockets.get_mut(&port) {
            connection.set_send_buffer(bytes);
        }
    }

    /// Limit the receive buffer/window for a connection (`SO_RCVBUF`).
    pub fn tcp_set_recv_buffer(&mut self, port: u16, bytes: usize) {
        if let Some(connection) = self.tcp_sockets.get_mut(&port) {
            connection.set_recv_buffer(bytes);
        }
    }

    /// Set the IPv4 TOS byte used for segments of `port`.
    pub fn tcp_set_tos(&mut self, port: u16, tos: u8) {
        if let Some(connection) = self.tcp_sockets.get_mut(&port) {
            connection.tos = tos;
        }
    }

    /// Snapshot of all TCP connections, including listeners.
    pub fn tcp_connections(&self) -> Vec<TcpConnectionInfo> {
        let mut entries = Vec::new();
        for (handle, connection) in &self.tcp_sockets {
            let retransmits = connection
                .send_queue
                .iter()
                .map(|segment| u64::from(segment.retransmits))
                .sum();
            entries.push(TcpConnectionInfo {
                handle: *handle,
                local_port: connection.local_port,
                remote: connection.remote,
                state: connection.state.state(),
                snd_una: connection.snd_una,
                snd_nxt: connection.snd_nxt,
                rcv_nxt: connection.rcv_nxt,
                peer_window: connection.peer_window,
                peer_mss: connection.peer_mss,
                rx_queued: TCP_RX_QUEUE_BYTES - connection.rx.free(),
                tx_queued: connection.send_queue_bytes,
                retransmits,
            });
        }
        entries
    }

    /// Best-effort active close: queues FIN|ACK after pending data.
    pub fn tcp_close(&mut self, port: u16) -> KernelResult<()> {
        let (remote, state, tos) = {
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
            (remote, state, connection.tos)
        };
        let mac = self.next_hop_mac(remote.0)?;
        let now = self.now_ms;
        let frames = {
            let Some(connection) = self.tcp_sockets.get_mut(&port) else {
                return Err(KernelError::InvalidArgument);
            };
            let _ = state;
            connection.queue_fin();
            connection.state.on_event(TcpEvent::Close)?;
            connection.flush_segments(self.config.ip, now)
        };
        for frame in frames {
            self.send_ipv4_tos(mac, IPPROTO_TCP, remote.0, &frame, tos)?;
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
        let replies = if self.tcp_listeners.contains_key(&local_port) {
            let Some(mut listener) = self.tcp_listeners.remove(&local_port) else {
                return;
            };
            let replies =
                self.handle_listener_segment(&mut listener, src, segment, &header, payload);
            self.tcp_listeners.insert(local_port, listener);
            replies
        } else {
            self.process_connection(local_port, src, segment, &header, payload)
        };
        let tos = self
            .tcp_sockets
            .get(&local_port)
            .map_or(0, |connection| connection.tos);
        for reply in replies {
            let _ = self.send_ipv4_tos(eth_src, IPPROTO_TCP, src, &reply, tos);
        }
    }

    /// Apply one incoming segment to `handle` and return replies.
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
    ) -> Vec<Vec<u8>> {
        let local_ip = self.config.ip;
        let now = self.now_ms;
        let Some(connection) = self.tcp_sockets.get_mut(&handle) else {
            return Vec::new();
        };
        let Some((remote_ip, remote_port)) = connection.remote else {
            return Vec::new();
        };
        if src != remote_ip || header.src_port != remote_port {
            return Vec::new();
        }
        let local_port = connection.local_port;
        let state_before = connection.state.state();

        if header.has_flag(TCP_FLAG_RST) {
            if state_before == TcpState::SynSent
                && header.has_flag(TCP_FLAG_ACK)
                && header.ack != connection.snd_nxt
            {
                return Vec::new();
            }
            let error = if state_before == TcpState::SynSent {
                Errno::ECONNREFUSED
            } else {
                Errno::ECONNRESET
            };
            connection.fail(error);
            return Vec::new();
        }

        if state_before == TcpState::SynSent {
            if !(header.has_flag(TCP_FLAG_SYN) && header.has_flag(TCP_FLAG_ACK)) {
                return Vec::new();
            }
            if header.ack != connection.snd_nxt {
                return Vec::new();
            }
            let options = tcp_options(segment, header);
            connection.peer_mss = options.mss.unwrap_or(TCP_DEFAULT_MSS);
            connection.peer_scale = options.window_scale.unwrap_or(0);
            connection.rcv_nxt = header.seq.wrapping_add(1);
            connection.complete_handshake(header.ack, header.window, now);
            let _ = connection.state.on_event(TcpEvent::SynAck);
            let reply = Self::connection_ack(connection, local_ip, src, remote_port);
            return vec![reply];
        }

        if matches!(
            state_before,
            TcpState::Closed | TcpState::Listen | TcpState::SynRecv
        ) {
            return Vec::new();
        }

        let mut replies = Vec::new();
        let mut fast_retransmit = false;
        let mut ack_matches = false;
        if header.has_flag(TCP_FLAG_ACK) {
            ack_matches = header.ack == connection.snd_nxt;
            let outcome = connection.process_ack(header.ack, header.window, now);
            fast_retransmit = outcome.fast_retransmit;
        }

        match state_before {
            TcpState::FinWait1 => {
                if header.has_flag(TCP_FLAG_ACK) && ack_matches {
                    let _ = connection.state.on_event(TcpEvent::Ack);
                }
            }
            TcpState::FinWait2 => {}
            TcpState::Closing => {
                if header.has_flag(TCP_FLAG_ACK) && ack_matches {
                    let _ = connection.state.on_event(TcpEvent::Ack);
                    if connection.state.state() == TcpState::TimeWait {
                        connection.time_wait_deadline = Some(now.saturating_add(TCP_TIME_WAIT_MS));
                    }
                }
            }
            TcpState::LastAck => {
                if header.has_flag(TCP_FLAG_ACK) && ack_matches {
                    let _ = connection.state.on_event(TcpEvent::Ack);
                }
            }
            TcpState::TimeWait => {}
            _ => {}
        }

        let mut ack_needed = false;
        if !payload.is_empty() || header.has_flag(TCP_FLAG_FIN) {
            ack_needed =
                connection.ingest_segment(header.seq, payload, header.has_flag(TCP_FLAG_FIN), now);
        }
        if ack_needed {
            replies.push(Self::connection_ack(connection, local_ip, src, remote_port));
        }
        if fast_retransmit && let Some(frame) = connection.fast_retransmit(local_ip, now) {
            replies.push(frame);
        }
        if header.has_flag(TCP_FLAG_ACK) {
            let frames = connection.flush_segments(local_ip, now);
            replies.extend(frames);
        }
        let _ = local_port;
        replies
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
