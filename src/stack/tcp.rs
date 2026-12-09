//! Active TCP client state, demultiplexing and segment handling for
//! [`NetStack`](super::NetStack).
//!
//! This module owns the per-port connection table, the fixed receive window
//! and the handshake/ACK/FIN/RST logic. There is no listener, retransmission
//! queue, RTT estimation or dynamic window; out-of-order segments are
//! acknowledged (asking the peer to retransmit) but not reassembled.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use crate::addr::{Ipv4Addr, MacAddr};
use crate::checksum;
use crate::ipv4::{IPPROTO_TCP, IPV4_MIN_HEADER_LEN};
use crate::netdev::NetDevice;
use crate::tcp::{
    TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN, TCP_MIN_HEADER_LEN,
    TcpConnection, TcpEvent, TcpHeader, TcpState,
};

use super::{EPHEMERAL_PORT_END, EPHEMERAL_PORT_START, NetStack};

/// Maximum payload bytes queued per TCP connection.
pub const TCP_RX_QUEUE_BYTES: usize = 64 * 1024;
/// Fixed advertised TCP receive window (no window scaling is negotiated).
pub const TCP_WINDOW: u16 = 65_535;
/// First initial sequence number handed to active opens.
pub const TCP_INITIAL_SEQ: u32 = 0x1234_5678;
/// Receive MSS assumed when the peer sends no MSS option.
pub const TCP_DEFAULT_MSS: u16 = 536;
/// Hard cap for one outgoing TCP payload on an Ethernet-sized MTU.
pub const TCP_MAX_MSS: u16 = 1460;

const TCP_MSS_OPTION: u8 = 2;
const TCP_OPTION_END: u8 = 0;
const TCP_OPTION_NOP: u8 = 1;
const TCP_IPV4_PSEUDO_HEADER_LEN: usize = 12;
/// Increment applied to the initial sequence number of each new connection.
const TCP_SEQ_STEP: u32 = 0x0001_0001;

/// Bounded in-order receive buffer for one TCP connection.
#[derive(Debug, Default)]
struct TcpReceiveQueue {
    data: VecDeque<u8>,
}

impl TcpReceiveQueue {
    fn push(&mut self, bytes: &[u8]) {
        let free = TCP_RX_QUEUE_BYTES.saturating_sub(self.data.len());
        let take = cmp::min(free, bytes.len());
        self.data.extend(bytes[..take].iter().copied());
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

    fn is_readable(&self) -> bool {
        !self.data.is_empty()
    }
}

/// Per-local-port TCP connection state.
#[derive(Debug)]
pub(super) struct TcpConnectionState {
    remote: Option<(Ipv4Addr, u16)>,
    state: TcpConnection,
    snd_nxt: u32,
    rcv_nxt: u32,
    peer_mss: u16,
    rx: TcpReceiveQueue,
    eof: bool,
}

impl TcpConnectionState {
    fn new() -> Self {
        Self {
            remote: None,
            state: TcpConnection::new(),
            snd_nxt: 0,
            rcv_nxt: 0,
            peer_mss: TCP_DEFAULT_MSS,
            rx: TcpReceiveQueue::default(),
            eof: false,
        }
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
            if self.tcp_sockets.contains_key(&port) {
                continue;
            }
            self.tcp_sockets.insert(port, TcpConnectionState::new());
            return Ok(port);
        }
        Err(KernelError::Abi(Errno::ENOBUFS))
    }

    /// Bind an explicit local TCP port; fails with `EADDRINUSE` if taken.
    pub fn tcp_bind(&mut self, port: u16) -> KernelResult<()> {
        if port == 0 {
            return Err(KernelError::InvalidArgument);
        }
        if self.tcp_sockets.contains_key(&port) {
            return Err(KernelError::Abi(Errno::EADDRINUSE));
        }
        self.tcp_sockets.insert(port, TcpConnectionState::new());
        Ok(())
    }

    /// Release a local TCP port and discard its state.
    pub fn tcp_unbind(&mut self, port: u16) {
        self.tcp_sockets.remove(&port);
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

    /// Active open over a port previously reserved with [`tcp_bind`].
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

    fn start_connection(
        &mut self,
        port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        mac: MacAddr,
    ) -> KernelResult<()> {
        let iss = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(TCP_SEQ_STEP);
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

    /// State of the connection bound to `port`, if any.
    pub fn tcp_state(&self, port: u16) -> Option<TcpState> {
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
        let (remote, seq, ack, peer_mss) = {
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
                remote,
                connection.snd_nxt,
                connection.rcv_nxt,
                connection.peer_mss,
            )
        };
        if data.is_empty() {
            return Ok(0);
        }
        let path_mss = self
            .device
            .mtu()
            .saturating_sub(IPV4_MIN_HEADER_LEN + TCP_MIN_HEADER_LEN)
            .min(usize::from(TCP_MAX_MSS))
            .max(1);
        let mss = cmp::min(usize::from(peer_mss.max(1)), path_mss);
        let len = cmp::min(data.len(), mss);
        let mac = self.next_hop_mac(remote.0)?;
        let segment = build_tcp_segment(
            self.config.ip,
            remote.0,
            port,
            remote.1,
            seq,
            ack,
            TCP_FLAG_PSH | TCP_FLAG_ACK,
            TCP_WINDOW,
            &data[..len],
        );
        self.send_ipv4(mac, IPPROTO_TCP, remote.0, &segment)?;
        if let Some(connection) = self.tcp_sockets.get_mut(&port) {
            connection.snd_nxt = connection.snd_nxt.wrapping_add(len as u32);
        }
        Ok(len)
    }

    /// Pop received stream bytes for `port`, truncated to `buf`.
    ///
    /// `Ok(None)` means the receive queue is empty; use [`tcp_eof`](Self::tcp_eof)
    /// to distinguish a closed peer from "no data yet".
    pub fn tcp_recv(&mut self, port: u16, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        let Some(connection) = self.tcp_sockets.get_mut(&port) else {
            return Err(KernelError::InvalidArgument);
        };
        Ok(connection.rx.pop_into(buf))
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
    /// `LastAck` (or later) until the caller releases the port with
    /// [`tcp_unbind`](Self::tcp_unbind).
    pub fn tcp_close(&mut self, port: u16) -> KernelResult<()> {
        let (remote, seq, ack) = {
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
            (remote, connection.snd_nxt, connection.rcv_nxt)
        };
        let mac = self.next_hop_mac(remote.0)?;
        let segment = build_tcp_segment(
            self.config.ip,
            remote.0,
            port,
            remote.1,
            seq,
            ack,
            TCP_FLAG_FIN | TCP_FLAG_ACK,
            TCP_WINDOW,
            &[],
        );
        self.send_ipv4(mac, IPPROTO_TCP, remote.0, &segment)?;
        if let Some(connection) = self.tcp_sockets.get_mut(&port) {
            connection.snd_nxt = connection.snd_nxt.wrapping_add(1);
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
        let mut reply = None;
        {
            let Some(connection) = self.tcp_sockets.get_mut(&local_port) else {
                return;
            };
            let Some((remote_ip, remote_port)) = connection.remote else {
                return;
            };
            if src != remote_ip || header.src_port != remote_port {
                return;
            }

            if header.has_flag(TCP_FLAG_RST) {
                let _ = connection.state.on_event(TcpEvent::Rst);
                connection.eof = true;
                return;
            }

            match connection.state.state() {
                TcpState::SynSent => {
                    if header.has_flag(TCP_FLAG_SYN) && header.has_flag(TCP_FLAG_ACK) {
                        if header.ack != connection.snd_nxt {
                            return;
                        }
                        connection.rcv_nxt = header.seq.wrapping_add(1);
                        connection.peer_mss =
                            tcp_mss_option(segment, &header).unwrap_or(TCP_DEFAULT_MSS);
                        let _ = connection.state.on_event(TcpEvent::SynAck);
                        reply = Some(build_tcp_segment(
                            self.config.ip,
                            src,
                            local_port,
                            remote_port,
                            connection.snd_nxt,
                            connection.rcv_nxt,
                            TCP_FLAG_ACK,
                            TCP_WINDOW,
                            &[],
                        ));
                    }
                }
                TcpState::Established => {
                    let mut ack_needed = false;
                    if !payload.is_empty() {
                        let seq = header.seq;
                        let end = seq.wrapping_add(payload.len() as u32);
                        if seq == connection.rcv_nxt {
                            connection.rx.push(payload);
                            connection.rcv_nxt = end;
                        } else if seq_before(seq, connection.rcv_nxt)
                            && seq_after(end, connection.rcv_nxt)
                        {
                            let skip = connection.rcv_nxt.wrapping_sub(seq) as usize;
                            if skip < payload.len() {
                                connection.rx.push(&payload[skip..]);
                            }
                            connection.rcv_nxt = end;
                        }
                        // In-order bytes were consumed; future or duplicate
                        // bytes get an ACK carrying the current `rcv_nxt`,
                        // which asks the peer to retransmit from there.
                        ack_needed = true;
                    }
                    if header.has_flag(TCP_FLAG_FIN) {
                        let fin_seq = header.seq.wrapping_add(payload.len() as u32);
                        if fin_seq == connection.rcv_nxt && !connection.eof {
                            connection.rcv_nxt = connection.rcv_nxt.wrapping_add(1);
                            connection.eof = true;
                            let _ = connection.state.on_event(TcpEvent::Fin);
                        }
                        ack_needed = true;
                    }
                    if ack_needed {
                        reply = Some(build_tcp_segment(
                            self.config.ip,
                            src,
                            local_port,
                            remote_port,
                            connection.snd_nxt,
                            connection.rcv_nxt,
                            TCP_FLAG_ACK,
                            TCP_WINDOW,
                            &[],
                        ));
                    }
                }
                TcpState::FinWait1 => {
                    let mut ack_needed = false;
                    if header.has_flag(TCP_FLAG_ACK) && header.ack == connection.snd_nxt {
                        let _ = connection.state.on_event(TcpEvent::Ack);
                    }
                    if header.has_flag(TCP_FLAG_FIN) {
                        let fin_seq = header.seq.wrapping_add(payload.len() as u32);
                        if fin_seq == connection.rcv_nxt && !connection.eof {
                            connection.rcv_nxt = connection.rcv_nxt.wrapping_add(1);
                            connection.eof = true;
                            let _ = connection.state.on_event(TcpEvent::Fin);
                        }
                        ack_needed = true;
                    }
                    if ack_needed {
                        reply = Some(build_tcp_segment(
                            self.config.ip,
                            src,
                            local_port,
                            remote_port,
                            connection.snd_nxt,
                            connection.rcv_nxt,
                            TCP_FLAG_ACK,
                            TCP_WINDOW,
                            &[],
                        ));
                    }
                }
                TcpState::FinWait2 | TcpState::Closing | TcpState::CloseWait => {
                    let mut ack_needed = false;
                    if header.has_flag(TCP_FLAG_ACK) && header.ack == connection.snd_nxt {
                        let _ = connection.state.on_event(TcpEvent::Ack);
                    }
                    if header.has_flag(TCP_FLAG_FIN) {
                        let fin_seq = header.seq.wrapping_add(payload.len() as u32);
                        if fin_seq == connection.rcv_nxt && !connection.eof {
                            connection.rcv_nxt = connection.rcv_nxt.wrapping_add(1);
                            connection.eof = true;
                            let _ = connection.state.on_event(TcpEvent::Fin);
                        }
                        ack_needed = true;
                    }
                    if ack_needed {
                        reply = Some(build_tcp_segment(
                            self.config.ip,
                            src,
                            local_port,
                            remote_port,
                            connection.snd_nxt,
                            connection.rcv_nxt,
                            TCP_FLAG_ACK,
                            TCP_WINDOW,
                            &[],
                        ));
                    }
                }
                TcpState::LastAck => {
                    if header.has_flag(TCP_FLAG_ACK) && header.ack == connection.snd_nxt {
                        let _ = connection.state.on_event(TcpEvent::Ack);
                    }
                }
                TcpState::Closed | TcpState::Listen | TcpState::SynRecv | TcpState::TimeWait => {}
            }
        }
        if let Some(reply) = reply {
            let _ = self.send_ipv4(eth_src, IPPROTO_TCP, src, &reply);
        }
    }
}

fn seq_before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

fn tcp_mss_option(segment: &[u8], header: &TcpHeader) -> Option<u16> {
    let header_len = header.data_offset();
    let mut offset = TCP_MIN_HEADER_LEN;
    while offset < header_len && offset < segment.len() {
        let kind = segment[offset];
        if kind == TCP_OPTION_END {
            break;
        }
        if kind == TCP_OPTION_NOP {
            offset += 1;
            continue;
        }
        if offset + 1 >= header_len || offset + 1 >= segment.len() {
            break;
        }
        let len = usize::from(segment[offset + 1]);
        if len < 2 || offset + len > header_len || offset + len > segment.len() {
            break;
        }
        if kind == TCP_MSS_OPTION && len == 4 {
            return Some(u16::from_be_bytes([
                segment[offset + 2],
                segment[offset + 3],
            ]));
        }
        offset += len;
    }
    None
}

/// Compute the TCP checksum over the IPv4 pseudo-header plus `segment`.
///
/// `segment` must be assembled with its checksum field at zero.
pub fn tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(TCP_IPV4_PSEUDO_HEADER_LEN + segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(IPPROTO_TCP);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    checksum::internet_checksum(&pseudo)
}

fn tcp_checksum_valid(src: Ipv4Addr, dst: Ipv4Addr, segment: &[u8]) -> bool {
    if segment.len() > usize::from(u16::MAX) {
        return false;
    }
    let mut pseudo = Vec::with_capacity(TCP_IPV4_PSEUDO_HEADER_LEN + segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(IPPROTO_TCP);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    checksum::verify_checksum(&pseudo)
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_segment(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut segment = vec![0u8; TCP_MIN_HEADER_LEN + payload.len()];
    let header = TcpHeader::new(src_port, dst_port, seq, ack, window, flags);
    segment[0..2].copy_from_slice(&header.src_port.to_be_bytes());
    segment[2..4].copy_from_slice(&header.dst_port.to_be_bytes());
    segment[4..8].copy_from_slice(&header.seq.to_be_bytes());
    segment[8..12].copy_from_slice(&header.ack.to_be_bytes());
    segment[12..14].copy_from_slice(&header.data_offset_flags.to_be_bytes());
    segment[14..16].copy_from_slice(&header.window.to_be_bytes());
    segment[18..20].copy_from_slice(&header.urgent_ptr.to_be_bytes());
    segment[TCP_MIN_HEADER_LEN..].copy_from_slice(payload);
    let checksum = tcp_checksum(src, dst, &segment);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    segment
}
