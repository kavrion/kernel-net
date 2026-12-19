//! Minimal IPv4 stack: ARP, ICMP echo, UDP and active/passive TCP over a
//! [`NetDevice`].
//!
//! The stack is deliberately small and has no process/scheduler dependency.
//! The caller drives it with [`NetStack::poll`] (drain the device and process
//! frames), the UDP socket API and the TCP connection API
//! ([`NetStack::tcp_connect`], [`NetStack::tcp_listen`],
//! [`NetStack::tcp_accept`], [`NetStack::tcp_send`], [`NetStack::tcp_recv`]).
//!
//! ARP: a miss broadcasts a request and returns [`KernelError::WouldBlock`].
//! The datagram (or SYN) that triggered the miss is not buffered; the caller
//! retries after a later `poll` has processed the reply.
//!
//! TCP: active and passive opens queue completed handshakes up to a bounded
//! backlog and keep a retransmission queue with RTT/RTO estimation, minimal
//! Reno-style congestion control, out-of-order reassembly, peer-window
//! tracking, keepalive and `TIME_WAIT`. The stack clock is real milliseconds
//! (`poll` reads the kernel monotonic clock; `poll_at`/`advance_time_ms` let
//! host tests drive timers deterministically). Malformed/corrupt segments are
//! dropped.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use crate::addr::{Ipv4Addr, MacAddr};
use crate::arp::{ArpCache, ArpOperation, ArpPacket};
use crate::checksum;
use crate::ethernet::{
    ETH_HEADER_LEN, ETH_MIN_FRAME_LEN, ETHERTYPE_ARP, ETHERTYPE_IPV4, EthernetHeader,
};
use crate::ipv4::{IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP, IPV4_MIN_HEADER_LEN, Ipv4Header};
use crate::netdev::NetDevice;
use crate::udp::{UDP_HEADER_LEN, UdpHeader};

mod icmp;
mod tcp;
pub use icmp::{ICMP_RX_QUEUE_BYTES, ICMP_RX_QUEUE_LEN, IcmpKind};
pub use tcp::{
    TCP_DEFAULT_BACKLOG, TCP_DEFAULT_MSS, TCP_INITIAL_SEQ, TCP_MAX_BACKLOG, TCP_MAX_MSS,
    TCP_RX_QUEUE_BYTES, TCP_SEND_BUFFER_BYTES, TCP_TIME_WAIT_MS, TCP_WINDOW, TcpAccepted,
    TcpConnectionInfo, tcp_checksum,
};
use tcp::{TcpConnectionState, TcpListener};

/// First ephemeral TCP/UDP port.
pub const EPHEMERAL_PORT_START: u16 = 49152;
/// Last ephemeral TCP/UDP port.
pub const EPHEMERAL_PORT_END: u16 = 65535;
/// Maximum datagrams queued per UDP socket.
pub const UDP_RX_QUEUE_LEN: usize = 16;
/// Maximum payload bytes queued per UDP socket.
pub const UDP_RX_QUEUE_BYTES: usize = 64 * 1024;

const DEFAULT_TTL: u8 = 64;
const ARP_EVENT_CAPACITY: usize = 32;
const MAX_FRAME_LEN: usize = 65_535 + ETH_HEADER_LEN;
/// ARP cache lifetime in milliseconds.
pub const ARP_CACHE_TTL_MS: u64 = 300_000;
/// Delay before retransmitting an unanswered ARP request.
const ARP_RETRY_MS: u64 = 1_000;
/// Maximum ARP request attempts before giving up on a pending neighbor.
const ARP_MAX_ATTEMPTS: u8 = 5;

/// Static interface configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetConfig {
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Ipv4Addr,
    pub dns: Option<Ipv4Addr>,
}

/// One received UDP datagram.
#[derive(Debug)]
struct Datagram {
    src: Ipv4Addr,
    src_port: u16,
    data: Vec<u8>,
}

/// Bounded per-port receive queue.
#[derive(Debug, Default)]
struct UdpQueue {
    datagrams: VecDeque<Datagram>,
    bytes: usize,
    tos: u8,
    error: Option<Errno>,
}

impl UdpQueue {
    fn push(&mut self, datagram: Datagram) {
        if datagram.data.len() > UDP_RX_QUEUE_BYTES {
            return;
        }
        while self.datagrams.len() >= UDP_RX_QUEUE_LEN
            || self.bytes + datagram.data.len() > UDP_RX_QUEUE_BYTES
        {
            let Some(oldest) = self.datagrams.pop_front() else {
                break;
            };
            self.bytes -= oldest.data.len();
        }
        self.bytes += datagram.data.len();
        self.datagrams.push_back(datagram);
    }

    fn pop(&mut self) -> Option<Datagram> {
        let datagram = self.datagrams.pop_front()?;
        self.bytes -= datagram.data.len();
        Some(datagram)
    }

    fn is_readable(&self) -> bool {
        !self.datagrams.is_empty()
    }
}

/// Pending ARP resolution state.
#[derive(Clone, Copy, Debug)]
struct PendingArp {
    last_sent_ms: u64,
    attempts: u8,
}

/// Read-only stack counters for future `/proc/net` diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetStats {
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub arp_requests: u64,
    pub arp_replies: u64,
    pub icmp_errors: u64,
}

/// IPv4 stack bound to one device.
pub struct NetStack<D: NetDevice> {
    device: Arc<D>,
    config: NetConfig,
    arp: ArpCache,
    pending_arp: BTreeMap<Ipv4Addr, PendingArp>,
    arp_events: VecDeque<(Ipv4Addr, MacAddr)>,
    udp_sockets: BTreeMap<u16, UdpQueue>,
    tcp_sockets: BTreeMap<u16, TcpConnectionState>,
    tcp_listeners: BTreeMap<u16, TcpListener>,
    icmp: icmp::IcmpSockets,
    next_ephemeral: u16,
    next_seq: u32,
    ip_id: u16,
    now_ms: u64,
    manual_time: bool,
    link_up: bool,
    stats: NetStats,
    rx_buf: Vec<u8>,
}

impl<D: NetDevice> NetStack<D> {
    pub fn new(device: Arc<D>, config: NetConfig) -> Self {
        let rx_len = device
            .mtu()
            .saturating_add(ETH_HEADER_LEN)
            .clamp(ETH_MIN_FRAME_LEN, MAX_FRAME_LEN);
        Self {
            link_up: device.flags().contains(crate::netdev::NetdevFlags::UP),
            device,
            config,
            arp: ArpCache::new().with_timeout(ARP_CACHE_TTL_MS),
            pending_arp: BTreeMap::new(),
            arp_events: VecDeque::new(),
            udp_sockets: BTreeMap::new(),
            tcp_sockets: BTreeMap::new(),
            tcp_listeners: BTreeMap::new(),
            icmp: icmp::IcmpSockets::new(),
            next_ephemeral: EPHEMERAL_PORT_START,
            next_seq: TCP_INITIAL_SEQ,
            ip_id: 1,
            now_ms: 0,
            manual_time: false,
            stats: NetStats::default(),
            rx_buf: vec![0u8; rx_len],
        }
    }

    pub fn config(&self) -> &NetConfig {
        &self.config
    }

    /// Replace the interface configuration (netlink/DHCP updates).
    ///
    /// A changed subnet or gateway invalidates cached neighbors; pending ARP
    /// probes are restarted on demand with the new source address.
    pub fn set_config(&mut self, config: NetConfig) {
        let topology_changed = config.ip != self.config.ip
            || config.prefix_len != self.config.prefix_len
            || config.gateway != self.config.gateway;
        self.config = config;
        if topology_changed {
            self.arp = ArpCache::new().with_timeout(ARP_CACHE_TTL_MS);
            self.pending_arp.clear();
        }
    }

    /// Whether the administrative link state allows transmission.
    pub fn link_up(&self) -> bool {
        self.link_up
    }

    /// Update the administrative link state (netlink `IFF_UP`).
    pub fn set_link_up(&mut self, up: bool) {
        self.link_up = up;
        if !up {
            self.pending_arp.clear();
        }
    }

    /// Insert or refresh a static ARP mapping (netlink neighbor updates).
    pub fn arp_insert(&mut self, ip: Ipv4Addr, mac: MacAddr) -> KernelResult<()> {
        if ip.is_unspecified() || ip.is_multicast() || mac == MacAddr::ZERO {
            return Err(KernelError::InvalidArgument);
        }
        let now = self.now_ms;
        let result = self.arp.insert(ip, mac, now);
        self.pending_arp.remove(&ip);
        result
    }

    /// Remove an ARP mapping (netlink neighbor delete).
    pub fn arp_remove(&mut self, ip: Ipv4Addr) -> bool {
        self.pending_arp.remove(&ip);
        self.arp.remove(ip)
    }

    /// Current stack clock in milliseconds.
    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }

    /// Advance the stack clock manually (host tests and deterministic timers).
    pub fn advance_time_ms(&mut self, delta_ms: u64) {
        self.manual_time = true;
        self.now_ms = self.now_ms.saturating_add(delta_ms);
    }

    /// Set the stack clock manually and enable manual time mode.
    pub fn set_time_ms(&mut self, now_ms: u64) {
        self.manual_time = true;
        self.now_ms = now_ms;
    }

    /// Counter snapshot for diagnostics.
    pub fn stats(&self) -> NetStats {
        self.stats
    }

    /// Bound UDP ports for diagnostics (`/proc/net/udp` future).
    pub fn udp_ports(&self) -> Vec<u16> {
        self.udp_sockets.keys().copied().collect()
    }

    /// Take and clear an asynchronous UDP socket error (ICMP unreachable).
    pub fn udp_take_error(&mut self, port: u16) -> Option<Errno> {
        self.udp_sockets
            .get_mut(&port)
            .and_then(|queue| queue.error.take())
    }

    /// Peek an asynchronous UDP socket error without clearing it.
    pub fn udp_error(&self, port: u16) -> Option<Errno> {
        self.udp_sockets.get(&port).and_then(|queue| queue.error)
    }

    /// Set the IPv4 TOS byte used for UDP datagrams sent from `port`.
    pub fn udp_set_tos(&mut self, port: u16, tos: u8) {
        if let Some(queue) = self.udp_sockets.get_mut(&port) {
            queue.tos = tos;
        }
    }

    pub fn device(&self) -> &Arc<D> {
        &self.device
    }

    /// Borrow the underlying ARP cache.
    pub fn arp_cache(&self) -> &ArpCache {
        &self.arp
    }

    /// Whether a request for `ip` is waiting for a reply.
    pub fn arp_pending(&self, ip: Ipv4Addr) -> bool {
        self.pending_arp.contains_key(&ip)
    }

    /// Pop one notification produced by a processed ARP reply.
    pub fn take_arp_event(&mut self) -> Option<(Ipv4Addr, MacAddr)> {
        self.arp_events.pop_front()
    }

    /// Drain the device once, processing every queued frame without blocking.
    ///
    /// Returns `true` when at least one frame was processed. Callers use that
    /// signal to wake processes waiting for network readiness after releasing
    /// the stack lock.
    pub fn poll(&mut self) -> bool {
        self.poll_with_time(None)
    }

    /// Drain frames and run timers with an explicit millisecond timestamp.
    ///
    /// Host tests use this to drive RTO/keepalive/`TIME_WAIT` timers
    /// deterministically without waiting for wall-clock time.
    pub fn poll_at(&mut self, now_ms: u64) -> bool {
        self.manual_time = true;
        self.poll_with_time(Some(now_ms))
    }

    fn poll_with_time(&mut self, explicit_now: Option<u64>) -> bool {
        self.now_ms = match (explicit_now, self.manual_time) {
            (Some(now), _) => now,
            (None, true) => self.now_ms,
            (None, false) => {
                let system = kernel_core::arch::monotonic_nanos() / 1_000_000;
                if system > 0 {
                    system.max(self.now_ms)
                } else {
                    self.now_ms.saturating_add(1)
                }
            }
        };
        let mut processed = false;
        loop {
            let mut frame = core::mem::take(&mut self.rx_buf);
            let received = self.device.recv(&mut frame);
            let len = match received {
                Ok(Some(len)) if len <= frame.len() => len,
                Ok(Some(_)) | Ok(None) | Err(_) => {
                    self.rx_buf = frame;
                    break;
                }
            };
            processed = true;
            self.stats.rx_frames = self.stats.rx_frames.saturating_add(1);
            self.handle_frame(&frame[..len]);
            self.rx_buf = frame;
        }
        let now = self.now_ms;
        let arp_activity = self.service_arp_pending(now);
        self.flush_tcp_window_updates();
        let timer_activity = self.flush_tcp_timers();
        processed || arp_activity || timer_activity
    }

    /// Retransmit pending ARP requests and expire unanswered ones.
    fn service_arp_pending(&mut self, now_ms: u64) -> bool {
        let mut activity = false;
        let mut expired = Vec::new();
        let mut resend = Vec::new();
        for (ip, pending) in &self.pending_arp {
            let elapsed = now_ms.saturating_sub(pending.last_sent_ms);
            if elapsed < ARP_RETRY_MS {
                continue;
            }
            if pending.attempts >= ARP_MAX_ATTEMPTS {
                expired.push(*ip);
            } else {
                resend.push(*ip);
            }
        }
        for ip in expired {
            self.pending_arp.remove(&ip);
            activity = true;
        }
        for ip in resend {
            if self.send_arp_request(ip).is_ok() {
                if let Some(pending) = self.pending_arp.get_mut(&ip) {
                    pending.last_sent_ms = now_ms;
                    pending.attempts = pending.attempts.saturating_add(1);
                }
                activity = true;
            }
        }
        activity
    }

    /// Resolve `ip`, sending an ARP request on a miss.
    ///
    /// A miss returns [`KernelError::WouldBlock`]; the caller retries after
    /// `poll` has processed the reply.
    pub fn arp_resolve(&mut self, ip: Ipv4Addr) -> KernelResult<MacAddr> {
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(KernelError::InvalidArgument);
        }
        if ip.is_broadcast() {
            return Ok(MacAddr::BROADCAST);
        }
        if ip == self.config.ip || ip.is_loopback() {
            return Ok(self.device.mac());
        }
        if let Some(mac) = self.arp.lookup(ip, self.now_ms) {
            return Ok(mac);
        }
        let now = self.now_ms;
        if let Some(pending) = self.pending_arp.get(&ip)
            && now.saturating_sub(pending.last_sent_ms) < ARP_RETRY_MS
        {
            return Err(KernelError::WouldBlock);
        }
        self.send_arp_request(ip)?;
        self.pending_arp.insert(
            ip,
            PendingArp {
                last_sent_ms: now,
                attempts: 1,
            },
        );
        Err(KernelError::WouldBlock)
    }

    /// Allocate and reserve an ephemeral UDP port.
    pub fn udp_alloc(&mut self) -> KernelResult<u16> {
        let count = usize::from(EPHEMERAL_PORT_END - EPHEMERAL_PORT_START) + 1;
        for _ in 0..count {
            let port = self.next_port();
            if self.udp_sockets.contains_key(&port) {
                continue;
            }
            self.udp_sockets.insert(port, UdpQueue::default());
            return Ok(port);
        }
        Err(KernelError::Abi(Errno::ENOBUFS))
    }

    fn next_port(&mut self) -> u16 {
        let port = self.next_ephemeral;
        self.next_ephemeral = if port == EPHEMERAL_PORT_END {
            EPHEMERAL_PORT_START
        } else {
            port + 1
        };
        port
    }

    /// Bind `port`; fails with `EADDRINUSE` if it is already bound.
    pub fn udp_bind(&mut self, port: u16) -> KernelResult<()> {
        if port == 0 {
            return Err(KernelError::InvalidArgument);
        }
        if self.udp_sockets.contains_key(&port) {
            return Err(KernelError::Abi(Errno::EADDRINUSE));
        }
        self.udp_sockets.insert(port, UdpQueue::default());
        Ok(())
    }

    /// Release `port` and discard its queued datagrams.
    pub fn udp_unbind(&mut self, port: u16) {
        self.udp_sockets.remove(&port);
    }

    /// Send one UDP datagram; the checksum field is left at zero (IPv4).
    ///
    /// If ARP cannot resolve the next hop yet, this sends an ARP request and
    /// returns [`KernelError::WouldBlock`] without buffering `data`.
    pub fn udp_send(
        &mut self,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        data: &[u8],
    ) -> KernelResult<()> {
        if src_port == 0 || dst_port == 0 {
            return Err(KernelError::InvalidArgument);
        }
        if !self.link_up {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        if IPV4_MIN_HEADER_LEN + UDP_HEADER_LEN + data.len() > usize::from(u16::MAX) {
            return Err(KernelError::InvalidArgument);
        }
        let header = UdpHeader::new(src_port, dst_port, data.len())?;
        let mut datagram = vec![0u8; UDP_HEADER_LEN + data.len()];
        header.write_to(&mut datagram)?;
        datagram[UDP_HEADER_LEN..].copy_from_slice(data);

        let tos = self.udp_sockets.get(&src_port).map_or(0, |queue| queue.tos);
        let next_hop = self.next_hop_mac(dst)?;
        self.send_ipv4_tos(next_hop, IPPROTO_UDP, dst, &datagram, tos)
    }

    /// Pop one datagram for `port`, truncated to `buf`.
    ///
    /// Returns `(source, source_port, copied_len)`. An unbound port is
    /// [`KernelError::InvalidArgument`].
    pub fn udp_recv(
        &mut self,
        port: u16,
        buf: &mut [u8],
    ) -> KernelResult<Option<(Ipv4Addr, u16, usize)>> {
        let Some(queue) = self.udp_sockets.get_mut(&port) else {
            return Err(KernelError::InvalidArgument);
        };
        let Some(datagram) = queue.pop() else {
            return Ok(None);
        };
        let len = cmp::min(buf.len(), datagram.data.len());
        buf[..len].copy_from_slice(&datagram.data[..len]);
        Ok(Some((datagram.src, datagram.src_port, len)))
    }

    pub fn udp_readable(&self, port: u16) -> bool {
        self.udp_sockets
            .get(&port)
            .is_some_and(UdpQueue::is_readable)
    }

    fn next_hop_mac(&mut self, dst: Ipv4Addr) -> KernelResult<MacAddr> {
        if dst.is_broadcast() || self.is_subnet_broadcast(dst) {
            return Ok(MacAddr::BROADCAST);
        }
        if dst == self.config.ip || dst.is_loopback() {
            return Ok(self.device.mac());
        }
        let next_hop = if self.is_on_link(dst) {
            dst
        } else if self.config.gateway.is_unspecified() {
            return Err(KernelError::Abi(Errno::ENETUNREACH));
        } else {
            self.config.gateway
        };
        self.arp_resolve(next_hop)
    }

    fn prefix_len(&self) -> u32 {
        u32::from(self.config.prefix_len.min(32))
    }

    fn is_on_link(&self, ip: Ipv4Addr) -> bool {
        let prefix = self.prefix_len();
        if prefix == 0 {
            return false;
        }
        let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
        (ip.to_u32() & mask) == (self.config.ip.to_u32() & mask)
    }

    fn is_subnet_broadcast(&self, ip: Ipv4Addr) -> bool {
        let prefix = self.prefix_len();
        if prefix >= 31 {
            return false;
        }
        let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
        ip == Ipv4Addr::from_u32(self.config.ip.to_u32() | !mask)
    }

    fn accepts_dst(&self, dst: Ipv4Addr) -> bool {
        dst == self.config.ip || dst.is_broadcast() || self.is_subnet_broadcast(dst)
    }

    fn send_arp_request(&mut self, target: Ipv4Addr) -> KernelResult<()> {
        self.stats.arp_requests = self.stats.arp_requests.saturating_add(1);
        let packet = ArpPacket::new(
            ArpOperation::Request,
            self.device.mac(),
            self.config.ip,
            MacAddr::ZERO,
            target,
        );
        let mut buf = [0u8; ArpPacket::LEN];
        packet.write_to(&mut buf)?;
        self.transmit(MacAddr::BROADCAST, ETHERTYPE_ARP, &buf)
    }

    fn send_arp_reply(&mut self, target_hw: MacAddr, target_ip: Ipv4Addr) -> KernelResult<()> {
        self.stats.arp_replies = self.stats.arp_replies.saturating_add(1);
        let packet = ArpPacket::new(
            ArpOperation::Reply,
            self.device.mac(),
            self.config.ip,
            target_hw,
            target_ip,
        );
        let mut buf = [0u8; ArpPacket::LEN];
        packet.write_to(&mut buf)?;
        self.transmit(target_hw, ETHERTYPE_ARP, &buf)
    }

    fn send_ipv4(
        &mut self,
        dst_mac: MacAddr,
        protocol: u8,
        dst: Ipv4Addr,
        payload: &[u8],
    ) -> KernelResult<()> {
        self.send_ipv4_tos(dst_mac, protocol, dst, payload, 0)
    }

    fn send_ipv4_tos(
        &mut self,
        dst_mac: MacAddr,
        protocol: u8,
        dst: Ipv4Addr,
        payload: &[u8],
        tos: u8,
    ) -> KernelResult<()> {
        // Loopback and the interface's own address are delivered locally
        // without touching the NIC, mirroring Linux's local route over `lo`.
        let local = dst.is_loopback() || (self.config.ip != Ipv4Addr::ANY && dst == self.config.ip);
        if !local && !self.link_up {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let src = if dst.is_loopback() {
            dst
        } else {
            self.config.ip
        };
        let mut header = Ipv4Header::new(protocol, DEFAULT_TTL, src, dst, payload.len())?;
        header.tos = tos;
        let total = usize::from(header.total_len);
        if !local && total > self.device.mtu() {
            return Err(KernelError::Abi(Errno::EMSGSIZE));
        }
        header.id = self.ip_id;
        self.ip_id = self.ip_id.wrapping_add(1);
        header.checksum = header.compute_checksum()?;
        let mut packet = vec![0u8; total];
        header.write_to(&mut packet)?;
        packet[IPV4_MIN_HEADER_LEN..].copy_from_slice(payload);
        if local {
            let eth_src = self.device.mac();
            self.handle_ipv4_inner(eth_src, &packet, true);
            return Ok(());
        }
        self.transmit(dst_mac, ETHERTYPE_IPV4, &packet)
    }

    fn transmit(&self, dst: MacAddr, ethertype: u16, payload: &[u8]) -> KernelResult<()> {
        let payload_end = ETH_HEADER_LEN
            .checked_add(payload.len())
            .ok_or(KernelError::InvalidArgument)?;
        let mut frame = vec![0u8; cmp::max(payload_end, ETH_MIN_FRAME_LEN)];
        EthernetHeader::new(dst, self.device.mac(), ethertype).write_to(&mut frame)?;
        frame[ETH_HEADER_LEN..payload_end].copy_from_slice(payload);
        self.device.send(&frame)
    }

    fn handle_frame(&mut self, frame: &[u8]) {
        let Ok((eth, payload)) = EthernetHeader::parse(frame) else {
            return;
        };
        if eth.dst != self.device.mac() && !eth.dst.is_broadcast() {
            return;
        }
        match eth.ethertype {
            ETHERTYPE_ARP => self.handle_arp(eth.src, payload),
            ETHERTYPE_IPV4 => self.handle_ipv4(eth.src, payload),
            _ => {}
        }
    }

    fn handle_arp(&mut self, eth_src: MacAddr, payload: &[u8]) {
        let Ok(packet) = ArpPacket::parse(payload) else {
            return;
        };
        if packet.sender_ip.is_unspecified() || packet.sender_hw == MacAddr::ZERO {
            return;
        }
        let now = self.now_ms;
        let _ = self.arp.insert(packet.sender_ip, packet.sender_hw, now);
        match packet.operation {
            ArpOperation::Request => {
                if packet.target_ip == self.config.ip {
                    let _ = self.send_arp_reply(eth_src, packet.sender_ip);
                }
            }
            ArpOperation::Reply => {
                self.pending_arp.remove(&packet.sender_ip);
                if self.arp_events.len() >= ARP_EVENT_CAPACITY {
                    self.arp_events.pop_front();
                }
                self.arp_events
                    .push_back((packet.sender_ip, packet.sender_hw));
            }
        }
    }

    fn handle_ipv4(&mut self, eth_src: MacAddr, payload: &[u8]) {
        self.handle_ipv4_inner(eth_src, payload, false);
    }

    fn handle_ipv4_inner(&mut self, eth_src: MacAddr, payload: &[u8], local: bool) {
        if !crate::ipv4::verify_header_checksum(payload) {
            return;
        }
        let Ok((header, body)) = Ipv4Header::parse(payload) else {
            return;
        };
        let local_dst = local
            && (header.dst.is_loopback()
                || (self.config.ip != Ipv4Addr::ANY && header.dst == self.config.ip));
        if header.is_fragment()
            || header.src.is_unspecified()
            || header.src.is_broadcast()
            || header.src.is_multicast()
            || (!self.accepts_dst(header.dst) && !local_dst)
        {
            return;
        }
        let total = usize::from(header.total_len);
        let packet = &payload[..total];
        match header.protocol {
            IPPROTO_ICMP => self.handle_icmp(eth_src, &header, packet),
            IPPROTO_UDP => self.handle_udp(header.src, header.dst, body),
            IPPROTO_TCP => self.handle_tcp(eth_src, header.src, header.dst, body),
            _ => {}
        }
    }

    fn handle_udp(&mut self, src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) {
        let Ok((header, data)) = UdpHeader::parse(payload) else {
            return;
        };
        if header.checksum != 0 && !udp_checksum_valid(src, dst, payload, header.len) {
            return;
        }
        let Some(queue) = self.udp_sockets.get_mut(&header.dst_port) else {
            return;
        };
        queue.push(Datagram {
            src,
            src_port: header.src_port,
            data: data.to_vec(),
        });
    }
}

fn udp_checksum_valid(src: Ipv4Addr, dst: Ipv4Addr, datagram: &[u8], udp_len: u16) -> bool {
    let len = usize::from(udp_len);
    if datagram.len() < len {
        return false;
    }
    let mut pseudo = Vec::with_capacity(12 + len);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(IPPROTO_UDP);
    pseudo.extend_from_slice(&udp_len.to_be_bytes());
    pseudo.extend_from_slice(&datagram[..len]);
    checksum::verify_checksum(&pseudo)
}
