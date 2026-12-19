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
//! TCP limits: passive opens queue completed handshakes up to a bounded
//! backlog, but there is no retransmission, no RTT estimation and no dynamic
//! window; the advertised window is fixed and out-of-order segments are
//! acknowledged (which asks the peer to retransmit) but not reassembled.
//! Sequence numbers are tracked for the happy path and malformed/corrupt
//! segments are dropped.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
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
    TCP_RX_QUEUE_BYTES, TCP_WINDOW, TcpAccepted, tcp_checksum,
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

/// IPv4 stack bound to one device.
pub struct NetStack<D: NetDevice> {
    device: Arc<D>,
    config: NetConfig,
    arp: ArpCache,
    pending_arp: BTreeSet<Ipv4Addr>,
    arp_events: VecDeque<(Ipv4Addr, MacAddr)>,
    udp_sockets: BTreeMap<u16, UdpQueue>,
    tcp_sockets: BTreeMap<u16, TcpConnectionState>,
    tcp_listeners: BTreeMap<u16, TcpListener>,
    icmp: icmp::IcmpSockets,
    next_ephemeral: u16,
    next_seq: u32,
    ip_id: u16,
    now: u64,
    rx_buf: Vec<u8>,
}

impl<D: NetDevice> NetStack<D> {
    pub fn new(device: Arc<D>, config: NetConfig) -> Self {
        let rx_len = device
            .mtu()
            .saturating_add(ETH_HEADER_LEN)
            .clamp(ETH_MIN_FRAME_LEN, MAX_FRAME_LEN);
        Self {
            device,
            config,
            arp: ArpCache::new(),
            pending_arp: BTreeSet::new(),
            arp_events: VecDeque::new(),
            udp_sockets: BTreeMap::new(),
            tcp_sockets: BTreeMap::new(),
            tcp_listeners: BTreeMap::new(),
            icmp: icmp::IcmpSockets::new(),
            next_ephemeral: EPHEMERAL_PORT_START,
            next_seq: TCP_INITIAL_SEQ,
            ip_id: 1,
            now: 0,
            rx_buf: vec![0u8; rx_len],
        }
    }

    pub fn config(&self) -> &NetConfig {
        &self.config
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
        self.pending_arp.contains(&ip)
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
        self.now = self.now.wrapping_add(1);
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
            self.handle_frame(&frame[..len]);
            self.rx_buf = frame;
        }
        self.flush_tcp_window_updates();
        processed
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
        if let Some(mac) = self.arp.lookup(ip, self.now) {
            return Ok(mac);
        }
        self.send_arp_request(ip)?;
        self.pending_arp.insert(ip);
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
        if IPV4_MIN_HEADER_LEN + UDP_HEADER_LEN + data.len() > usize::from(u16::MAX) {
            return Err(KernelError::InvalidArgument);
        }
        let header = UdpHeader::new(src_port, dst_port, data.len())?;
        let mut datagram = vec![0u8; UDP_HEADER_LEN + data.len()];
        header.write_to(&mut datagram)?;
        datagram[UDP_HEADER_LEN..].copy_from_slice(data);

        let next_hop = self.next_hop_mac(dst)?;
        self.send_ipv4(next_hop, IPPROTO_UDP, dst, &datagram)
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

    fn send_arp_request(&self, target: Ipv4Addr) -> KernelResult<()> {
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

    fn send_arp_reply(&self, target_hw: MacAddr, target_ip: Ipv4Addr) -> KernelResult<()> {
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
        // Loopback and the interface's own address are delivered locally
        // without touching the NIC, mirroring Linux's local route over `lo`.
        let local = dst.is_loopback() || (self.config.ip != Ipv4Addr::ANY && dst == self.config.ip);
        let src = if dst.is_loopback() {
            dst
        } else {
            self.config.ip
        };
        let mut header = Ipv4Header::new(protocol, DEFAULT_TTL, src, dst, payload.len())?;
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
        let now = self.now;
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
