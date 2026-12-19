//! ICMP echo socket table and packet delivery for [`NetStack`].
//!
//! Two socket kinds share the IPv4/ICMP send and receive path:
//!
//! - `SOCK_DGRAM` ping sockets own a kernel-assigned echo identifier (the
//!   `sockaddr_in` port). Outgoing echo messages get the identifier rewritten
//!   and the checksum recomputed; incoming echo replies are matched by id.
//! - `SOCK_RAW` sockets receive a copy of every accepted ICMP packet including
//!   the IPv4 header and send their payload unchanged.
//!
//! Both queues are bounded; the stack never allocates per-frame state beyond
//! the queued messages.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::cmp;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use super::{EPHEMERAL_PORT_END, EPHEMERAL_PORT_START, NetStack};
use crate::addr::{Ipv4Addr, MacAddr};
use crate::checksum;
use crate::icmp::{ICMP_ECHO_REPLY, ICMP_HEADER_LEN, IcmpHeader};
use crate::ipv4::{IPPROTO_ICMP, Ipv4Header};
use crate::netdev::NetDevice;

/// Maximum messages queued per ICMP socket.
pub const ICMP_RX_QUEUE_LEN: usize = 16;
/// Maximum payload bytes queued per ICMP socket.
pub const ICMP_RX_QUEUE_BYTES: usize = 64 * 1024;

/// ICMP socket semantics selected at creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcmpKind {
    /// `SOCK_DGRAM` ping socket with a kernel-assigned echo identifier.
    Datagram,
    /// `SOCK_RAW` socket receiving complete IPv4 packets.
    Raw,
}

#[derive(Debug)]
struct IcmpMessage {
    src: Ipv4Addr,
    data: Vec<u8>,
}

#[derive(Debug, Default)]
struct IcmpQueue {
    messages: VecDeque<IcmpMessage>,
    bytes: usize,
}

impl IcmpQueue {
    fn push(&mut self, message: IcmpMessage) {
        if message.data.len() > ICMP_RX_QUEUE_BYTES {
            return;
        }
        while self.messages.len() >= ICMP_RX_QUEUE_LEN
            || self.bytes + message.data.len() > ICMP_RX_QUEUE_BYTES
        {
            let Some(oldest) = self.messages.pop_front() else {
                break;
            };
            self.bytes -= oldest.data.len();
        }
        self.bytes += message.data.len();
        self.messages.push_back(message);
    }

    fn pop(&mut self) -> Option<IcmpMessage> {
        let message = self.messages.pop_front()?;
        self.bytes -= message.data.len();
        Some(message)
    }

    fn is_readable(&self) -> bool {
        !self.messages.is_empty()
    }
}

#[derive(Debug)]
struct IcmpSocketState {
    kind: IcmpKind,
    bound_ip: Option<Ipv4Addr>,
    id: Option<u16>,
    queue: IcmpQueue,
}

/// Per-stack ICMP socket table.
#[derive(Debug)]
pub(super) struct IcmpSockets {
    sockets: BTreeMap<u32, IcmpSocketState>,
    next_handle: u32,
    next_id: u16,
}

impl IcmpSockets {
    pub(super) fn new() -> Self {
        Self {
            sockets: BTreeMap::new(),
            next_handle: 1,
            next_id: EPHEMERAL_PORT_START,
        }
    }

    fn open(&mut self, kind: IcmpKind) -> KernelResult<u32> {
        let mut handle = self.next_handle;
        while handle == 0 || self.sockets.contains_key(&handle) {
            handle = handle.wrapping_add(1);
        }
        self.next_handle = handle.wrapping_add(1);
        self.sockets.insert(
            handle,
            IcmpSocketState {
                kind,
                bound_ip: None,
                id: None,
                queue: IcmpQueue::default(),
            },
        );
        Ok(handle)
    }

    fn id_in_use(&self, id: u16) -> bool {
        self.sockets
            .values()
            .any(|state| state.kind == IcmpKind::Datagram && state.id == Some(id))
    }

    fn allocate_id(&mut self) -> KernelResult<u16> {
        let count = usize::from(EPHEMERAL_PORT_END - EPHEMERAL_PORT_START) + 1;
        for _ in 0..count {
            let id = self.next_id;
            self.next_id = if id == EPHEMERAL_PORT_END {
                EPHEMERAL_PORT_START
            } else {
                id + 1
            };
            if id != 0 && !self.id_in_use(id) {
                return Ok(id);
            }
        }
        Err(KernelError::Abi(Errno::ENOBUFS))
    }
}

fn address_matches(bound: Option<Ipv4Addr>, dst: Ipv4Addr) -> bool {
    match bound {
        None => true,
        Some(ip) => ip.is_unspecified() || ip == dst,
    }
}

impl<D: NetDevice> NetStack<D> {
    /// Open an ICMP socket and return its stack handle.
    pub fn icmp_open(&mut self, kind: IcmpKind) -> KernelResult<u32> {
        self.icmp.open(kind)
    }

    /// Release an ICMP socket and discard queued messages.
    pub fn icmp_close(&mut self, handle: u32) {
        self.icmp.sockets.remove(&handle);
    }

    /// Bind an ICMP socket to `ip` and (for datagram sockets) an echo id.
    ///
    /// `ip` must be `0.0.0.0`, the active interface address or a loopback
    /// address. Port/id zero asks for an ephemeral id; raw sockets ignore the
    /// requested port and return zero. A second bind is `EINVAL`.
    pub fn icmp_bind(&mut self, handle: u32, ip: Ipv4Addr, id: u16) -> KernelResult<u16> {
        if !ip.is_unspecified() && ip != self.config.ip && !ip.is_loopback() {
            return Err(KernelError::Abi(Errno::EADDRNOTAVAIL));
        }
        let kind = {
            let state = self
                .icmp
                .sockets
                .get(&handle)
                .ok_or(KernelError::InvalidArgument)?;
            if state.bound_ip.is_some() || state.id.is_some() {
                return Err(KernelError::InvalidArgument);
            }
            state.kind
        };
        match kind {
            IcmpKind::Datagram => {
                let chosen = if id == 0 {
                    self.icmp.allocate_id()?
                } else {
                    if self.icmp.id_in_use(id) {
                        return Err(KernelError::Abi(Errno::EADDRINUSE));
                    }
                    id
                };
                let state = self
                    .icmp
                    .sockets
                    .get_mut(&handle)
                    .ok_or(KernelError::InvalidArgument)?;
                state.bound_ip = Some(ip);
                state.id = Some(chosen);
                Ok(chosen)
            }
            IcmpKind::Raw => {
                let state = self
                    .icmp
                    .sockets
                    .get_mut(&handle)
                    .ok_or(KernelError::InvalidArgument)?;
                state.bound_ip = Some(ip);
                Ok(0)
            }
        }
    }

    /// Send an ICMP message through an open socket.
    ///
    /// Datagram sockets require at least the 8-byte echo header, rewrite the
    /// echo identifier to the socket id and recompute the checksum. Raw
    /// sockets transmit the provided bytes unchanged. A resolution miss sends
    /// an ARP request and returns [`KernelError::WouldBlock`] without buffering
    /// the message; loopback and own-address destinations are delivered
    /// locally.
    pub fn icmp_send(&mut self, handle: u32, dst: Ipv4Addr, data: &[u8]) -> KernelResult<usize> {
        let state = self
            .icmp
            .sockets
            .get(&handle)
            .ok_or(KernelError::InvalidArgument)?;
        let kind = state.kind;
        let payload = match kind {
            IcmpKind::Datagram => {
                let id = state.id.ok_or(KernelError::InvalidArgument)?;
                if data.len() < ICMP_HEADER_LEN {
                    return Err(KernelError::InvalidArgument);
                }
                let mut message = data.to_vec();
                crate::icmp::prepare_ping_message(&mut message, id)?;
                message
            }
            IcmpKind::Raw => data.to_vec(),
        };
        if IPV4_MIN_LEN + payload.len() > usize::from(u16::MAX) {
            return Err(KernelError::InvalidArgument);
        }
        if !self.link_up {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let next_hop = self.next_hop_mac(dst)?;
        self.send_ipv4(next_hop, IPPROTO_ICMP, dst, &payload)?;
        Ok(data.len())
    }

    /// Pop one queued ICMP message, truncated to `buf`.
    ///
    /// Returns `(source, copied_len, original_len)`. Raw sockets return the
    /// IPv4 header followed by the ICMP message; datagram ping sockets return
    /// only the ICMP message.
    pub fn icmp_recv(
        &mut self,
        handle: u32,
        buf: &mut [u8],
    ) -> KernelResult<Option<(Ipv4Addr, usize, usize)>> {
        let state = self
            .icmp
            .sockets
            .get_mut(&handle)
            .ok_or(KernelError::InvalidArgument)?;
        let Some(message) = state.queue.pop() else {
            return Ok(None);
        };
        let original = message.data.len();
        let copied = cmp::min(buf.len(), original);
        buf[..copied].copy_from_slice(&message.data[..copied]);
        Ok(Some((message.src, copied, original)))
    }

    /// Whether an ICMP socket has queued messages.
    pub fn icmp_readable(&self, handle: u32) -> bool {
        self.icmp
            .sockets
            .get(&handle)
            .is_some_and(|state| state.queue.is_readable())
    }

    /// Handle one accepted IPv4/ICMP packet for the ICMP socket table.
    ///
    /// The packet checksum is validated first; raw sockets get a copy of the
    /// complete IPv4 packet, datagram sockets get echo replies matching their
    /// identifier, and echo requests are answered as before.
    pub(super) fn handle_icmp(&mut self, eth_src: MacAddr, header: &Ipv4Header, packet: &[u8]) {
        let total = usize::from(header.total_len);
        if packet.len() < total || header.header_len() > total {
            return;
        }
        let body = &packet[header.header_len()..total];
        if body.len() < ICMP_HEADER_LEN || !checksum::verify_checksum(body) {
            return;
        }
        let Ok((icmp, _)) = IcmpHeader::parse(body) else {
            return;
        };
        let mut raw_frame: Option<Vec<u8>> = None;
        for state in self.icmp.sockets.values_mut() {
            if state.kind != IcmpKind::Raw || !address_matches(state.bound_ip, header.dst) {
                continue;
            }
            let frame = raw_frame.get_or_insert_with(|| packet[..total].to_vec());
            state.queue.push(IcmpMessage {
                src: header.src,
                data: frame.clone(),
            });
        }
        if icmp.is_echo_reply() {
            for state in self.icmp.sockets.values_mut() {
                if state.kind != IcmpKind::Datagram
                    || state.id != Some(icmp.id)
                    || !address_matches(state.bound_ip, header.dst)
                {
                    continue;
                }
                state.queue.push(IcmpMessage {
                    src: header.src,
                    data: body.to_vec(),
                });
                break;
            }
            return;
        }
        if icmp.is_echo_request() {
            let mut reply = body.to_vec();
            reply[0] = ICMP_ECHO_REPLY;
            reply[1] = 0;
            reply[2..4].fill(0);
            let csum = checksum::internet_checksum(&reply);
            reply[2..4].copy_from_slice(&csum.to_be_bytes());
            let _ = self.send_ipv4(eth_src, IPPROTO_ICMP, header.src, &reply);
            return;
        }
        // ICMP destination-unreachable and time-exceeded carry the original
        // IPv4 header plus at least the first eight transport bytes.
        if matches!(icmp.kind, 3 | 11) && body.len() >= ICMP_HEADER_LEN + 8 {
            self.stats.icmp_errors = self.stats.icmp_errors.saturating_add(1);
            self.handle_icmp_error(icmp.kind, icmp.code, &body[ICMP_HEADER_LEN..]);
        }
    }
}

const IPV4_MIN_LEN: usize = crate::ipv4::IPV4_MIN_HEADER_LEN;
