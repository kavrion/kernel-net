//! netlink messages and sockets.
//!
//! This module defines the wire header, alignment rules and length validation
//! that every family shares, plus the [`NetlinkSocket`] state behind
//! `socket(AF_NETLINK, ...)`. `NETLINK_ROUTE` remains receive-empty and
//! discard-only. `NETLINK_KOBJECT_UEVENT` adds a bounded per-socket queue,
//! multicast delivery to every bound member of the kernel group and the
//! raw uevent payload format consumed by udev/systemd:
//!
//! ```text
//! action@devpath\0ACTION=...\0DEVPATH=/devices/...\0SUBSYSTEM=...\0...\0\0
//! ```
//!
//! The payload carries no `nlmsghdr`; each property is NUL-terminated and a
//! final NUL closes the environment, as in the Linux kernel. The queue holds
//! at most [`MAX_QUEUED_MESSAGES`] datagrams and [`MAX_QUEUED_BYTES`] bytes;
//! a message that would exceed either bound is dropped and counted in the
//! socket overflow counter so uevent ordering is never rewritten.
//!
//! `recv` never blocks: an empty queue reports `EAGAIN` and the caller retries
//! after `poll` says the socket is readable. `send` keeps the discard-only
//! behavior for both families. The inventory replay performed when a socket
//! binds the kernel group lives in the `kernel` crate, which owns the device
//! registries.

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

/// `AF_NETLINK`.
pub const AF_NETLINK: u16 = 16;
/// `NETLINK_ROUTE`.
pub const NETLINK_ROUTE: u32 = 0;
/// `NETLINK_KOBJECT_UEVENT`.
pub const NETLINK_KOBJECT_UEVENT: u32 = 15;
/// `sizeof(struct sockaddr_nl)`.
pub const SOCKADDR_NL_LEN: usize = 12;

/// netlink alignment granularity.
pub const NLMSG_ALIGNTO: usize = 4;
/// Fixed netlink message header length.
pub const NLMSG_HDRLEN: usize = 16;
/// netlink attribute alignment granularity.
pub const NLA_ALIGNTO: usize = 4;
/// Fixed netlink attribute header length.
pub const NLA_HDRLEN: usize = 4;

pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLMSG_OVERRUN: u16 = 4;
pub const NLMSG_MIN_TYPE: u16 = 16;
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;

/// Round `len` up to the netlink alignment.
pub fn align(len: usize) -> usize {
    (len + NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1)
}

/// `nlmsghdr` for the current ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NlMsgHeader {
    pub len: u32,
    pub msg_type: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
}

impl NlMsgHeader {
    pub const LEN: usize = NLMSG_HDRLEN;

    pub fn new(msg_type: u16, flags: NlMsgFlags, seq: u32, pid: u32) -> Self {
        Self {
            len: NLMSG_HDRLEN as u32,
            msg_type,
            flags: flags.bits(),
            seq,
            pid,
        }
    }

    pub fn write_to(&self, buf: &mut [u8]) -> KernelResult<()> {
        if buf.len() < NLMSG_HDRLEN {
            return Err(KernelError::InvalidArgument);
        }
        if self.len < NLMSG_HDRLEN as u32 {
            return Err(KernelError::InvalidArgument);
        }
        buf[0..4].copy_from_slice(&self.len.to_le_bytes());
        buf[4..6].copy_from_slice(&self.msg_type.to_le_bytes());
        buf[6..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..12].copy_from_slice(&self.seq.to_le_bytes());
        buf[12..16].copy_from_slice(&self.pid.to_le_bytes());
        Ok(())
    }
}

/// `nlmsg_flags`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NlMsgFlags(pub u16);

impl NlMsgFlags {
    pub const REQUEST: Self = Self(0x01);
    pub const MULTI: Self = Self(0x02);
    pub const ACK: Self = Self(0x04);
    pub const ECHO: Self = Self(0x08);
    pub const DUMP_INTR: Self = Self(0x10);
    pub const DUMP_FILTERED: Self = Self(0x20);
    pub const ROOT: Self = Self(0x100);
    pub const MATCH: Self = Self(0x200);

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn bits(self) -> u16 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl core::ops::BitOr for NlMsgFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

/// A validated netlink message view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetlinkMessage<'a> {
    pub header: NlMsgHeader,
    pub payload: &'a [u8],
}

impl<'a> NetlinkMessage<'a> {
    pub fn parse(buf: &'a [u8]) -> KernelResult<Self> {
        if buf.len() < NLMSG_HDRLEN {
            return Err(KernelError::InvalidArgument);
        }
        let header = NlMsgHeader {
            len: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            msg_type: u16::from_le_bytes([buf[4], buf[5]]),
            flags: u16::from_le_bytes([buf[6], buf[7]]),
            seq: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            pid: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
        };
        let total = header.len as usize;
        if total < NLMSG_HDRLEN || total > buf.len() {
            return Err(KernelError::InvalidArgument);
        }
        Ok(Self {
            header,
            payload: &buf[NLMSG_HDRLEN..total],
        })
    }
}

/// `nlattr` header.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NlAttrHeader {
    pub len: u16,
    pub attr_type: u16,
}

impl NlAttrHeader {
    pub const LEN: usize = NLA_HDRLEN;

    /// Parse an attribute header and its payload.
    pub fn parse(buf: &[u8]) -> KernelResult<(Self, &[u8])> {
        if buf.len() < NLA_HDRLEN {
            return Err(KernelError::InvalidArgument);
        }
        let header = Self {
            len: u16::from_le_bytes([buf[0], buf[1]]),
            attr_type: u16::from_le_bytes([buf[2], buf[3]]),
        };
        let total = usize::from(header.len);
        if total < NLA_HDRLEN || total > buf.len() {
            return Err(KernelError::InvalidArgument);
        }
        Ok((header, &buf[NLA_HDRLEN..total]))
    }

    /// Length of this attribute including alignment padding.
    pub fn aligned_len(&self) -> usize {
        align(usize::from(self.len))
    }
}

/// netlink protocol selected by the third `socket(2)` argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetlinkProtocol {
    /// `NETLINK_ROUTE` (protocol 0).
    Route,
    /// `NETLINK_KOBJECT_UEVENT` (protocol 15).
    KobjectUevent,
}

impl NetlinkProtocol {
    /// Decode a `socket(2)` protocol number; other protocols are unsupported.
    pub const fn from_raw(protocol: u32) -> Option<Self> {
        match protocol {
            NETLINK_ROUTE => Some(Self::Route),
            NETLINK_KOBJECT_UEVENT => Some(Self::KobjectUevent),
            _ => None,
        }
    }

    /// Raw protocol number used by `SO_PROTOCOL` and `socket(2)`.
    pub const fn raw(self) -> u32 {
        match self {
            Self::Route => NETLINK_ROUTE,
            Self::KobjectUevent => NETLINK_KOBJECT_UEVENT,
        }
    }
}

/// Datagram semantics of the descriptor (`SOCK_RAW` or `SOCK_DGRAM`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetlinkSocketType {
    /// `SOCK_RAW`.
    Raw,
    /// `SOCK_DGRAM`.
    Datagram,
}

impl NetlinkSocketType {
    /// Raw `SOCK_*` value reported by `SO_TYPE`.
    pub const fn raw(self) -> u32 {
        match self {
            Self::Raw => 3,
            Self::Datagram => 2,
        }
    }
}

/// `struct sockaddr_nl` bytes in host order.
///
/// The kernel only requires the length and family; `nl_pad` is ignored and
/// always encoded as zero. `pid` and `groups` are copied verbatim.
pub fn decode_sockaddr_nl(bytes: &[u8]) -> KernelResult<(u32, u32)> {
    if bytes.len() < SOCKADDR_NL_LEN {
        return Err(KernelError::InvalidArgument);
    }
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    if family != AF_NETLINK {
        return Err(KernelError::InvalidArgument);
    }
    let pid = u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let groups = u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    Ok((pid, groups))
}

/// Encode a `sockaddr_nl` with a zero pad field.
pub fn encode_sockaddr_nl(pid: u32, groups: u32) -> [u8; SOCKADDR_NL_LEN] {
    let mut bytes = [0u8; SOCKADDR_NL_LEN];
    bytes[0..2].copy_from_slice(&AF_NETLINK.to_ne_bytes());
    bytes[4..8].copy_from_slice(&pid.to_ne_bytes());
    bytes[8..12].copy_from_slice(&groups.to_ne_bytes());
    bytes
}

/// Next kernel-assigned port id for `bind(pid = 0)`.
///
/// Linux derives the id from the calling process; here a per-kernel counter
/// keeps the value unique and non-zero without depending on the scheduler.
static NEXT_PORT_ID: AtomicU32 = AtomicU32::new(1);

fn allocate_port_id() -> u32 {
    loop {
        let id = NEXT_PORT_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

/// Subscription group of `NETLINK_KOBJECT_UEVENT` used by udev.
///
/// Linux names group 1 `KERNEL`; it is the only accepted group for the uevent
/// family because the kernel never sends to user-created groups.
pub const KOBJECT_UEVENT_KERNEL_GROUP: u32 = 1;
/// Accepted group mask for `NETLINK_KOBJECT_UEVENT`.
pub const KOBJECT_UEVENT_GROUPS: u32 = KOBJECT_UEVENT_KERNEL_GROUP;

/// Datagrams kept per socket before new events are counted as overflow.
pub const MAX_QUEUED_MESSAGES: usize = 64;
/// Payload bytes kept per socket before new events are counted as overflow.
pub const MAX_QUEUED_BYTES: usize = 64 * 1024;

/// Per-socket event queue shared by duplicated descriptors.
#[derive(Debug, Default)]
struct Queue {
    messages: VecDeque<Vec<u8>>,
    bytes: usize,
    overflow: u64,
}

impl Queue {
    /// Append one datagram, dropping it when either bound would be exceeded.
    ///
    /// Dropping the newest message preserves the order already queued for
    /// udev; the overflow counter lets a future phase report `NLMSG_OVERRUN`.
    fn push(&mut self, message: Vec<u8>) -> bool {
        if message.is_empty() {
            return false;
        }
        if self.messages.len() >= MAX_QUEUED_MESSAGES
            || self.bytes.saturating_add(message.len()) > MAX_QUEUED_BYTES
        {
            self.overflow = self.overflow.saturating_add(1);
            return false;
        }
        self.bytes += message.len();
        self.messages.push_back(message);
        true
    }

    /// Pop one datagram and copy up to `buf.len()` bytes (truncating it).
    fn pop(&mut self, buf: &mut [u8]) -> Option<usize> {
        let message = self.messages.pop_front()?;
        self.bytes = self.bytes.saturating_sub(message.len());
        let copied = message.len().min(buf.len());
        buf[..copied].copy_from_slice(&message[..copied]);
        Some(copied)
    }

    fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }
}

/// Bind and queue state shared by every duplicate of a netlink descriptor.
#[derive(Debug, Default)]
struct State {
    local: Option<(u32, u32)>,
    nonblock: bool,
    queue: Queue,
}

/// State behind one kernel socket; several descriptors may share it.
struct Shared {
    /// Unique registration id, independent of the user-visible port id.
    id: u32,
    protocol: NetlinkProtocol,
    socket_type: NetlinkSocketType,
    state: SpinLock<State>,
}

/// Next internal socket id used to deduplicate multicast registrations.
static NEXT_SOCKET_ID: AtomicU32 = AtomicU32::new(1);

/// Live `NETLINK_KOBJECT_UEVENT` subscribers, pruned lazily.
static SUBSCRIBERS: SpinLock<Vec<(u32, Weak<Shared>)>> = SpinLock::new(Vec::new());

impl Drop for Shared {
    fn drop(&mut self) {
        let mut registry = SUBSCRIBERS.lock();
        registry.retain(|(id, weak)| *id != self.id && weak.strong_count() > 0);
    }
}

fn allocate_socket_id() -> u32 {
    loop {
        let id = NEXT_SOCKET_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

/// Deliver `message` to every socket bound to the uevent kernel group.
///
/// Returns the number of sockets that accepted the datagram. Sockets whose
/// queue is full are counted in their own overflow counter and do not stop
/// delivery to the rest.
pub fn broadcast_uevent(message: &[u8]) -> usize {
    if message.is_empty() {
        return 0;
    }
    let subscribers = {
        let mut registry = SUBSCRIBERS.lock();
        let mut live = Vec::new();
        registry.retain(|(_, weak)| match weak.upgrade() {
            Some(shared) => {
                live.push(shared);
                true
            }
            None => false,
        });
        live
    };
    let mut delivered = 0;
    for shared in subscribers {
        if shared.protocol != NetlinkProtocol::KobjectUevent {
            continue;
        }
        let mut state = shared.state.lock();
        let subscribed = state
            .local
            .is_some_and(|(_, groups)| groups & KOBJECT_UEVENT_KERNEL_GROUP != 0);
        if subscribed && state.queue.push(message.to_vec()) {
            delivered += 1;
        }
    }
    delivered
}

/// `AF_NETLINK` socket state.
///
/// `NETLINK_ROUTE` validates destinations and discards every datagram; its
/// queue stays empty, so `recv` reports `EAGAIN`. `NETLINK_KOBJECT_UEVENT`
/// queues raw uevent payloads pushed by the kernel and can be bound to the
/// kernel multicast group.
pub struct NetlinkSocket {
    shared: Arc<Shared>,
}

impl NetlinkSocket {
    /// Create an unbound netlink socket.
    pub fn new(protocol: NetlinkProtocol, socket_type: NetlinkSocketType) -> Self {
        Self {
            shared: Arc::new(Shared {
                id: allocate_socket_id(),
                protocol,
                socket_type,
                state: SpinLock::new(State::default()),
            }),
        }
    }

    /// Protocol selected at creation.
    pub fn protocol(&self) -> NetlinkProtocol {
        self.shared.protocol
    }

    /// `SOCK_RAW`/`SOCK_DGRAM` selected at creation.
    pub fn socket_type(&self) -> NetlinkSocketType {
        self.shared.socket_type
    }

    /// Bind a port id and multicast group mask.
    ///
    /// A zero `pid` asks the kernel for a unique port id. Rebinding keeps the
    /// assigned id when `pid` is zero and updates `groups`; a different
    /// non-zero `pid` on an already bound socket is `EINVAL`. For
    /// `NETLINK_KOBJECT_UEVENT` only the kernel group (mask `1`) is accepted
    /// and a zero mask unsubscribes the socket; `NETLINK_ROUTE` stores any
    /// mask because the kernel never delivers route multicast in this phase.
    pub fn bind(&self, pid: u32, groups: u32) -> KernelResult<()> {
        if self.shared.protocol == NetlinkProtocol::KobjectUevent
            && groups & !KOBJECT_UEVENT_GROUPS != 0
        {
            return Err(KernelError::InvalidArgument);
        }
        {
            let mut state = self.shared.state.lock();
            let pid = match state.local {
                Some((bound, _)) if pid == 0 => bound,
                Some((bound, _)) if pid != bound => return Err(KernelError::InvalidArgument),
                _ if pid == 0 => allocate_port_id(),
                _ => pid,
            };
            state.local = Some((pid, groups));
        }
        self.sync_subscription(groups);
        Ok(())
    }

    /// Register or remove this socket from the uevent multicast registry.
    fn sync_subscription(&self, groups: u32) {
        if self.shared.protocol != NetlinkProtocol::KobjectUevent {
            return;
        }
        let mut registry = SUBSCRIBERS.lock();
        registry.retain(|(id, weak)| *id != self.shared.id && weak.strong_count() > 0);
        if groups & KOBJECT_UEVENT_KERNEL_GROUP != 0 {
            registry.push((self.shared.id, Arc::downgrade(&self.shared)));
        }
    }

    /// Bound `(pid, groups)`, or `None` before `bind`.
    pub fn local_addr(&self) -> Option<(u32, u32)> {
        self.shared.state.lock().local
    }

    /// Whether blocking reads should report `EAGAIN` instead of waiting.
    pub fn nonblock(&self) -> bool {
        self.shared.state.lock().nonblock
    }

    /// Store the descriptor's `O_NONBLOCK`/`SOCK_NONBLOCK` state.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.shared.state.lock().nonblock = nonblock;
    }

    /// Validate a destination and discard the datagram.
    ///
    /// Sends to the kernel (`pid = 0`) and to any unicast port are accepted and
    /// dropped. A non-zero multicast group mask needs `CAP_NET_ADMIN` on
    /// Linux, so it returns `EPERM` here. `NETLINK_KOBJECT_UEVENT` only emits
    /// kernel-to-user events in this phase.
    pub fn send_to(&self, _pid: u32, groups: u32) -> KernelResult<()> {
        if groups != 0 {
            return Err(KernelError::Abi(Errno::EPERM));
        }
        Ok(())
    }

    /// Queue one raw uevent payload for this socket.
    ///
    /// The payload carries no `nlmsghdr`: `action@devpath\0KEY=value\0...`.
    /// Returns `false` for a non-uevent socket, an empty message or a full
    /// queue; a full queue increments the overflow counter. `NETLINK_ROUTE`
    /// never accepts queued events so the families are not mixed.
    pub fn push_event(&self, message: Vec<u8>) -> bool {
        if self.shared.protocol != NetlinkProtocol::KobjectUevent {
            return false;
        }
        self.shared.state.lock().queue.push(message)
    }

    /// Pop one datagram, copying up to `buf.len()` bytes.
    ///
    /// A datagram longer than `buf` is truncated and the rest is discarded,
    /// matching datagram sockets. An empty queue reports
    /// [`KernelError::WouldBlock`] (`EAGAIN`) in both blocking and
    /// non-blocking modes; the descriptor layer retries after `poll`.
    pub fn recv(&self, buf: &mut [u8]) -> KernelResult<usize> {
        self.shared
            .state
            .lock()
            .queue
            .pop(buf)
            .ok_or(KernelError::WouldBlock)
    }

    /// Whether at least one datagram is queued.
    pub fn readable(&self) -> bool {
        !self.shared.state.lock().queue.is_empty()
    }

    /// Writes are accepted and discarded, so the socket is always writable.
    pub fn writable(&self) -> bool {
        true
    }

    /// Number of events dropped because the queue was full.
    pub fn overflow_count(&self) -> u64 {
        self.shared.state.lock().queue.overflow
    }

    /// Number of datagrams currently queued.
    pub fn queued_messages(&self) -> usize {
        self.shared.state.lock().queue.messages.len()
    }
}

#[cfg(test)]
mod tests;
