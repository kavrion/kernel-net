//! Netlink socket state, bounded queues and the bound-socket registry.
//!
//! Every `NetlinkSocket` shares one [`Shared`] state between duplicate
//! descriptors. Binding registers the socket in a global [`REGISTRY`] keyed by
//! protocol and port id; user-to-user unicast resolves the destination through
//! that table, while multicast and kernel uevents walk the sockets subscribed
//! to the requested groups.
//!
//! Queue entries keep the payload plus the sender metadata needed by
//! `recvmsg(2)`: the netlink source port id, the destination group mask and
//! the `struct ucred` credentials. The queue is bounded by both message count
//! and byte count; overflow drops the newest datagram and increments the
//! socket counter. Sends never block.

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use kernel_abi::Errno;
use kernel_abi::structs::Ucred;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::{
    KOBJECT_UEVENT_GROUPS, KOBJECT_UEVENT_KERNEL_GROUP, NetlinkProtocol, NetlinkSocketType,
};

/// Datagrams kept per socket before new events are counted as overflow.
pub const MAX_QUEUED_MESSAGES: usize = 64;
/// Payload bytes kept per socket before new events are counted as overflow.
pub const MAX_QUEUED_BYTES: usize = 64 * 1024;

/// One queued netlink datagram with its delivery metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Datagram {
    payload: Vec<u8>,
    /// Netlink port id of the sender (zero for kernel events).
    source_pid: u32,
    /// Destination group mask reported as `nl_groups` to the receiver.
    source_groups: u32,
    /// Process credentials attached as `SCM_CREDENTIALS`.
    creds: Ucred,
}

/// Datagram returned by [`NetlinkSocket::recv_message`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetlinkReceived {
    /// Bytes copied into the caller buffer (truncated to its length).
    pub len: usize,
    /// Whether the datagram was longer than the caller buffer.
    pub truncated: bool,
    /// Sender netlink port id.
    pub source_pid: u32,
    /// Destination group mask (zero for unicast, bit mask for multicast).
    pub source_groups: u32,
    /// Sender credentials (kernel events use pid/uid/gid zero).
    pub creds: Ucred,
}

/// Per-socket event queue shared by duplicated descriptors.
#[derive(Debug, Default)]
struct Queue {
    messages: VecDeque<Datagram>,
    bytes: usize,
    overflow: u64,
}

impl Queue {
    /// Append one datagram, dropping it when either bound would be exceeded.
    fn push(&mut self, datagram: Datagram) -> bool {
        let length = datagram.payload.len();
        if length == 0 {
            return false;
        }
        if self.messages.len() >= MAX_QUEUED_MESSAGES
            || self.bytes.saturating_add(length) > MAX_QUEUED_BYTES
        {
            self.overflow = self.overflow.saturating_add(1);
            return false;
        }
        self.bytes += length;
        self.messages.push_back(datagram);
        true
    }

    /// Pop one datagram and copy up to `buf.len()` bytes (truncating it).
    fn pop(&mut self, buf: &mut [u8]) -> Option<NetlinkReceived> {
        let datagram = self.messages.pop_front()?;
        let original_len = datagram.payload.len();
        self.bytes = self.bytes.saturating_sub(original_len);
        let copied = original_len.min(buf.len());
        buf[..copied].copy_from_slice(&datagram.payload[..copied]);
        Some(NetlinkReceived {
            len: copied,
            truncated: original_len > copied,
            source_pid: datagram.source_pid,
            source_groups: datagram.source_groups,
            creds: datagram.creds,
        })
    }

    /// Length of the oldest datagram without removing it.
    fn peek_len(&self) -> Option<usize> {
        self.messages.front().map(|datagram| datagram.payload.len())
    }

    fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }
}

/// Bind and queue state shared by every duplicate of a netlink descriptor.
#[derive(Debug, Default)]
struct State {
    local: Option<(u32, u32)>,
    /// Multicast membership mask kept before bind; a later bind overwrites
    /// it with the requested `nl_groups` exactly like Linux, while autobind
    /// preserves it.
    memberships: u32,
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

/// One bound socket in the per-protocol port-id registry.
struct Entry {
    protocol: NetlinkProtocol,
    id: u32,
    pid: u32,
    weak: Weak<Shared>,
}

/// Next internal socket id used for registry identity.
static NEXT_SOCKET_ID: AtomicU32 = AtomicU32::new(1);

/// Next kernel-assigned port id for `bind(pid = 0)` and autobind on send.
static NEXT_PORT_ID: AtomicU32 = AtomicU32::new(1);

/// Live bound sockets, pruned lazily when descriptors are dropped.
static REGISTRY: SpinLock<Vec<Entry>> = SpinLock::new(Vec::new());

impl Drop for Shared {
    fn drop(&mut self) {
        let mut registry = REGISTRY.lock();
        registry.retain(|entry| entry.id != self.id && entry.weak.strong_count() > 0);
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

fn allocate_port_id() -> u32 {
    loop {
        let id = NEXT_PORT_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

/// Snapshot live registry entries, pruning dead weak references.
///
/// The returned `Arc` clones are built before the registry lock is dropped so
/// no `Shared::drop` can run while the registry is locked.
fn snapshot_registry(protocol: Option<NetlinkProtocol>) -> Vec<(u32, u32, Arc<Shared>)> {
    let mut registry = REGISTRY.lock();
    let mut live = Vec::new();
    registry.retain(|entry| {
        if entry.weak.strong_count() == 0 {
            return false;
        }
        if protocol.is_none_or(|wanted| wanted == entry.protocol)
            && let Some(shared) = entry.weak.upgrade()
        {
            live.push((entry.id, entry.pid, shared));
        }
        true
    });
    live
}

/// Look up one bound socket by protocol and port id.
fn lookup_bound(protocol: NetlinkProtocol, pid: u32) -> Option<Arc<Shared>> {
    let registry = REGISTRY.lock();
    for entry in registry.iter() {
        if entry.protocol == protocol
            && entry.pid == pid
            && entry.weak.strong_count() > 0
            && let Some(shared) = entry.weak.upgrade()
        {
            return Some(shared);
        }
    }
    None
}

fn port_id_taken(registry: &[Entry], protocol: NetlinkProtocol, pid: u32, own_id: u32) -> bool {
    registry.iter().any(|entry| {
        entry.protocol == protocol
            && entry.pid == pid
            && entry.id != own_id
            && entry.weak.strong_count() > 0
    })
}

fn broadcast_group_message(protocol: NetlinkProtocol, group_bit: u32, message: &[u8]) -> usize {
    if message.is_empty() || group_bit == 0 {
        return 0;
    }
    let subscribers = snapshot_registry(Some(protocol));
    let mut delivered = 0;
    for (_, _, shared) in subscribers {
        let mut state = shared.state.lock();
        let subscribed = state
            .local
            .is_some_and(|(_, groups)| groups & group_bit != 0);
        if !subscribed {
            continue;
        }
        let datagram = Datagram {
            payload: message.to_vec(),
            source_pid: 0,
            source_groups: group_bit,
            creds: Ucred::default(),
        };
        if state.queue.push(datagram) {
            delivered += 1;
        }
    }
    delivered
}

/// Deliver `message` to every socket bound to the uevent kernel group.
///
/// Only group 1 (`KOBJECT_UEVENT_KERNEL_GROUP`) receives kernel uevents, as in
/// Linux; group 2 is reserved for userspace udev messages. Returns the number
/// of sockets that accepted the datagram. Sockets whose queue is full are
/// counted in their own overflow counter and do not stop delivery to the rest.
pub fn broadcast_uevent(message: &[u8]) -> usize {
    broadcast_group_message(
        NetlinkProtocol::KobjectUevent,
        KOBJECT_UEVENT_KERNEL_GROUP,
        message,
    )
}

/// Deliver a kernel route notification to sockets subscribed to `group`.
///
/// `group` is the Linux 1-based rtnetlink multicast group number
/// (`RTNLGRP_LINK`, `RTNLGRP_IPV4_IFADDR`, ...); it is mapped to the socket
/// membership bit mask. Kernel route messages report source pid 0 and zero
/// credentials. Returns the number of sockets that accepted the datagram.
pub(crate) fn broadcast_route_message(group: u32, message: &[u8]) -> usize {
    if !(1..=32).contains(&group) {
        return 0;
    }
    let group_bit = 1u32 << (group - 1);
    broadcast_group_message(NetlinkProtocol::Route, group_bit, message)
}

/// `AF_NETLINK` socket state.
///
/// `NETLINK_ROUTE` and `NETLINK_KOBJECT_UEVENT` share the bind registry,
/// bounded queues and user-to-user delivery. `NETLINK_KOBJECT_UEVENT` accepts
/// group masks with the kernel group (1) and the udev group (2); kernel
/// uevents are broadcast only to group 1.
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
    /// non-zero `pid` on an already bound socket is `EINVAL`. Binding a port
    /// id already owned by another socket of the same protocol is
    /// `EADDRINUSE`. `NETLINK_KOBJECT_UEVENT` accepts masks within
    /// [`KOBJECT_UEVENT_GROUPS`] (group 1 kernel, group 2 udev and `3`);
    /// `NETLINK_ROUTE` stores any mask.
    pub fn bind(&self, pid: u32, groups: u32) -> KernelResult<()> {
        if self.shared.protocol == NetlinkProtocol::KobjectUevent
            && groups & !KOBJECT_UEVENT_GROUPS != 0
        {
            return Err(KernelError::InvalidArgument);
        }
        let mut registry = REGISTRY.lock();
        let mut state = self.shared.state.lock();
        let assigned = match state.local {
            Some((bound, _)) if pid == 0 => bound,
            Some((bound, _)) if pid == bound => bound,
            Some((_, _)) => return Err(KernelError::InvalidArgument),
            None if pid == 0 => loop {
                let candidate = allocate_port_id();
                if !port_id_taken(&registry, self.shared.protocol, candidate, self.shared.id) {
                    break candidate;
                }
            },
            None => {
                if port_id_taken(&registry, self.shared.protocol, pid, self.shared.id) {
                    return Err(KernelError::Abi(Errno::EADDRINUSE));
                }
                pid
            }
        };
        state.local = Some((assigned, groups));
        state.memberships = groups;
        registry.retain(|entry| entry.id != self.shared.id && entry.weak.strong_count() > 0);
        registry.push(Entry {
            protocol: self.shared.protocol,
            id: self.shared.id,
            pid: assigned,
            weak: Arc::downgrade(&self.shared),
        });
        Ok(())
    }

    /// Ensure the socket has a port id, auto-binding group zero if needed.
    fn ensure_bound(&self) -> KernelResult<u32> {
        let memberships = {
            let state = self.shared.state.lock();
            if let Some((pid, _)) = state.local {
                return Ok(pid);
            }
            state.memberships
        };
        self.bind(0, memberships)?;
        self.shared
            .state
            .lock()
            .local
            .map(|(pid, _)| pid)
            .ok_or(KernelError::InvalidArgument)
    }

    /// Join or leave one multicast group (`NETLINK_ADD_MEMBERSHIP`/
    /// `NETLINK_DROP_MEMBERSHIP`).
    ///
    /// `group` is the Linux 1-based group number. `NETLINK_KOBJECT_UEVENT`
    /// only accepts the kernel (1) and udev (2) groups. Membership updates
    /// are stored even before bind (as in Linux); a later explicit bind
    /// replaces the mask with its `nl_groups`, while autobind on send keeps it.
    pub fn set_membership(&self, group: u32, add: bool) -> KernelResult<()> {
        if !(1..=32).contains(&group) {
            return Err(KernelError::InvalidArgument);
        }
        let bit = 1u32 << (group - 1);
        if self.shared.protocol == NetlinkProtocol::KobjectUevent
            && bit & !KOBJECT_UEVENT_GROUPS != 0
        {
            return Err(KernelError::InvalidArgument);
        }
        let mut state = self.shared.state.lock();
        state.memberships = if add {
            state.memberships | bit
        } else {
            state.memberships & !bit
        };
        if let Some((pid, _)) = state.local {
            state.local = Some((pid, state.memberships));
        }
        Ok(())
    }

    /// Current multicast group mask (`NETLINK_LIST_MEMBERSHIPS`).
    pub fn groups_mask(&self) -> u32 {
        self.shared.state.lock().memberships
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

    /// Send user data to a port id and/or multicast group mask.
    ///
    /// Destination `(0, 0)` is the kernel socket. `NETLINK_ROUTE` requests are
    /// validated and dispatched, and replies are queued back on this socket;
    /// `NETLINK_KOBJECT_UEVENT` has no input parser yet and accepts the send as
    /// a non-blocking discard. Unicast to an unknown or closed port id is
    /// `ECONNREFUSED`; a full
    /// destination queue is `EAGAIN`/`WouldBlock`. Multicast delivers to every
    /// socket of the same protocol subscribed to a matching group, excludes
    /// the sender, drops messages for full queues and still reports success.
    /// `sender_creds` is stored with the datagram for `SCM_CREDENTIALS`.
    /// Returns the payload length on success.
    pub fn send_message(
        &self,
        pid: u32,
        groups: u32,
        payload: &[u8],
        sender_creds: Ucred,
    ) -> KernelResult<usize> {
        if payload.is_empty() {
            return Err(KernelError::Abi(Errno::ENODATA));
        }
        if self.shared.protocol == NetlinkProtocol::KobjectUevent
            && groups & !KOBJECT_UEVENT_GROUPS != 0
        {
            return Err(KernelError::InvalidArgument);
        }
        let sender_pid = self.ensure_bound()?;
        if pid == 0 && groups == 0 {
            if self.shared.protocol == NetlinkProtocol::Route {
                return super::route::handle_request(self, payload);
            }
            return Ok(payload.len());
        }
        if groups != 0 {
            let targets = snapshot_registry(Some(self.shared.protocol));
            for (id, target_pid, shared) in targets {
                if id == self.shared.id || (pid != 0 && target_pid == pid) {
                    continue;
                }
                let mut state = shared.state.lock();
                let Some((_, bound_groups)) = state.local else {
                    continue;
                };
                let matched = bound_groups & groups;
                if matched == 0 {
                    continue;
                }
                let datagram = Datagram {
                    payload: payload.to_vec(),
                    source_pid: sender_pid,
                    source_groups: matched,
                    creds: sender_creds,
                };
                let _ = state.queue.push(datagram);
            }
        }
        if pid != 0 {
            let Some(target) = lookup_bound(self.shared.protocol, pid) else {
                return Err(KernelError::Abi(Errno::ECONNREFUSED));
            };
            let datagram = Datagram {
                payload: payload.to_vec(),
                source_pid: sender_pid,
                source_groups: 0,
                creds: sender_creds,
            };
            let mut state = target.state.lock();
            if !state.queue.push(datagram) {
                return Err(KernelError::WouldBlock);
            }
        }
        Ok(payload.len())
    }

    /// Queue a kernel unicast reply for this socket (source pid/group zero).
    pub(crate) fn queue_kernel_reply(&self, payload: Vec<u8>) -> bool {
        let datagram = Datagram {
            payload,
            source_pid: 0,
            source_groups: 0,
            creds: Ucred::default(),
        };
        self.shared.state.lock().queue.push(datagram)
    }

    /// Queue one raw kernel uevent payload for this socket.
    ///
    /// The payload carries no `nlmsghdr`: `action@devpath\0KEY=value\0...`.
    /// Kernel events report source pid 0, source group 1 and zero credentials.
    /// Returns `false` for a non-uevent socket, an empty message or a full
    /// queue; a full queue increments the overflow counter. `NETLINK_ROUTE`
    /// never accepts queued events so the families are not mixed.
    pub fn push_event(&self, message: Vec<u8>) -> bool {
        if self.shared.protocol != NetlinkProtocol::KobjectUevent {
            return false;
        }
        let datagram = Datagram {
            payload: message,
            source_pid: 0,
            source_groups: KOBJECT_UEVENT_KERNEL_GROUP,
            creds: Ucred::default(),
        };
        self.shared.state.lock().queue.push(datagram)
    }

    /// Pop one datagram, copying up to `buf.len()` bytes and returning source
    /// metadata and credentials.
    ///
    /// A datagram longer than `buf` is truncated and the rest is discarded,
    /// matching datagram sockets. An empty queue reports
    /// [`KernelError::WouldBlock`] (`EAGAIN`) in both blocking and
    /// non-blocking modes; the descriptor layer retries after `poll`.
    pub fn recv_message(&self, buf: &mut [u8]) -> KernelResult<NetlinkReceived> {
        self.shared
            .state
            .lock()
            .queue
            .pop(buf)
            .ok_or(KernelError::WouldBlock)
    }

    /// Length of the next datagram without consuming it, if any.
    pub fn peek_len(&self) -> Option<usize> {
        self.shared.state.lock().queue.peek_len()
    }

    /// Pop one datagram and return only the copied byte count.
    pub fn recv(&self, buf: &mut [u8]) -> KernelResult<usize> {
        self.recv_message(buf).map(|received| received.len)
    }

    /// Whether at least one datagram is queued.
    pub fn readable(&self) -> bool {
        !self.shared.state.lock().queue.is_empty()
    }

    /// Sends are non-blocking and accepted, so the socket is writable.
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
