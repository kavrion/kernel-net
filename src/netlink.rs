//! netlink messages and sockets.
//!
//! Routing and uevent families are not implemented yet: no message is ever
//! queued or delivered. This module defines the wire header, alignment rules
//! and length validation that every future family will share, plus the
//! [`NetlinkSocket`] state behind `socket(AF_NETLINK, ...)`: family/protocol
//! validation, `bind`/`getsockname` bookkeeping and the discard-only send
//! path used until the kernel starts emitting uevents.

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

/// Bind state shared by every duplicate of a netlink descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct State {
    local: Option<(u32, u32)>,
    nonblock: bool,
}

/// `AF_NETLINK` socket state.
///
/// There is no message queue yet: `recv` always reports `EAGAIN` and `send`
/// validates the destination and discards the datagram. The socket still
/// answers `bind`/`getsockname` and `poll` correctly so systemd/udev can open
/// `NETLINK_KOBJECT_UEVENT` and `NETLINK_ROUTE` without the `EAFNOSUPPORT`
/// failure.
pub struct NetlinkSocket {
    protocol: NetlinkProtocol,
    socket_type: NetlinkSocketType,
    state: SpinLock<State>,
}

impl NetlinkSocket {
    /// Create an unbound netlink socket.
    pub const fn new(protocol: NetlinkProtocol, socket_type: NetlinkSocketType) -> Self {
        Self {
            protocol,
            socket_type,
            state: SpinLock::new(State {
                local: None,
                nonblock: false,
            }),
        }
    }

    /// Protocol selected at creation.
    pub const fn protocol(&self) -> NetlinkProtocol {
        self.protocol
    }

    /// `SOCK_RAW`/`SOCK_DGRAM` selected at creation.
    pub const fn socket_type(&self) -> NetlinkSocketType {
        self.socket_type
    }

    /// Bind a port id and multicast group mask.
    ///
    /// A zero `pid` asks the kernel for a unique port id. Rebinding keeps the
    /// assigned id when `pid` is zero and updates `groups`; a different
    /// non-zero `pid` on an already bound socket is `EINVAL`. Group masks are
    /// stored without restrictions because the kernel never delivers
    /// multicast messages yet.
    pub fn bind(&self, pid: u32, groups: u32) -> KernelResult<()> {
        let mut state = self.state.lock();
        let pid = match state.local {
            Some((bound, _)) if pid == 0 => bound,
            Some((bound, _)) if pid != bound => return Err(KernelError::InvalidArgument),
            _ if pid == 0 => allocate_port_id(),
            _ => pid,
        };
        state.local = Some((pid, groups));
        Ok(())
    }

    /// Bound `(pid, groups)`, or `None` before `bind`.
    pub fn local_addr(&self) -> Option<(u32, u32)> {
        self.state.lock().local
    }

    /// Whether blocking reads should report `EAGAIN` instead of waiting.
    pub fn nonblock(&self) -> bool {
        self.state.lock().nonblock
    }

    /// Store the descriptor's `O_NONBLOCK`/`SOCK_NONBLOCK` state.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.state.lock().nonblock = nonblock;
    }

    /// Validate a destination and discard the datagram.
    ///
    /// Sends to the kernel (`pid = 0`) and to any unicast port are accepted and
    /// dropped; there is no local delivery yet. A non-zero multicast group
    /// mask needs `CAP_NET_ADMIN` on Linux, so it returns `EPERM` here.
    pub fn send_to(&self, _pid: u32, groups: u32) -> KernelResult<()> {
        if groups != 0 {
            return Err(KernelError::Abi(Errno::EPERM));
        }
        Ok(())
    }

    /// No event source is wired yet, so every receive is `WouldBlock`.
    pub fn recv(&self, _buf: &mut [u8]) -> KernelResult<usize> {
        Err(KernelError::WouldBlock)
    }

    /// A netlink socket never has queued input in this phase.
    pub fn readable(&self) -> bool {
        false
    }

    /// Writes are accepted and discarded, so the socket is always writable.
    pub fn writable(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_roundtrip() {
        let flags = NlMsgFlags::REQUEST | NlMsgFlags::ACK;
        let mut header = NlMsgHeader::new(RTM_NEWLINK, flags, 7, 1);
        header.len = 20;

        let mut buf = [0u8; 20];
        header.write_to(&mut buf).unwrap();
        buf[16..].copy_from_slice(b"abcd");

        let message = NetlinkMessage::parse(&buf).unwrap();
        assert_eq!(message.header, header);
        assert_eq!(message.payload, b"abcd");
        assert!(NlMsgFlags(message.header.flags).contains(NlMsgFlags::ACK));
    }

    #[test]
    fn rejects_bad_lengths() {
        assert_eq!(
            NetlinkMessage::parse(&[0u8; 15]).err().unwrap(),
            KernelError::InvalidArgument
        );

        let mut buf = [0u8; NLMSG_HDRLEN];
        buf[0..4].copy_from_slice(&12u32.to_le_bytes());
        assert_eq!(
            NetlinkMessage::parse(&buf).err().unwrap(),
            KernelError::InvalidArgument
        );

        buf[0..4].copy_from_slice(&64u32.to_le_bytes());
        assert_eq!(
            NetlinkMessage::parse(&buf).err().unwrap(),
            KernelError::InvalidArgument
        );
        assert_eq!(
            NlMsgHeader::new(1, NlMsgFlags::empty(), 0, 0)
                .write_to(&mut [0u8; 8])
                .err()
                .unwrap(),
            KernelError::InvalidArgument
        );
    }

    #[test]
    fn alignment_rules() {
        assert_eq!(align(0), 0);
        assert_eq!(align(1), 4);
        assert_eq!(align(4), 4);
        assert_eq!(align(5), 8);
        assert_eq!(align(16), 16);
    }

    #[test]
    fn attribute_parsing() {
        let mut buf = [0u8; 8];
        buf[0..2].copy_from_slice(&8u16.to_le_bytes());
        buf[2..4].copy_from_slice(&3u16.to_le_bytes());
        buf[4..8].copy_from_slice(b"data");

        let (header, payload) = NlAttrHeader::parse(&buf).unwrap();
        assert_eq!(header.attr_type, 3);
        assert_eq!(payload, b"data");
        assert_eq!(header.aligned_len(), 8);

        buf[0..2].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            NlAttrHeader::parse(&buf).err().unwrap(),
            KernelError::InvalidArgument
        );
    }

    #[test]
    fn abi_layout() {
        assert_eq!(core::mem::size_of::<NlMsgHeader>(), NLMSG_HDRLEN);
        assert_eq!(core::mem::offset_of!(NlMsgHeader, seq), 8);
        assert_eq!(core::mem::size_of::<NlAttrHeader>(), NLA_HDRLEN);
    }

    #[test]
    fn sockaddr_nl_roundtrip_and_pad() {
        let bytes = encode_sockaddr_nl(4321, 0x3);
        assert_eq!(bytes.len(), SOCKADDR_NL_LEN);
        assert_eq!(u16::from_ne_bytes([bytes[0], bytes[1]]), AF_NETLINK);
        assert_eq!(&bytes[2..4], &[0u8; 2]);
        assert_eq!(decode_sockaddr_nl(&bytes), Ok((4321, 0x3)));
    }

    #[test]
    fn sockaddr_nl_rejects_short_and_foreign_families() {
        assert_eq!(
            decode_sockaddr_nl(&[0u8; SOCKADDR_NL_LEN - 1])
                .err()
                .unwrap(),
            KernelError::InvalidArgument
        );
        let mut bytes = encode_sockaddr_nl(1, 0);
        bytes[0..2].copy_from_slice(&AF_NETLINK.wrapping_add(1).to_ne_bytes());
        assert_eq!(
            decode_sockaddr_nl(&bytes).err().unwrap(),
            KernelError::InvalidArgument
        );
    }

    #[test]
    fn protocol_and_socket_type_values() {
        assert_eq!(NetlinkProtocol::from_raw(0), Some(NetlinkProtocol::Route));
        assert_eq!(
            NetlinkProtocol::from_raw(15),
            Some(NetlinkProtocol::KobjectUevent)
        );
        assert_eq!(NetlinkProtocol::from_raw(1), None);
        assert_eq!(NetlinkProtocol::Route.raw(), 0);
        assert_eq!(NetlinkProtocol::KobjectUevent.raw(), 15);
        assert_eq!(NetlinkSocketType::Raw.raw(), 3);
        assert_eq!(NetlinkSocketType::Datagram.raw(), 2);
    }

    #[test]
    fn bind_stores_pid_and_groups() {
        let socket = NetlinkSocket::new(NetlinkProtocol::Route, NetlinkSocketType::Raw);
        assert_eq!(socket.local_addr(), None);
        socket.bind(42, 0x5).unwrap();
        assert_eq!(socket.local_addr(), Some((42, 0x5)));
        socket.bind(42, 0).unwrap();
        assert_eq!(socket.local_addr(), Some((42, 0)));
        socket.bind(0, 0x1).unwrap();
        assert_eq!(socket.local_addr(), Some((42, 0x1)));
        assert_eq!(
            socket.bind(43, 0).err().unwrap(),
            KernelError::InvalidArgument
        );
    }

    #[test]
    fn bind_zero_assigns_unique_nonzero_port_ids() {
        let first = NetlinkSocket::new(NetlinkProtocol::Route, NetlinkSocketType::Raw);
        let second = NetlinkSocket::new(NetlinkProtocol::Route, NetlinkSocketType::Raw);
        first.bind(0, 0).unwrap();
        second.bind(0, 0).unwrap();
        let first_pid = first.local_addr().unwrap().0;
        let second_pid = second.local_addr().unwrap().0;
        assert_ne!(first_pid, 0);
        assert_ne!(second_pid, 0);
        assert_ne!(first_pid, second_pid);
    }

    #[test]
    fn send_discards_unicast_and_denies_groups() {
        let socket = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
        assert_eq!(socket.send_to(0, 0), Ok(()));
        assert_eq!(socket.send_to(1234, 0), Ok(()));
        assert_eq!(
            socket.send_to(0, 1).err().unwrap(),
            KernelError::Abi(Errno::EPERM)
        );
    }

    #[test]
    fn receive_is_always_would_block_and_tracks_nonblock() {
        let socket = NetlinkSocket::new(NetlinkProtocol::Route, NetlinkSocketType::Datagram);
        assert_eq!(
            socket.recv(&mut [0u8; 8]).err().unwrap(),
            KernelError::WouldBlock
        );
        assert!(!socket.readable());
        assert!(socket.writable());
        assert!(!socket.nonblock());
        socket.set_nonblock(true);
        assert!(socket.nonblock());
        socket.set_nonblock(false);
        assert!(!socket.nonblock());
    }
}
