//! netlink messages and sockets.
//!
//! This module defines the wire header, alignment rules and length validation
//! that every family shares, plus the [`NetlinkSocket`] state behind
//! `socket(AF_NETLINK, ...)`. `NETLINK_ROUTE` and `NETLINK_KOBJECT_UEVENT`
//! share bind bookkeeping, bounded per-socket queues and user-to-user
//! unicast/multicast delivery. `NETLINK_ROUTE` also handles kernel requests
//! (`RTM_GETLINK`, `RTM_GETADDR`, `RTM_GETROUTE`, `RTM_NEWLINK`, `RTM_SETLINK`,
//! `RTM_NEWADDR`, `RTM_DELADDR`), serves a pluggable inventory with a default
//! loopback interface, and broadcasts link/address hotplug notifications to
//! sockets subscribed to `RTNLGRP_LINK`, `RTNLGRP_IPV4_IFADDR` and
//! `RTNLGRP_IPV6_IFADDR`. `NETLINK_KOBJECT_UEVENT` accepts bind masks
//! with the kernel group 1 and the udev group 2 (and their combination) and
//! carries the raw uevent payload format consumed by udev/systemd:
//!
//! ```text
//! action@devpath\0ACTION=...\0DEVPATH=/devices/...\0SUBSYSTEM=...\0...\0\0
//! ```
//!
//! The payload carries no `nlmsghdr`; each property is NUL-terminated and a
//! final NUL closes the environment, as in the Linux kernel. Kernel uevents
//! are broadcast to group 1 only (`KOBJECT_UEVENT_KERNEL_GROUP`); group 2
//! (`KOBJECT_UEVENT_UDEV_GROUP`) carries processed udev messages sent by
//! userspace. Each queue holds at most [`MAX_QUEUED_MESSAGES`] datagrams and
//! [`MAX_QUEUED_BYTES`] bytes; a message that would exceed either bound is
//! dropped and counted in the socket overflow counter so uevent ordering is
//! never rewritten.
//!
//! `recv` never blocks: an empty queue reports `EAGAIN` and the caller retries
//! after `poll` says the socket is readable. Sends are non-blocking:
//! unicast resolves the destination port id in the registry and multicast
//! walks sockets subscribed to the requested groups. Each queued datagram
//! keeps source port id, destination group mask and sender credentials for
//! `recvmsg(2)`. `NetlinkSocket::set_membership` and `groups_mask` back
//! `NETLINK_ADD_MEMBERSHIP`/`NETLINK_DROP_MEMBERSHIP` and
//! `NETLINK_LIST_MEMBERSHIPS`; memberships set before bind are preserved by
//! autobind and replaced by an explicit bind mask, matching Linux. The
//! inventory replay performed when a socket binds the kernel group lives in
//! the `kernel` crate, which owns the device registries.

use kernel_core::{KernelError, KernelResult};

mod generic;
mod options;
mod queue;
mod route;
mod socket;

pub use options::NetlinkOptions;
pub use route::{
    AF_INET, AF_INET6, AF_UNSPEC, ARPHRD_ETHER, ARPHRD_LOOPBACK, DEFAULT_LOOPBACK_IFINDEX,
    DEFAULT_LOOPBACK_KIND, DEFAULT_LOOPBACK_MTU, DEFAULT_LOOPBACK_NAME, DEFAULT_LOOPBACK_TXQLEN,
    IF_OPER_DORMANT, IF_OPER_DOWN, IF_OPER_LOWERLAYERDOWN, IF_OPER_NOTPRESENT, IF_OPER_TESTING,
    IF_OPER_UNKNOWN, IF_OPER_UP, IFA_ADDRESS, IFA_BROADCAST, IFA_CACHEINFO, IFA_CACHEINFO_LEN,
    IFA_LABEL, IFA_LOCAL, IFA_UNSPEC, IFF_BROADCAST, IFF_DEBUG, IFF_DORMANT, IFF_DYNAMIC, IFF_ECHO,
    IFF_LOOPBACK, IFF_LOWER_UP, IFF_MASTER, IFF_MULTICAST, IFF_NOARP, IFF_NOTRAILERS,
    IFF_POINTOPOINT, IFF_PORTSEL, IFF_PROMISC, IFF_RUNNING, IFF_SLAVE, IFF_UP, IFLA_ADDRESS,
    IFLA_IFALIAS, IFLA_IFNAME, IFLA_INFO_KIND, IFLA_INFO_UNSPEC, IFLA_LINKINFO, IFLA_MTU,
    IFLA_OPERSTATE, IFLA_TXQLEN, IFLA_UNSPEC, IfAddrMsg, IfInfoMsg, LOOPBACK_CHANGE_MASK,
    LOOPBACK_FLAGS, NDA_CACHEINFO, NDA_CACHEINFO_LEN, NDA_DST, NDA_LLADDR, NDA_UNSPEC, NUD_DELAY,
    NUD_FAILED, NUD_INCOMPLETE, NUD_NOARP, NUD_PERMANENT, NUD_PROBE, NUD_REACHABLE, NUD_STALE,
    NdMsg, RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE, RT_TABLE_DEFAULT,
    RT_TABLE_LOCAL, RT_TABLE_MAIN, RT_TABLE_UNSPEC, RTA_CACHEINFO, RTA_DST, RTA_GATEWAY, RTA_IIF,
    RTA_METRICS, RTA_MULTIPATH, RTA_OIF, RTA_PREF, RTA_PREFSRC, RTA_PRIORITY, RTA_SRC, RTA_TABLE,
    RTA_UNSPEC, RTA_VIA, RTM_F_CLONED, RTM_F_LOOKUP_TABLE, RTN_ANYCAST, RTN_BLACKHOLE,
    RTN_BROADCAST, RTN_LOCAL, RTN_MULTICAST, RTN_PROHIBIT, RTN_THROW, RTN_UNICAST, RTN_UNREACHABLE,
    RTN_UNSPEC, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV4_RULE, RTNLGRP_IPV6_IFADDR,
    RTNLGRP_IPV6_ROUTE, RTNLGRP_IPV6_RULE, RTNLGRP_LINK, RTNLGRP_NEIGH, RTNLGRP_NOTIFY, RTNLGRP_TC,
    RTPROT_BOOT, RTPROT_DHCP, RTPROT_KERNEL, RTPROT_RA, RTPROT_REDIRECT, RTPROT_STATIC,
    RTPROT_UNSPEC, RouteAddr, RouteEntry, RouteIp, RouteLink, RouteNeighbor, RouteProvider,
    RouteSnapshot, RtMsg, broadcast_route_addr, broadcast_route_entry, broadcast_route_link,
    broadcast_route_neighbor, clear_route_provider, route_snapshot, set_route_provider,
};
pub use socket::{
    MAX_QUEUED_BYTES, MAX_QUEUED_MESSAGES, NetlinkReceived, NetlinkSocket, broadcast_uevent,
};

/// `AF_NETLINK`.
pub const AF_NETLINK: u16 = 16;
/// `NETLINK_ROUTE`.
pub const NETLINK_ROUTE: u32 = 0;
/// `NETLINK_KOBJECT_UEVENT`.
pub const NETLINK_KOBJECT_UEVENT: u32 = 15;
/// `NETLINK_GENERIC`.
pub const NETLINK_GENERIC: u32 = 16;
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
/// `GENL_ID_CTRL` generic netlink controller family id.
pub const GENL_ID_CTRL: u16 = 16;
/// Length of `struct genlmsghdr` (`cmd`, `version`, reserved).
pub const GENL_HDRLEN: usize = 4;
/// Generic netlink controller commands/attributes used by the minimal handler.
pub const CTRL_CMD_GETFAMILY: u8 = 3;
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;
pub const CTRL_ATTR_VERSION: u16 = 3;
pub const CTRL_ATTR_HDRSIZE: u16 = 4;
pub const CTRL_ATTR_MAXATTR: u16 = 5;
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_SETLINK: u16 = 19;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_NEWNEIGH: u16 = 28;
pub const RTM_DELNEIGH: u16 = 29;
pub const RTM_GETNEIGH: u16 = 30;
pub const RTM_NEWRULE: u16 = 32;
pub const RTM_DELRULE: u16 = 33;
pub const RTM_GETRULE: u16 = 34;

/// `SOL_NETLINK` option numbers.
pub const NETLINK_ADD_MEMBERSHIP: u32 = 1;
pub const NETLINK_DROP_MEMBERSHIP: u32 = 2;
pub const NETLINK_PKTINFO: u32 = 3;
pub const NETLINK_BROADCAST_ERROR: u32 = 4;
pub const NETLINK_NO_ENOBUFS: u32 = 5;
pub const NETLINK_RX_RING: u32 = 6;
pub const NETLINK_TX_RING: u32 = 7;
pub const NETLINK_LISTEN_ALL_NSID: u32 = 8;
pub const NETLINK_LIST_MEMBERSHIPS: u32 = 9;
pub const NETLINK_CAP_ACK: u32 = 10;
pub const NETLINK_EXT_ACK: u32 = 11;
pub const NETLINK_GET_STRICT_CHK: u32 = 12;

/// `NLA_F_NESTED`, `NLA_F_NET_BYTEORDER` and the attribute type mask.
pub const NLA_F_NESTED: u16 = 0x8000;
pub const NLA_F_NET_BYTEORDER: u16 = 0x4000;
pub const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | NLA_F_NET_BYTEORDER);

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
    pub const DUMP: Self = Self(0x300);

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
    /// `NETLINK_GENERIC` (protocol 16), controller-only minimal support.
    Generic,
}

impl NetlinkProtocol {
    /// Decode a `socket(2)` protocol number; other protocols are unsupported.
    pub const fn from_raw(protocol: u32) -> Option<Self> {
        match protocol {
            NETLINK_ROUTE => Some(Self::Route),
            NETLINK_KOBJECT_UEVENT => Some(Self::KobjectUevent),
            NETLINK_GENERIC => Some(Self::Generic),
            _ => None,
        }
    }

    /// Raw protocol number used by `SO_PROTOCOL` and `socket(2)`.
    pub const fn raw(self) -> u32 {
        match self {
            Self::Route => NETLINK_ROUTE,
            Self::KobjectUevent => NETLINK_KOBJECT_UEVENT,
            Self::Generic => NETLINK_GENERIC,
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

/// Subscription group of `NETLINK_KOBJECT_UEVENT` used by the kernel.
///
/// Linux names group 1 `KERNEL`; uevents from the kernel are broadcast only to
/// sockets bound to this group.
pub const KOBJECT_UEVENT_KERNEL_GROUP: u32 = 1;
/// Subscription group of `NETLINK_KOBJECT_UEVENT` used by udev processed events.
///
/// Group 2 carries userspace-to-userspace udev messages (for example the
/// `libudev` monitor used by `udevadm monitor --udev` and systemd), not kernel
/// uevents.
pub const KOBJECT_UEVENT_UDEV_GROUP: u32 = 2;
/// Accepted group mask for `NETLINK_KOBJECT_UEVENT`.
pub const KOBJECT_UEVENT_GROUPS: u32 = KOBJECT_UEVENT_KERNEL_GROUP | KOBJECT_UEVENT_UDEV_GROUP;

#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod generic_tests;
#[cfg(test)]
mod socket_tests;
#[cfg(test)]
mod tests;
