//! `NETLINK_ROUTE` (rtnetlink) inventory, message handling and hotplug events.
//!
//! The public surface is split by responsibility:
//! - [`wire`]: wire constants, fixed headers, attribute parsing and link/address
//!   message encoders;
//! - [`route_wire`]: route/neighbor headers, constants and encoders;
//! - [`inventory`]: models, [`RouteProvider`] hook, default loopback inventory
//!   and multicast broadcasts;
//! - [`apply`]: global provider state and mutation application;
//! - [`request`]: request validation, dispatch, dumps, mutations and ACKs.
//!
//! The inventory is a global `SpinLock` with an optional provider installed by
//! the `kernel` crate. Without a provider the default inventory holds `lo`
//! (`ifindex = 1`), its IPv4/IPv6 loopback addresses and routes; requests that
//! mutate links, addresses, routes or neighbors apply to that default
//! inventory. With a provider all reads and writes go through the trait, whose
//! mutation methods default to `EOPNOTSUPP` for read-only snapshots.

use kernel_core::{KernelError, KernelResult};

use super::socket::NetlinkSocket;

mod apply;
mod entries;
mod inventory;
mod request;
mod route_request;
mod route_wire;
mod wire;

pub use apply::{clear_route_provider, route_snapshot, set_route_provider};
pub use entries::{RouteEntry, RouteNeighbor};
pub use inventory::{
    DEFAULT_LOOPBACK_IFINDEX, DEFAULT_LOOPBACK_KIND, DEFAULT_LOOPBACK_MTU, DEFAULT_LOOPBACK_NAME,
    DEFAULT_LOOPBACK_TXQLEN, RouteAddr, RouteIp, RouteLink, RouteProvider, RouteSnapshot,
    broadcast_route_addr, broadcast_route_entry, broadcast_route_link, broadcast_route_neighbor,
};
pub use route_wire::{
    NDA_CACHEINFO, NDA_CACHEINFO_LEN, NDA_DST, NDA_LLADDR, NDA_UNSPEC, NUD_DELAY, NUD_FAILED,
    NUD_INCOMPLETE, NUD_NOARP, NUD_PERMANENT, NUD_PROBE, NUD_REACHABLE, NUD_STALE, NdMsg,
    RT_TABLE_DEFAULT, RT_TABLE_LOCAL, RT_TABLE_MAIN, RT_TABLE_UNSPEC, RTA_CACHEINFO, RTA_DST,
    RTA_GATEWAY, RTA_IIF, RTA_METRICS, RTA_MULTIPATH, RTA_OIF, RTA_PREF, RTA_PREFSRC, RTA_PRIORITY,
    RTA_SRC, RTA_TABLE, RTA_UNSPEC, RTA_VIA, RTM_F_CLONED, RTM_F_LOOKUP_TABLE, RTN_ANYCAST,
    RTN_BLACKHOLE, RTN_BROADCAST, RTN_LOCAL, RTN_MULTICAST, RTN_PROHIBIT, RTN_THROW, RTN_UNICAST,
    RTN_UNREACHABLE, RTN_UNSPEC, RTPROT_BOOT, RTPROT_DHCP, RTPROT_KERNEL, RTPROT_RA,
    RTPROT_REDIRECT, RTPROT_STATIC, RTPROT_UNSPEC, RtMsg,
};
pub use wire::{
    AF_INET, AF_INET6, AF_UNSPEC, ARPHRD_ETHER, ARPHRD_LOOPBACK, IF_OPER_DORMANT, IF_OPER_DOWN,
    IF_OPER_LOWERLAYERDOWN, IF_OPER_NOTPRESENT, IF_OPER_TESTING, IF_OPER_UNKNOWN, IF_OPER_UP,
    IFA_ADDRESS, IFA_BROADCAST, IFA_CACHEINFO, IFA_CACHEINFO_LEN, IFA_LABEL, IFA_LOCAL, IFA_UNSPEC,
    IFF_BROADCAST, IFF_DEBUG, IFF_DORMANT, IFF_DYNAMIC, IFF_ECHO, IFF_LOOPBACK, IFF_LOWER_UP,
    IFF_MASTER, IFF_MULTICAST, IFF_NOARP, IFF_NOTRAILERS, IFF_POINTOPOINT, IFF_PORTSEL,
    IFF_PROMISC, IFF_RUNNING, IFF_SLAVE, IFF_UP, IFLA_ADDRESS, IFLA_IFALIAS, IFLA_IFNAME,
    IFLA_INFO_KIND, IFLA_INFO_UNSPEC, IFLA_LINKINFO, IFLA_MTU, IFLA_OPERSTATE, IFLA_TXQLEN,
    IFLA_UNSPEC, IfAddrMsg, IfInfoMsg, LOOPBACK_CHANGE_MASK, LOOPBACK_FLAGS, RT_SCOPE_HOST,
    RT_SCOPE_LINK, RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV4_ROUTE,
    RTNLGRP_IPV4_RULE, RTNLGRP_IPV6_IFADDR, RTNLGRP_IPV6_ROUTE, RTNLGRP_IPV6_RULE, RTNLGRP_LINK,
    RTNLGRP_NEIGH, RTNLGRP_NOTIFY, RTNLGRP_TC,
};

#[cfg(test)]
pub(crate) use wire::push_message;
pub(crate) use wire::{parse_attrs, push_done, push_error_code};

/// Process one or more route requests from a kernel-bound datagram.
///
/// Validation failures on the datagram framing return [`KernelError::InvalidArgument`].
/// Per-message failures and acknowledgements are queued back on `socket` as a
/// single datagram. Returns the original payload length on success, matching
/// `sendto(2)` semantics.
pub(crate) fn handle_request(socket: &NetlinkSocket, payload: &[u8]) -> KernelResult<usize> {
    let replies = request::dispatch(payload)?;
    if replies.is_empty() {
        return Ok(payload.len());
    }
    if socket.queue_kernel_reply(replies) {
        Ok(payload.len())
    } else {
        Err(KernelError::WouldBlock)
    }
}

#[cfg(test)]
mod hotplug_tests;
#[cfg(test)]
mod link_tests;
#[cfg(test)]
mod provider_tests;
#[cfg(test)]
mod route_tests;
#[cfg(test)]
pub(crate) mod tests;
