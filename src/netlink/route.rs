//! `NETLINK_ROUTE` (rtnetlink) inventory, message handling and hotplug events.
//!
//! The public surface is split by responsibility:
//! - wire constants, fixed headers, attribute parsing and message encoders;
//! - the link/address inventory, the [`RouteProvider`] hook and the default
//!   loopback snapshot;
//! - request dispatch for link and address queries/mutations.
//!
//! The inventory is a global `SpinLock` with an optional provider installed by
//! the `kernel` crate. Without a provider the default inventory holds `lo`
//! (`ifindex = 1`) and its IPv4/IPv6 loopback addresses; requests that mutate
//! links or addresses apply to that default inventory. With a provider all
//! reads and writes go through the trait, whose mutation methods default to
//! `EOPNOTSUPP` for read-only snapshots.

use kernel_core::{KernelError, KernelResult};

use super::socket::NetlinkSocket;

mod inventory;
mod request;
mod wire;

pub use inventory::{
    DEFAULT_LOOPBACK_IFINDEX, DEFAULT_LOOPBACK_KIND, DEFAULT_LOOPBACK_MTU, DEFAULT_LOOPBACK_NAME,
    DEFAULT_LOOPBACK_TXQLEN, RouteAddr, RouteIp, RouteLink, RouteProvider, RouteSnapshot,
    broadcast_route_addr, broadcast_route_link, clear_route_provider, route_snapshot,
    set_route_provider,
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
    RT_SCOPE_LINK, RT_SCOPE_NOWHERE, RT_SCOPE_UNIVERSE, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV6_IFADDR,
    RTNLGRP_LINK,
};

#[cfg(test)]
pub(crate) use wire::{parse_attrs, push_message};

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
mod tests;
