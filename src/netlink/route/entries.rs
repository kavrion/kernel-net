//! Route and neighbor inventory entries.

use crate::addr::MacAddr;

use super::inventory::RouteIp;
use super::route_wire::{NUD_REACHABLE, RT_TABLE_MAIN, RTN_UNICAST, RTPROT_KERNEL};
use super::wire::{AF_INET, AF_INET6, RT_SCOPE_HOST};

/// One IPv4/IPv6 route entry in the route inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteEntry {
    pub family: u8,
    pub destination: RouteIp,
    pub prefix_len: u8,
    pub tos: u8,
    pub table: u32,
    pub protocol: u8,
    pub scope: u8,
    pub route_type: u8,
    pub flags: u32,
    pub ifindex: u32,
    pub gateway: Option<RouteIp>,
    pub priority: u32,
    pub prefsrc: Option<RouteIp>,
}

impl RouteEntry {
    /// Loopback network route (`127.0.0.0/8 dev lo`, main table).
    pub fn loopback_ipv4() -> Self {
        Self {
            family: AF_INET,
            destination: RouteIp::V4(crate::addr::Ipv4Addr::new(127, 0, 0, 0)),
            prefix_len: 8,
            tos: 0,
            table: RT_TABLE_MAIN,
            protocol: RTPROT_KERNEL,
            scope: RT_SCOPE_HOST,
            route_type: RTN_UNICAST,
            flags: 0,
            ifindex: 1,
            gateway: None,
            priority: 0,
            prefsrc: None,
        }
    }

    /// IPv6 loopback route (`::1/128 dev lo`, main table).
    pub fn loopback_ipv6() -> Self {
        Self {
            family: AF_INET6,
            destination: RouteIp::LOOPBACK_V6,
            prefix_len: 128,
            tos: 0,
            table: RT_TABLE_MAIN,
            protocol: RTPROT_KERNEL,
            scope: RT_SCOPE_HOST,
            route_type: RTN_UNICAST,
            flags: 0,
            ifindex: 1,
            gateway: None,
            priority: 0,
            prefsrc: None,
        }
    }

    /// Whether the destination is the all-zero unspecified address.
    pub fn destination_is_default(&self) -> bool {
        self.destination.is_unspecified()
    }

    /// Whether `address` falls inside this route's destination prefix.
    pub fn prefix_matches(&self, address: RouteIp) -> bool {
        if address.family() != self.family {
            return false;
        }
        match (self.destination, address) {
            (RouteIp::V4(network), RouteIp::V4(address)) => {
                let prefix = u32::from(self.prefix_len.min(32));
                let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                (address.to_u32() & mask) == (network.to_u32() & mask)
            }
            (RouteIp::V6(network), RouteIp::V6(address)) => {
                let prefix = usize::from(self.prefix_len.min(128));
                let full = prefix / 8;
                let bits = prefix % 8;
                if network[..full] != address[..full] {
                    return false;
                }
                if bits == 0 {
                    return true;
                }
                let mask = 0xffu8 << (8 - bits);
                (network[full] & mask) == (address[full] & mask)
            }
            _ => false,
        }
    }
}

/// One neighbor (ARP/NDP cache) entry in the route inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteNeighbor {
    pub family: u8,
    pub ifindex: u32,
    pub state: u16,
    pub flags: u8,
    pub route_type: u8,
    pub destination: RouteIp,
    pub link_address: MacAddr,
}

impl RouteNeighbor {
    /// Reachable IPv4 neighbor for the given interface and MAC.
    pub fn ipv4(ifindex: u32, destination: crate::addr::Ipv4Addr, link_address: MacAddr) -> Self {
        Self {
            family: AF_INET,
            ifindex,
            state: NUD_REACHABLE,
            flags: 0,
            route_type: RTN_UNICAST,
            destination: RouteIp::V4(destination),
            link_address,
        }
    }
}
