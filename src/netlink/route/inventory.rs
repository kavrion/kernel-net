//! Route inventory, provider hook, default loopback and hotplug broadcasts.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::addr::{Ipv4Addr, MacAddr};
use crate::netlink::{RTM_DELADDR, RTM_DELLINK, RTM_NEWADDR, RTM_NEWLINK};

use super::super::socket::broadcast_route_message;
use super::wire::{
    AF_INET, AF_INET6, ARPHRD_ETHER, ARPHRD_LOOPBACK, IF_OPER_DOWN, IF_OPER_UNKNOWN, IFF_BROADCAST,
    IFF_MULTICAST, LOOPBACK_FLAGS, RT_SCOPE_HOST, RT_SCOPE_UNIVERSE, RTNLGRP_IPV4_IFADDR,
    RTNLGRP_IPV6_IFADDR, RTNLGRP_LINK, encode_addr_event, encode_link_event,
};

pub const DEFAULT_LOOPBACK_IFINDEX: u32 = 1;
pub const DEFAULT_LOOPBACK_NAME: &str = "lo";
pub const DEFAULT_LOOPBACK_KIND: &str = "lo";
pub const DEFAULT_LOOPBACK_MTU: u32 = 65536;
pub const DEFAULT_LOOPBACK_TXQLEN: u32 = 1000;

/// An IPv4 or IPv6 address stored in a route address entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteIp {
    V4(Ipv4Addr),
    V6([u8; 16]),
}

impl RouteIp {
    pub const LOOPBACK_V6: Self = Self::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

    pub const fn family(self) -> u8 {
        match self {
            Self::V4(_) => AF_INET,
            Self::V6(_) => AF_INET6,
        }
    }

    pub const fn prefix_limit(self) -> u8 {
        match self {
            Self::V4(_) => 32,
            Self::V6(_) => 128,
        }
    }

    /// Address bytes packed into a 16-byte buffer plus the meaningful length.
    pub fn octets(self) -> ([u8; 16], usize) {
        match self {
            Self::V4(address) => {
                let mut bytes = [0u8; 16];
                bytes[..4].copy_from_slice(&address.octets());
                (bytes, 4)
            }
            Self::V6(address) => (address, 16),
        }
    }

    pub fn from_bytes(family: u8, bytes: &[u8]) -> KernelResult<Self> {
        match family {
            AF_INET if bytes.len() == 4 => Ok(Self::V4(Ipv4Addr::new(
                bytes[0], bytes[1], bytes[2], bytes[3],
            ))),
            AF_INET6 if bytes.len() == 16 => {
                let mut address = [0u8; 16];
                address.copy_from_slice(bytes);
                Ok(Self::V6(address))
            }
            AF_INET | AF_INET6 => Err(KernelError::InvalidArgument),
            _ => Err(KernelError::Abi(Errno::EAFNOSUPPORT)),
        }
    }
}

/// One link-layer interface entry in the route inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteLink {
    pub ifindex: u32,
    pub name: String,
    pub kind: String,
    pub link_type: u16,
    pub flags: u32,
    pub change: u32,
    pub mtu: u32,
    pub txqlen: u32,
    pub operstate: u8,
    pub address: MacAddr,
    pub alias: String,
}

impl RouteLink {
    /// Default loopback interface (`ifindex = 1`, MTU 65536, kind `lo`).
    pub fn loopback() -> Self {
        Self {
            ifindex: DEFAULT_LOOPBACK_IFINDEX,
            name: String::from(DEFAULT_LOOPBACK_NAME),
            kind: String::from(DEFAULT_LOOPBACK_KIND),
            link_type: ARPHRD_LOOPBACK,
            flags: LOOPBACK_FLAGS,
            change: 0,
            mtu: DEFAULT_LOOPBACK_MTU,
            txqlen: DEFAULT_LOOPBACK_TXQLEN,
            operstate: IF_OPER_UNKNOWN,
            address: MacAddr::ZERO,
            alias: String::new(),
        }
    }

    /// Ethernet interface helper for providers and tests.
    pub fn ethernet(ifindex: u32, name: &str, address: MacAddr) -> Self {
        Self {
            ifindex,
            name: String::from(name),
            kind: String::from("ether"),
            link_type: ARPHRD_ETHER,
            flags: IFF_BROADCAST | IFF_MULTICAST,
            change: 0,
            mtu: 1500,
            txqlen: 1000,
            operstate: IF_OPER_DOWN,
            address,
            alias: String::new(),
        }
    }
}

/// One interface address entry in the route inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteAddr {
    pub ifindex: u32,
    pub address: RouteIp,
    pub prefix_len: u8,
    pub scope: u8,
    pub flags: u8,
    pub label: String,
    pub broadcast: Option<Ipv4Addr>,
}

impl RouteAddr {
    pub fn ipv4(ifindex: u32, address: Ipv4Addr, prefix_len: u8) -> Self {
        Self {
            ifindex,
            address: RouteIp::V4(address),
            prefix_len,
            scope: RT_SCOPE_UNIVERSE,
            flags: 0,
            label: String::new(),
            broadcast: None,
        }
    }

    pub fn ipv6(ifindex: u32, address: [u8; 16], prefix_len: u8) -> Self {
        Self {
            ifindex,
            address: RouteIp::V6(address),
            prefix_len,
            scope: RT_SCOPE_UNIVERSE,
            flags: 0,
            label: String::new(),
            broadcast: None,
        }
    }

    pub fn loopback_ipv4() -> Self {
        Self {
            ifindex: DEFAULT_LOOPBACK_IFINDEX,
            address: RouteIp::V4(Ipv4Addr::LOOPBACK),
            prefix_len: 8,
            scope: RT_SCOPE_HOST,
            flags: 0,
            label: String::from(DEFAULT_LOOPBACK_NAME),
            broadcast: Some(Ipv4Addr::new(127, 255, 255, 255)),
        }
    }

    pub fn loopback_ipv6() -> Self {
        Self {
            ifindex: DEFAULT_LOOPBACK_IFINDEX,
            address: RouteIp::LOOPBACK_V6,
            prefix_len: 128,
            scope: RT_SCOPE_HOST,
            flags: 0,
            label: String::from(DEFAULT_LOOPBACK_NAME),
            broadcast: None,
        }
    }
}

/// Complete link and address snapshot served to rtnetlink requests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteSnapshot {
    pub links: Vec<RouteLink>,
    pub addrs: Vec<RouteAddr>,
}

impl RouteSnapshot {
    /// Default inventory with `lo` and `127.0.0.1/8`, `::1/128`.
    pub fn loopback() -> Self {
        Self {
            links: vec![RouteLink::loopback()],
            addrs: vec![RouteAddr::loopback_ipv4(), RouteAddr::loopback_ipv6()],
        }
    }

    pub fn link(&self, ifindex: u32) -> Option<&RouteLink> {
        self.links.iter().find(|link| link.ifindex == ifindex)
    }

    pub fn link_mut(&mut self, ifindex: u32) -> Option<&mut RouteLink> {
        self.links.iter_mut().find(|link| link.ifindex == ifindex)
    }

    pub fn link_by_name(&self, name: &str) -> Option<&RouteLink> {
        self.links.iter().find(|link| link.name == name)
    }

    pub fn link_name(&self, ifindex: u32) -> Option<&str> {
        self.link(ifindex).map(|link| link.name.as_str())
    }
}

/// Dynamic inventory supplied by the `kernel` crate.
///
/// `snapshot` is required. The mutation methods default to `EOPNOTSUPP` so a
/// read-only provider reports honest errors for `RTM_NEWLINK`, `RTM_SETLINK`,
/// `RTM_NEWADDR` and `RTM_DELADDR`; a provider backed by live NIC state can
/// override the ones it supports.
pub trait RouteProvider: Send + Sync {
    fn snapshot(&self) -> RouteSnapshot;

    fn set_link_flags(&self, _ifindex: u32, _flags: u32) -> KernelResult<()> {
        Err(KernelError::Abi(Errno::EOPNOTSUPP))
    }

    fn add_addr(&self, _addr: &RouteAddr) -> KernelResult<()> {
        Err(KernelError::Abi(Errno::EOPNOTSUPP))
    }

    fn del_addr(&self, _addr: &RouteAddr) -> KernelResult<()> {
        Err(KernelError::Abi(Errno::EOPNOTSUPP))
    }
}

struct RouteState {
    provider: Option<Arc<dyn RouteProvider>>,
    default: Option<RouteSnapshot>,
    loopback_override: Option<u32>,
}

impl RouteState {
    const fn new() -> Self {
        Self {
            provider: None,
            default: None,
            loopback_override: None,
        }
    }

    fn ensure_default(&mut self) -> &mut RouteSnapshot {
        self.default.get_or_insert_with(RouteSnapshot::loopback)
    }
}

static ROUTE_STATE: SpinLock<RouteState> = SpinLock::new(RouteState::new());

/// Install a dynamic route provider, replacing any previous one.
pub fn set_route_provider(provider: Arc<dyn RouteProvider>) {
    let mut state = ROUTE_STATE.lock();
    state.provider = Some(provider);
    state.loopback_override = None;
}

/// Remove the provider and reset the default loopback inventory.
pub fn clear_route_provider() {
    let mut state = ROUTE_STATE.lock();
    state.provider = None;
    state.default = None;
    state.loopback_override = None;
}

/// Return the current provider snapshot or the default loopback inventory.
pub fn route_snapshot() -> RouteSnapshot {
    let provider = {
        let state = ROUTE_STATE.lock();
        state.provider.clone()
    };
    if let Some(provider) = provider {
        let mut snapshot = provider.snapshot();
        let overlay = ROUTE_STATE.lock().loopback_override;
        if let Some(flags) = overlay
            && let Some(link) = snapshot.link_mut(DEFAULT_LOOPBACK_IFINDEX)
            && link.kind == DEFAULT_LOOPBACK_KIND
        {
            link.flags = flags;
        }
        return snapshot;
    }
    let mut state = ROUTE_STATE.lock();
    state.ensure_default().clone()
}

fn provider() -> Option<Arc<dyn RouteProvider>> {
    ROUTE_STATE.lock().provider.clone()
}

/// Apply a validated link flag change to the provider or default inventory.
///
/// A read-only provider that returns `EOPNOTSUPP` for the loopback still gets
/// a successful `RTM_NEWLINK`/`RTM_SETLINK`: the loopback flags are kept as an
/// overlay applied to subsequent snapshots.
pub(crate) fn apply_link_flags(ifindex: u32, flags: u32, is_loopback: bool) -> KernelResult<()> {
    if let Some(provider) = provider() {
        return match provider.set_link_flags(ifindex, flags) {
            Ok(()) => {
                let mut state = ROUTE_STATE.lock();
                if ifindex == DEFAULT_LOOPBACK_IFINDEX {
                    state.loopback_override = None;
                }
                Ok(())
            }
            Err(KernelError::Abi(Errno::EOPNOTSUPP))
                if is_loopback && ifindex == DEFAULT_LOOPBACK_IFINDEX =>
            {
                ROUTE_STATE.lock().loopback_override = Some(flags);
                Ok(())
            }
            Err(error) => Err(error),
        };
    }
    let mut state = ROUTE_STATE.lock();
    let snapshot = state.ensure_default();
    let Some(link) = snapshot.link_mut(ifindex) else {
        return Err(KernelError::Abi(Errno::ENODEV));
    };
    if !is_loopback && link.link_type != ARPHRD_LOOPBACK {
        return Err(KernelError::Abi(Errno::EOPNOTSUPP));
    }
    if link.kind != DEFAULT_LOOPBACK_KIND && is_loopback {
        return Err(KernelError::Abi(Errno::ENODEV));
    }
    link.flags = flags;
    Ok(())
}

/// Add or update an address in the provider or default inventory.
pub(crate) fn apply_add_addr(addr: &RouteAddr) -> KernelResult<()> {
    if let Some(provider) = provider() {
        return provider.add_addr(addr);
    }
    let mut state = ROUTE_STATE.lock();
    let snapshot = state.ensure_default();
    if snapshot.link(addr.ifindex).is_none() {
        return Err(KernelError::Abi(Errno::ENODEV));
    }
    let existing = snapshot
        .addrs
        .iter_mut()
        .find(|entry| entry.ifindex == addr.ifindex && entry.address == addr.address);
    match existing {
        Some(entry) => *entry = addr.clone(),
        None => snapshot.addrs.push(addr.clone()),
    }
    Ok(())
}

/// Delete an address from the provider or default inventory.
pub(crate) fn apply_del_addr(addr: &RouteAddr) -> KernelResult<()> {
    if let Some(provider) = provider() {
        return provider.del_addr(addr);
    }
    let mut state = ROUTE_STATE.lock();
    let snapshot = state.ensure_default();
    if snapshot.link(addr.ifindex).is_none() {
        return Err(KernelError::Abi(Errno::ENODEV));
    }
    let before = snapshot.addrs.len();
    snapshot
        .addrs
        .retain(|entry| !(entry.ifindex == addr.ifindex && entry.address == addr.address));
    if snapshot.addrs.len() == before {
        return Err(KernelError::Abi(Errno::EADDRNOTAVAIL));
    }
    Ok(())
}

/// Broadcast `RTM_NEWLINK`/`RTM_DELLINK` to sockets in `RTNLGRP_LINK`.
///
/// Returns the number of sockets that accepted the datagram.
pub fn broadcast_route_link(link: &RouteLink, added: bool) -> usize {
    let msg_type = if added { RTM_NEWLINK } else { RTM_DELLINK };
    let message = encode_link_event(msg_type, link);
    broadcast_route_message(RTNLGRP_LINK, &message)
}

/// Broadcast `RTM_NEWADDR`/`RTM_DELADDR` to the address multicast group for
/// the entry family (`RTNLGRP_IPV4_IFADDR` or `RTNLGRP_IPV6_IFADDR`).
///
/// Returns the number of sockets that accepted the datagram.
pub fn broadcast_route_addr(addr: &RouteAddr, added: bool) -> usize {
    let group = match addr.address {
        RouteIp::V4(_) => RTNLGRP_IPV4_IFADDR,
        RouteIp::V6(_) => RTNLGRP_IPV6_IFADDR,
    };
    let fallback = if addr.label.is_empty() {
        let snapshot = route_snapshot();
        match snapshot.link_name(addr.ifindex) {
            Some(name) => String::from(name),
            None => String::new(),
        }
    } else {
        String::new()
    };
    let msg_type = if added { RTM_NEWADDR } else { RTM_DELADDR };
    let message = encode_addr_event(msg_type, addr, &fallback);
    broadcast_route_message(group, &message)
}
