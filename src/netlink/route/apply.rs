//! Route state, provider installation and mutation application.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::entries::{RouteEntry, RouteNeighbor};
use super::inventory::{
    DEFAULT_LOOPBACK_IFINDEX, DEFAULT_LOOPBACK_KIND, RouteAddr, RouteProvider, RouteSnapshot,
    broadcast_route_addr, broadcast_route_entry, broadcast_route_link, broadcast_route_neighbor,
};
use super::route_wire::{RTN_BLACKHOLE, RTN_PROHIBIT, RTN_THROW, RTN_UNICAST, RTN_UNREACHABLE};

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
/// overlay applied to subsequent snapshots. Successful changes broadcast
/// `RTM_NEWLINK` to `RTNLGRP_LINK`.
pub(crate) fn apply_link_flags(ifindex: u32, flags: u32, is_loopback: bool) -> KernelResult<()> {
    let link = if let Some(provider) = provider() {
        match provider.set_link_flags(ifindex, flags) {
            Ok(()) => {
                let mut state = ROUTE_STATE.lock();
                if ifindex == DEFAULT_LOOPBACK_IFINDEX {
                    state.loopback_override = None;
                }
                drop(state);
                route_snapshot().link(ifindex).cloned()
            }
            Err(KernelError::Abi(Errno::EOPNOTSUPP))
                if is_loopback && ifindex == DEFAULT_LOOPBACK_IFINDEX =>
            {
                ROUTE_STATE.lock().loopback_override = Some(flags);
                route_snapshot().link(ifindex).cloned()
            }
            Err(error) => return Err(error),
        }
    } else {
        let mut state = ROUTE_STATE.lock();
        let snapshot = state.ensure_default();
        let Some(link) = snapshot.link_mut(ifindex) else {
            return Err(KernelError::Abi(Errno::ENODEV));
        };
        if !is_loopback && link.link_type != super::wire::ARPHRD_LOOPBACK {
            return Err(KernelError::Abi(Errno::EOPNOTSUPP));
        }
        if link.kind != DEFAULT_LOOPBACK_KIND && is_loopback {
            return Err(KernelError::Abi(Errno::ENODEV));
        }
        link.flags = flags;
        let updated = link.clone();
        drop(state);
        Some(updated)
    };
    if let Some(link) = link {
        let _ = broadcast_route_link(&link, true);
    }
    Ok(())
}

/// Add or update an address in the provider or default inventory.
pub(crate) fn apply_add_addr(addr: &RouteAddr) -> KernelResult<()> {
    if let Some(provider) = provider() {
        provider.add_addr(addr)?;
        let _ = broadcast_route_addr(addr, true);
        return Ok(());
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
    drop(state);
    let _ = broadcast_route_addr(addr, true);
    Ok(())
}

/// Delete an address from the provider or default inventory.
pub(crate) fn apply_del_addr(addr: &RouteAddr) -> KernelResult<()> {
    if let Some(provider) = provider() {
        provider.del_addr(addr)?;
        let _ = broadcast_route_addr(addr, false);
        return Ok(());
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
    drop(state);
    let _ = broadcast_route_addr(addr, false);
    Ok(())
}

fn route_is_nodev(route_type: u8) -> bool {
    matches!(
        route_type,
        RTN_BLACKHOLE | RTN_UNREACHABLE | RTN_PROHIBIT | RTN_THROW
    )
}

fn validate_route(route: &RouteEntry, snapshot: &RouteSnapshot) -> KernelResult<()> {
    let family = route.destination.family();
    if route.family != family {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if route.prefix_len > route.destination.prefix_limit() {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if let Some(gateway) = route.gateway
        && gateway.family() != route.family
    {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if let Some(prefsrc) = route.prefsrc
        && prefsrc.family() != route.family
    {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if route.ifindex != 0 && snapshot.link(route.ifindex).is_none() {
        return Err(KernelError::Abi(Errno::ENODEV));
    }
    if route.ifindex == 0 && !route_is_nodev(route.route_type) {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    Ok(())
}

fn route_same_key(left: &RouteEntry, right: &RouteEntry) -> bool {
    left.family == right.family
        && left.table == right.table
        && left.destination == right.destination
        && left.prefix_len == right.prefix_len
        && left.tos == right.tos
        && left.priority == right.priority
        && left.route_type == right.route_type
}

fn route_matches_delete(entry: &RouteEntry, wanted: &RouteEntry) -> bool {
    entry.family == wanted.family
        && entry.table == wanted.table
        && entry.destination == wanted.destination
        && entry.prefix_len == wanted.prefix_len
        && entry.tos == wanted.tos
        && entry.priority == wanted.priority
        && entry.route_type == wanted.route_type
        && (wanted.ifindex == 0 || entry.ifindex == wanted.ifindex)
        && wanted
            .gateway
            .is_none_or(|gateway| entry.gateway == Some(gateway))
}

/// Whether an identical route key already exists.
pub(crate) fn route_exists(route: &RouteEntry) -> bool {
    route_snapshot()
        .routes
        .iter()
        .any(|entry| route_same_key(entry, route))
}

/// Add or replace a route in the provider or default inventory.
pub(crate) fn apply_add_route(route: &RouteEntry) -> KernelResult<()> {
    validate_route(route, &route_snapshot())?;
    if let Some(provider) = provider() {
        provider.add_route(route)?;
        let _ = broadcast_route_entry(route, true);
        return Ok(());
    }
    let mut state = ROUTE_STATE.lock();
    let snapshot = state.ensure_default();
    match snapshot
        .routes
        .iter_mut()
        .find(|entry| route_same_key(entry, route))
    {
        Some(entry) => *entry = route.clone(),
        None => snapshot.routes.push(route.clone()),
    }
    drop(state);
    let _ = broadcast_route_entry(route, true);
    Ok(())
}

/// Delete a route from the provider or default inventory.
pub(crate) fn apply_del_route(route: &RouteEntry) -> KernelResult<()> {
    if let Some(provider) = provider() {
        provider.del_route(route)?;
        let _ = broadcast_route_entry(route, false);
        return Ok(());
    }
    let mut state = ROUTE_STATE.lock();
    let snapshot = state.ensure_default();
    let before = snapshot.routes.len();
    snapshot
        .routes
        .retain(|entry| !route_matches_delete(entry, route));
    if snapshot.routes.len() == before {
        return Err(KernelError::Abi(Errno::ESRCH));
    }
    drop(state);
    let _ = broadcast_route_entry(route, false);
    Ok(())
}

fn neighbor_matches(entry: &RouteNeighbor, wanted: &RouteNeighbor) -> bool {
    entry.family == wanted.family
        && entry.ifindex == wanted.ifindex
        && entry.destination == wanted.destination
}

/// Add or replace a neighbor in the provider or default inventory.
pub(crate) fn apply_add_neighbor(neighbor: &RouteNeighbor) -> KernelResult<()> {
    if neighbor.destination.family() != neighbor.family {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let snapshot = route_snapshot();
    if snapshot.link(neighbor.ifindex).is_none() {
        return Err(KernelError::Abi(Errno::ENODEV));
    }
    if let Some(provider) = provider() {
        provider.add_neighbor(neighbor)?;
        let _ = broadcast_route_neighbor(neighbor, true);
        return Ok(());
    }
    let mut state = ROUTE_STATE.lock();
    let snapshot = state.ensure_default();
    match snapshot
        .neighbors
        .iter_mut()
        .find(|entry| neighbor_matches(entry, neighbor))
    {
        Some(entry) => *entry = neighbor.clone(),
        None => snapshot.neighbors.push(neighbor.clone()),
    }
    drop(state);
    let _ = broadcast_route_neighbor(neighbor, true);
    Ok(())
}

/// Delete a neighbor from the provider or default inventory.
pub(crate) fn apply_del_neighbor(neighbor: &RouteNeighbor) -> KernelResult<()> {
    if let Some(provider) = provider() {
        provider.del_neighbor(neighbor)?;
        let _ = broadcast_route_neighbor(neighbor, false);
        return Ok(());
    }
    let mut state = ROUTE_STATE.lock();
    let snapshot = state.ensure_default();
    let before = snapshot.neighbors.len();
    snapshot
        .neighbors
        .retain(|entry| !neighbor_matches(entry, neighbor));
    if snapshot.neighbors.len() == before {
        return Err(KernelError::Abi(Errno::ENOENT));
    }
    drop(state);
    let _ = broadcast_route_neighbor(neighbor, false);
    Ok(())
}

/// Route type normalization for request messages that leave `rtm_type` zero.
pub(crate) fn normalize_route_type(route_type: u8) -> u8 {
    if route_type == 0 {
        RTN_UNICAST
    } else {
        route_type
    }
}
