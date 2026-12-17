//! rtnetlink request validation, dispatch and reply encoding.

use alloc::string::String;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use crate::netlink::{
    NLMSG_NOOP, NetlinkMessage, NlMsgFlags, RTM_DELADDR, RTM_DELNEIGH, RTM_DELROUTE, RTM_GETADDR,
    RTM_GETLINK, RTM_GETNEIGH, RTM_GETROUTE, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWNEIGH, RTM_NEWROUTE,
    RTM_SETLINK, align,
};

use super::apply::{apply_add_addr, apply_del_addr, apply_link_flags, route_snapshot};
use super::inventory::{DEFAULT_LOOPBACK_KIND, RouteAddr, RouteIp};
use super::route_request::{
    handle_del_neighbor, handle_del_route, handle_get_neighbor, handle_get_route,
    handle_new_neighbor, handle_new_route,
};
use super::wire::{
    AF_INET, AF_INET6, AF_UNSPEC, IFA_ADDRESS, IFA_BROADCAST, IFA_LABEL, IFA_LOCAL, IFF_LOOPBACK,
    IFF_RUNNING, IFF_UP, IFLA_IFNAME, IfAddrMsg, IfInfoMsg, LOOPBACK_CHANGE_MASK, attr_payload,
    parse_attr_string, parse_attrs, parse_ipv4_attr, push_ack, push_addr_message, push_done,
    push_errno, push_link_message,
};

/// Validate and dispatch all netlink messages in one route datagram.
pub(crate) fn dispatch(payload: &[u8]) -> KernelResult<Vec<u8>> {
    if payload.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let mut replies = Vec::new();
    let mut offset = 0usize;
    while offset < payload.len() {
        let rest = &payload[offset..];
        // Linux stops parsing a datagram when the remaining bytes are not a
        // valid message; iproute2 sends zero padding after some dump requests.
        let message = match NetlinkMessage::parse(rest) {
            Ok(message) => message,
            Err(error) if offset == 0 => return Err(error),
            Err(_) => break,
        };
        let length = message.header.len as usize;
        let aligned = align(length);
        process_message(&message, &mut replies);
        if aligned > rest.len() {
            break;
        }
        offset += aligned;
    }
    Ok(replies)
}

fn is_dump_request(msg_type: u16, flags: NlMsgFlags) -> bool {
    flags.contains(NlMsgFlags::DUMP)
        && matches!(
            msg_type,
            RTM_GETLINK | RTM_GETADDR | RTM_GETROUTE | RTM_GETNEIGH
        )
}

fn process_message(message: &NetlinkMessage<'_>, replies: &mut Vec<u8>) {
    if message.header.msg_type == NLMSG_NOOP {
        return;
    }
    let flags = NlMsgFlags(message.header.flags);
    let result = match message.header.msg_type {
        RTM_GETLINK => handle_get_link(message, flags, replies),
        RTM_GETADDR => handle_get_addr(message, flags, replies),
        RTM_GETROUTE => handle_get_route(message, flags, replies),
        RTM_GETNEIGH => handle_get_neighbor(message, flags, replies),
        RTM_NEWLINK | RTM_SETLINK => handle_set_link(message),
        RTM_NEWADDR => handle_new_addr(message),
        RTM_DELADDR => handle_del_addr(message),
        RTM_NEWROUTE => handle_new_route(message, flags),
        RTM_DELROUTE => handle_del_route(message),
        RTM_NEWNEIGH => handle_new_neighbor(message),
        RTM_DELNEIGH => handle_del_neighbor(message),
        _ => Err(KernelError::Abi(Errno::EOPNOTSUPP)),
    };
    if let Err(error) = result {
        push_errno(replies, &message.header, error.as_errno());
        return;
    }
    if flags.contains(NlMsgFlags::ACK) && !is_dump_request(message.header.msg_type, flags) {
        push_ack(replies, &message.header);
    }
}

fn handle_get_link(
    message: &NetlinkMessage<'_>,
    flags: NlMsgFlags,
    replies: &mut Vec<u8>,
) -> KernelResult<()> {
    if flags.contains(NlMsgFlags::DUMP) {
        if !message.payload.is_empty() {
            let _ = IfInfoMsg::parse(message.payload)?;
            let _ = parse_attrs(&message.payload[IfInfoMsg::LEN..])?;
        }
        let snapshot = route_snapshot();
        for link in &snapshot.links {
            push_link_message(
                replies,
                RTM_NEWLINK,
                NlMsgFlags::MULTI,
                message.header.seq,
                message.header.pid,
                link,
            );
        }
        push_done(replies, &message.header);
        return Ok(());
    }
    let ifi = IfInfoMsg::parse(message.payload)?;
    let attrs = parse_attrs(&message.payload[IfInfoMsg::LEN..])?;
    let snapshot = route_snapshot();
    let link = if ifi.index != 0 {
        snapshot.link(ifi.index)
    } else {
        match attr_payload(&attrs, IFLA_IFNAME) {
            Some(bytes) => {
                let name = parse_attr_string(bytes)?;
                snapshot.link_by_name(&name)
            }
            None => return Err(KernelError::Abi(Errno::EINVAL)),
        }
    };
    let Some(link) = link else {
        return Err(KernelError::Abi(Errno::ENODEV));
    };
    push_link_message(
        replies,
        RTM_NEWLINK,
        NlMsgFlags::empty(),
        message.header.seq,
        message.header.pid,
        link,
    );
    Ok(())
}

fn handle_get_addr(
    message: &NetlinkMessage<'_>,
    flags: NlMsgFlags,
    replies: &mut Vec<u8>,
) -> KernelResult<()> {
    if flags.contains(NlMsgFlags::DUMP) {
        let filter = if message.payload.is_empty() {
            None
        } else {
            let ifa = IfAddrMsg::parse(message.payload)?;
            let _ = parse_attrs(&message.payload[IfAddrMsg::LEN..])?;
            Some(ifa)
        };
        let snapshot = route_snapshot();
        for addr in &snapshot.addrs {
            if let Some(ifa) = filter {
                if ifa.family != AF_UNSPEC && addr.address.family() != ifa.family {
                    continue;
                }
                if ifa.index != 0 && addr.ifindex != ifa.index {
                    continue;
                }
            }
            let fallback = snapshot.link_name(addr.ifindex).unwrap_or_default();
            push_addr_message(
                replies,
                RTM_NEWADDR,
                NlMsgFlags::MULTI,
                message.header.seq,
                message.header.pid,
                addr,
                fallback,
            );
        }
        push_done(replies, &message.header);
        return Ok(());
    }
    let ifa = IfAddrMsg::parse(message.payload)?;
    let attrs = parse_attrs(&message.payload[IfAddrMsg::LEN..])?;
    let snapshot = route_snapshot();
    if ifa.index != 0 && snapshot.link(ifa.index).is_none() {
        return Err(KernelError::Abi(Errno::ENODEV));
    }
    let wanted = match attr_payload(&attrs, IFA_LOCAL).or_else(|| attr_payload(&attrs, IFA_ADDRESS))
    {
        Some(bytes) => Some(RouteIp::from_bytes(ifa.family, bytes)?),
        None => None,
    };
    let found = snapshot.addrs.iter().find(|entry| {
        let index_ok = ifa.index == 0 || entry.ifindex == ifa.index;
        let family_ok = ifa.family == AF_UNSPEC || entry.address.family() == ifa.family;
        let prefix_ok = ifa.prefix_len == 0 || entry.prefix_len == ifa.prefix_len;
        let address_ok = match wanted {
            Some(address) => entry.address == address,
            None => true,
        };
        index_ok && family_ok && prefix_ok && address_ok
    });
    let Some(addr) = found else {
        return Err(KernelError::Abi(Errno::EADDRNOTAVAIL));
    };
    let fallback = snapshot.link_name(addr.ifindex).unwrap_or_default();
    push_addr_message(
        replies,
        RTM_NEWADDR,
        NlMsgFlags::empty(),
        message.header.seq,
        message.header.pid,
        addr,
        fallback,
    );
    Ok(())
}

fn handle_set_link(message: &NetlinkMessage<'_>) -> KernelResult<()> {
    let ifi = IfInfoMsg::parse(message.payload)?;
    let attrs = parse_attrs(&message.payload[IfInfoMsg::LEN..])?;
    let snapshot = route_snapshot();
    let link = if ifi.index != 0 {
        snapshot.link(ifi.index)
    } else {
        match attr_payload(&attrs, IFLA_IFNAME) {
            Some(bytes) => {
                let name = parse_attr_string(bytes)?;
                snapshot.link_by_name(&name)
            }
            None => return Err(KernelError::Abi(Errno::EINVAL)),
        }
    };
    let Some(link) = link else {
        return Err(KernelError::Abi(Errno::ENODEV));
    };
    if ifi.change & !LOOPBACK_CHANGE_MASK != 0 {
        return Err(KernelError::Abi(Errno::EOPNOTSUPP));
    }
    let mut new_flags = (link.flags & !ifi.change) | (ifi.flags & ifi.change);
    let is_loopback = link.kind == DEFAULT_LOOPBACK_KIND;
    if is_loopback {
        new_flags |= link.flags & IFF_LOOPBACK;
        if new_flags & IFF_UP != 0 {
            new_flags |= IFF_RUNNING;
        } else {
            new_flags &= !IFF_RUNNING;
        }
    }
    apply_link_flags(link.ifindex, new_flags, is_loopback)
}

fn handle_new_addr(message: &NetlinkMessage<'_>) -> KernelResult<()> {
    let request = parse_addr_request(message)?;
    let snapshot = route_snapshot();
    let Some(link) = snapshot.link(request.ifa.index) else {
        return Err(KernelError::Abi(Errno::ENODEV));
    };
    let addr = build_addr_request(request.ifa, &request.attrs, &link.name)?;
    apply_add_addr(&addr)
}

fn handle_del_addr(message: &NetlinkMessage<'_>) -> KernelResult<()> {
    let request = parse_addr_request(message)?;
    let snapshot = route_snapshot();
    let Some(link) = snapshot.link(request.ifa.index) else {
        return Err(KernelError::Abi(Errno::ENODEV));
    };
    let addr = build_addr_request(request.ifa, &request.attrs, &link.name)?;
    apply_del_addr(&addr)
}

struct AddrRequest<'a> {
    ifa: IfAddrMsg,
    attrs: Vec<(u16, &'a [u8])>,
}

fn parse_addr_request<'a>(message: &NetlinkMessage<'a>) -> KernelResult<AddrRequest<'a>> {
    let ifa = IfAddrMsg::parse(message.payload)?;
    let attrs = parse_attrs(&message.payload[IfAddrMsg::LEN..])?;
    Ok(AddrRequest { ifa, attrs })
}

fn build_addr_request(
    ifa: IfAddrMsg,
    attrs: &[(u16, &[u8])],
    link_name: &str,
) -> KernelResult<RouteAddr> {
    if ifa.index == 0 {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    if ifa.family != AF_INET && ifa.family != AF_INET6 {
        return Err(KernelError::Abi(Errno::EAFNOSUPPORT));
    }
    let address_bytes = match attr_payload(attrs, IFA_LOCAL) {
        Some(bytes) => bytes,
        None => match attr_payload(attrs, IFA_ADDRESS) {
            Some(bytes) => bytes,
            None => return Err(KernelError::Abi(Errno::EINVAL)),
        },
    };
    let address = RouteIp::from_bytes(ifa.family, address_bytes)?;
    if ifa.prefix_len > address.prefix_limit() {
        return Err(KernelError::Abi(Errno::EINVAL));
    }
    let label = match attr_payload(attrs, IFA_LABEL) {
        Some(bytes) => parse_attr_string(bytes)?,
        None => String::from(link_name),
    };
    let broadcast = match attr_payload(attrs, IFA_BROADCAST) {
        Some(bytes) => Some(parse_ipv4_attr(bytes)?),
        None => None,
    };
    Ok(RouteAddr {
        ifindex: ifa.index,
        address,
        prefix_len: ifa.prefix_len,
        scope: ifa.scope,
        flags: ifa.flags,
        label,
        broadcast,
    })
}
