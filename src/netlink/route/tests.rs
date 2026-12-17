//! Host tests for rtnetlink core requests, wire constants and validation.

use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::structs::Ucred;
use kernel_core::KernelError;

use crate::addr::{Ipv4Addr, MacAddr};
use crate::netlink::{
    NLA_F_NESTED, NLA_TYPE_MASK, NLMSG_DONE, NLMSG_ERROR, NLMSG_HDRLEN, NLMSG_NOOP, NLMSG_OVERRUN,
    NetlinkMessage, NetlinkProtocol, NetlinkSocket, NetlinkSocketType, NlMsgFlags, NlMsgHeader,
    RTM_DELADDR, RTM_DELLINK, RTM_GETADDR, RTM_GETLINK, RTM_GETROUTE, RTM_NEWADDR, RTM_NEWLINK,
    RTM_NEWROUTE, RTM_SETLINK, TEST_LOCK, align,
};

use super::*;

pub(super) fn route_socket() -> NetlinkSocket {
    NetlinkSocket::new(NetlinkProtocol::Route, NetlinkSocketType::Raw)
}

pub(super) fn request(
    msg_type: u16,
    flags: NlMsgFlags,
    seq: u32,
    pid: u32,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    super::push_message(&mut out, msg_type, flags, seq, pid, body);
    out
}

pub(crate) fn push_test_attr(out: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let length = (4 + payload.len()) as u16;
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&attr_type.to_le_bytes());
    out.extend_from_slice(payload);
    let aligned = align(usize::from(length));
    if aligned > usize::from(length) {
        out.resize(out.len() + (aligned - usize::from(length)), 0);
    }
}

pub(super) fn drain_messages(socket: &NetlinkSocket) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = [0u8; 2048];
    while let Ok(received) = socket.recv_message(&mut buffer) {
        let datagram = &buffer[..received.len];
        let mut offset = 0usize;
        while offset < datagram.len() {
            let message = NetlinkMessage::parse(&datagram[offset..]).unwrap();
            let length = message.header.len as usize;
            out.push(datagram[offset..offset + length].to_vec());
            offset += align(length);
        }
    }
    out
}

pub(super) fn send_and_drain(socket: &NetlinkSocket, bytes: &[u8]) -> Vec<Vec<u8>> {
    assert_eq!(
        socket.send_message(0, 0, bytes, Ucred::default()),
        Ok(bytes.len())
    );
    drain_messages(socket)
}

pub(crate) fn parse_message(bytes: &[u8]) -> NetlinkMessage<'_> {
    NetlinkMessage::parse(bytes).unwrap()
}

pub(super) fn attrs_after(payload: &[u8], offset: usize) -> Vec<(u16, Vec<u8>)> {
    super::parse_attrs(&payload[offset..])
        .unwrap()
        .into_iter()
        .map(|(attr_type, data)| (attr_type, data.to_vec()))
        .collect()
}

pub(super) fn attr(attrs: &[(u16, Vec<u8>)], attr_type: u16) -> Option<&[u8]> {
    attrs
        .iter()
        .find(|(kind, _)| *kind == attr_type)
        .map(|(_, payload)| payload.as_slice())
}

fn error_code(message: &NetlinkMessage<'_>) -> i32 {
    assert_eq!(message.header.msg_type, NLMSG_ERROR);
    assert!(message.payload.len() >= 4 + NLMSG_HDRLEN);
    i32::from_le_bytes([
        message.payload[0],
        message.payload[1],
        message.payload[2],
        message.payload[3],
    ])
}

fn decode_header(bytes: &[u8]) -> NlMsgHeader {
    assert!(bytes.len() >= NLMSG_HDRLEN);
    NlMsgHeader {
        len: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        msg_type: u16::from_le_bytes([bytes[4], bytes[5]]),
        flags: u16::from_le_bytes([bytes[6], bytes[7]]),
        seq: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        pid: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
    }
}

pub(super) fn assert_ack(bytes: &[u8], seq: u32, pid: u32) {
    let message = parse_message(bytes);
    assert_eq!(message.header.msg_type, NLMSG_ERROR);
    assert_eq!(message.header.seq, seq);
    assert_eq!(message.header.pid, pid);
    assert_eq!(error_code(&message), 0);
    let echoed = decode_header(&message.payload[4..]);
    assert_eq!(echoed.seq, seq);
    assert_eq!(echoed.pid, pid);
    assert!(echoed.len > NLMSG_HDRLEN as u32);
}

pub(super) fn assert_error(bytes: &[u8], seq: u32, pid: u32, errno: Errno) {
    let message = parse_message(bytes);
    assert_eq!(message.header.msg_type, NLMSG_ERROR);
    assert_eq!(message.header.seq, seq);
    assert_eq!(message.header.pid, pid);
    assert_eq!(error_code(&message), -errno.as_i32());
    let echoed = decode_header(&message.payload[4..]);
    assert_eq!(echoed.seq, seq);
    assert_eq!(echoed.pid, pid);
}

pub(super) fn ifaddr(family: u8, prefix_len: u8, scope: u8, index: u32) -> Vec<u8> {
    IfAddrMsg {
        family,
        prefix_len,
        flags: 0,
        scope,
        index,
    }
    .to_bytes()
    .to_vec()
}

#[test]
fn rtnetlink_constants_and_layout() {
    assert_eq!(RTM_NEWLINK, 16);
    assert_eq!(RTM_DELLINK, 17);
    assert_eq!(RTM_GETLINK, 18);
    assert_eq!(RTM_SETLINK, 19);
    assert_eq!(RTM_NEWADDR, 20);
    assert_eq!(RTM_DELADDR, 21);
    assert_eq!(RTM_GETADDR, 22);
    assert_eq!(RTM_GETROUTE, 26);
    assert_eq!(NLMSG_NOOP, 1);
    assert_eq!(NLMSG_ERROR, 2);
    assert_eq!(NLMSG_DONE, 3);
    assert_eq!(NLMSG_OVERRUN, 4);
    assert_eq!(IFLA_IFNAME, 3);
    assert_eq!(IFLA_MTU, 4);
    assert_eq!(IFLA_TXQLEN, 13);
    assert_eq!(IFLA_OPERSTATE, 16);
    assert_eq!(IFLA_LINKINFO, 18);
    assert_eq!(IFLA_IFALIAS, 20);
    assert_eq!(IFLA_INFO_KIND, 1);
    assert_eq!(IFA_ADDRESS, 1);
    assert_eq!(IFA_LOCAL, 2);
    assert_eq!(IFA_LABEL, 3);
    assert_eq!(IFA_BROADCAST, 4);
    assert_eq!(IFA_CACHEINFO, 6);
    assert_eq!(IFA_CACHEINFO_LEN, 16);
    assert_eq!(RTNLGRP_LINK, 1);
    assert_eq!(RTNLGRP_IPV4_IFADDR, 5);
    assert_eq!(RTNLGRP_IPV6_IFADDR, 9);
    assert_eq!(AF_INET, 2);
    assert_eq!(AF_INET6, 10);
    assert_eq!(AF_UNSPEC, 0);
    assert_eq!(ARPHRD_LOOPBACK, 772);
    assert_eq!(ARPHRD_ETHER, 1);
    assert_eq!(IFF_UP, 0x1);
    assert_eq!(IFF_LOOPBACK, 0x8);
    assert_eq!(IFF_RUNNING, 0x40);
    assert_eq!(LOOPBACK_FLAGS, IFF_UP | IFF_LOOPBACK | IFF_RUNNING);
    assert_eq!(LOOPBACK_CHANGE_MASK, IFF_UP | IFF_RUNNING);
    assert_eq!(NlMsgFlags::DUMP.bits(), 0x300);
    assert_eq!(NLA_F_NESTED, 0x8000);
    assert_eq!(NLA_TYPE_MASK, 0x3fff);
    assert_eq!(core::mem::size_of::<IfInfoMsg>(), 16);
    assert_eq!(core::mem::size_of::<IfAddrMsg>(), 8);
    assert_eq!(core::mem::offset_of!(IfInfoMsg, index), 4);
    assert_eq!(core::mem::offset_of!(IfInfoMsg, flags), 8);
    assert_eq!(core::mem::offset_of!(IfInfoMsg, change), 12);
    assert_eq!(core::mem::offset_of!(IfAddrMsg, index), 4);
}

#[test]
fn default_inventory_has_loopback_link_and_addresses() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let snapshot = route_snapshot();
    assert_eq!(snapshot, RouteSnapshot::loopback());
    assert_eq!(snapshot.links.len(), 1);
    let link = snapshot.link(1).unwrap();
    assert_eq!(link.name, "lo");
    assert_eq!(link.kind, "lo");
    assert_eq!(link.ifindex, DEFAULT_LOOPBACK_IFINDEX);
    assert_eq!(link.link_type, ARPHRD_LOOPBACK);
    assert_eq!(link.flags, LOOPBACK_FLAGS);
    assert_eq!(link.mtu, 65536);
    assert_eq!(link.txqlen, 1000);
    assert_eq!(link.address, MacAddr::ZERO);
    assert_eq!(
        snapshot.link_by_name("lo").map(|entry| entry.ifindex),
        Some(1)
    );

    assert_eq!(snapshot.addrs.len(), 2);
    let ipv4 = &snapshot.addrs[0];
    assert_eq!(ipv4.ifindex, 1);
    assert_eq!(ipv4.address, RouteIp::V4(Ipv4Addr::new(127, 0, 0, 1)));
    assert_eq!(ipv4.prefix_len, 8);
    assert_eq!(ipv4.scope, RT_SCOPE_HOST);
    assert_eq!(ipv4.label, "lo");
    assert_eq!(ipv4.broadcast, Some(Ipv4Addr::new(127, 255, 255, 255)));
    let ipv6 = &snapshot.addrs[1];
    assert_eq!(ipv6.address.family(), AF_INET6);
    assert_eq!(ipv6.prefix_len, 128);
    assert_eq!(ipv6.scope, RT_SCOPE_HOST);
    assert_eq!(ipv6.address.octets(), (RouteIp::LOOPBACK_V6.octets().0, 16));
}

#[test]
fn getlink_dump_reports_loopback_and_standard_attributes() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let socket = route_socket();
    let body = IfInfoMsg::default().to_bytes();
    let bytes = request(
        RTM_GETLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::DUMP,
        11,
        0x1234,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 2);

    let link_message = parse_message(&messages[0]);
    assert_eq!(link_message.header.msg_type, RTM_NEWLINK);
    assert_eq!(link_message.header.seq, 11);
    assert_eq!(link_message.header.pid, 0x1234);
    assert!(NlMsgFlags(link_message.header.flags).contains(NlMsgFlags::MULTI));
    let ifi = IfInfoMsg::parse(link_message.payload).unwrap();
    assert_eq!(ifi.family, AF_UNSPEC);
    assert_eq!(ifi.link_type, ARPHRD_LOOPBACK);
    assert_eq!(ifi.index, 1);
    assert_eq!(ifi.flags, LOOPBACK_FLAGS);
    assert_eq!(ifi.change, 0);
    let attrs = attrs_after(link_message.payload, IfInfoMsg::LEN);
    assert_eq!(attr(&attrs, IFLA_IFNAME), Some(&b"lo\0"[..]));
    assert_eq!(attr(&attrs, IFLA_MTU), Some(&65536u32.to_le_bytes()[..]));
    assert_eq!(attr(&attrs, IFLA_ADDRESS), Some(&[0u8; 6][..]));
    assert_eq!(attr(&attrs, IFLA_OPERSTATE), Some(&[IF_OPER_UNKNOWN][..]));
    assert_eq!(attr(&attrs, IFLA_TXQLEN), Some(&1000u32.to_le_bytes()[..]));
    assert_eq!(attr(&attrs, IFLA_IFALIAS), Some(&b"\0"[..]));
    let linkinfo = attr(&attrs, IFLA_LINKINFO).unwrap();
    let nested = attrs_after(linkinfo, 0);
    assert_eq!(attr(&nested, IFLA_INFO_KIND), Some(&b"lo\0"[..]));

    let done = parse_message(&messages[1]);
    assert_eq!(done.header.msg_type, NLMSG_DONE);
    assert_eq!(done.header.seq, 11);
    assert_eq!(done.header.pid, 0x1234);
    assert_eq!(done.payload, &0i32.to_le_bytes());
}

#[test]
fn getlink_single_query_by_index_name_and_unknown() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let socket = route_socket();

    let body = IfInfoMsg {
        index: 1,
        ..IfInfoMsg::default()
    }
    .to_bytes();
    let bytes = request(RTM_GETLINK, NlMsgFlags::REQUEST, 21, 7, &body);
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    let reply = parse_message(&messages[0]);
    assert_eq!(reply.header.msg_type, RTM_NEWLINK);
    assert_eq!(reply.header.flags & NlMsgFlags::MULTI.bits(), 0);
    let attrs = attrs_after(reply.payload, IfInfoMsg::LEN);
    assert_eq!(attr(&attrs, IFLA_IFNAME), Some(&b"lo\0"[..]));

    let mut by_name = IfInfoMsg::default().to_bytes().to_vec();
    push_test_attr(&mut by_name, IFLA_IFNAME, b"lo\0");
    let bytes = request(RTM_GETLINK, NlMsgFlags::REQUEST, 22, 7, &by_name);
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_eq!(parse_message(&messages[0]).header.msg_type, RTM_NEWLINK);

    let unknown = IfInfoMsg {
        index: 99,
        ..IfInfoMsg::default()
    }
    .to_bytes();
    let bytes = request(
        RTM_GETLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        23,
        7,
        &unknown,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 23, 7, Errno::ENODEV);
}

#[test]
fn getaddr_dump_reports_ipv4_and_ipv6_attributes() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let socket = route_socket();
    let bytes = request(
        RTM_GETADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::DUMP,
        31,
        9,
        &[],
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 3);

    let v4 = parse_message(&messages[0]);
    assert_eq!(v4.header.msg_type, RTM_NEWADDR);
    assert!(NlMsgFlags(v4.header.flags).contains(NlMsgFlags::MULTI));
    let ifa = IfAddrMsg::parse(v4.payload).unwrap();
    assert_eq!(ifa.family, AF_INET);
    assert_eq!(ifa.prefix_len, 8);
    assert_eq!(ifa.scope, RT_SCOPE_HOST);
    assert_eq!(ifa.index, 1);
    let attrs = attrs_after(v4.payload, IfAddrMsg::LEN);
    assert_eq!(attr(&attrs, IFA_ADDRESS), Some(&[127, 0, 0, 1][..]));
    assert_eq!(attr(&attrs, IFA_LOCAL), Some(&[127, 0, 0, 1][..]));
    assert_eq!(attr(&attrs, IFA_LABEL), Some(&b"lo\0"[..]));
    assert_eq!(attr(&attrs, IFA_BROADCAST), Some(&[127, 255, 255, 255][..]));
    assert_eq!(
        attr(&attrs, IFA_CACHEINFO),
        Some(&[0u8; IFA_CACHEINFO_LEN][..])
    );

    let v6 = parse_message(&messages[1]);
    assert_eq!(v6.header.msg_type, RTM_NEWADDR);
    let ifa = IfAddrMsg::parse(v6.payload).unwrap();
    assert_eq!(ifa.family, AF_INET6);
    assert_eq!(ifa.prefix_len, 128);
    assert_eq!(ifa.scope, RT_SCOPE_HOST);
    assert_eq!(ifa.index, 1);
    let attrs = attrs_after(v6.payload, IfAddrMsg::LEN);
    let expected_v6 = RouteIp::LOOPBACK_V6.octets().0;
    assert_eq!(attr(&attrs, IFA_ADDRESS), Some(&expected_v6[..]));
    assert_eq!(attr(&attrs, IFA_LOCAL), Some(&expected_v6[..]));
    assert_eq!(attr(&attrs, IFA_LABEL), Some(&b"lo\0"[..]));
    assert_eq!(attr(&attrs, IFA_BROADCAST), None);
    assert_eq!(
        attr(&attrs, IFA_CACHEINFO),
        Some(&[0u8; IFA_CACHEINFO_LEN][..])
    );

    let done = parse_message(&messages[2]);
    assert_eq!(done.header.msg_type, NLMSG_DONE);
    assert_eq!(done.header.seq, 31);
    assert_eq!(done.header.pid, 9);
}

#[test]
fn getaddr_single_query_filters_family_and_unknown_index() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let socket = route_socket();

    let body = ifaddr(AF_INET, 0, 0, 1);
    let bytes = request(RTM_GETADDR, NlMsgFlags::REQUEST, 41, 3, &body);
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    let reply = parse_message(&messages[0]);
    assert_eq!(reply.header.msg_type, RTM_NEWADDR);
    assert_eq!(reply.header.flags & NlMsgFlags::MULTI.bits(), 0);
    let ifa = IfAddrMsg::parse(reply.payload).unwrap();
    assert_eq!(ifa.family, AF_INET);

    let body = ifaddr(AF_INET6, 0, 0, 1);
    let bytes = request(RTM_GETADDR, NlMsgFlags::REQUEST, 42, 3, &body);
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    let ifa = IfAddrMsg::parse(parse_message(&messages[0]).payload).unwrap();
    assert_eq!(ifa.family, AF_INET6);

    let body = ifaddr(AF_INET, 0, 0, 77);
    let bytes = request(
        RTM_GETADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        43,
        3,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 43, 3, Errno::ENODEV);

    let body = ifaddr(AF_INET, 32, 0, 1);
    let bytes = request(RTM_GETADDR, NlMsgFlags::REQUEST, 44, 3, &body);
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 44, 3, Errno::EADDRNOTAVAIL);
}

#[test]
fn getroute_dump_reports_loopback_routes_and_unknown_family_errors() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let socket = route_socket();

    let bytes = request(
        RTM_GETROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::DUMP | NlMsgFlags::ACK,
        51,
        5,
        &[],
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 3, "two loopback routes plus NLMSG_DONE");
    for message in &messages[..2] {
        let route = parse_message(message);
        assert_eq!(route.header.msg_type, RTM_NEWROUTE);
        assert_eq!(route.header.seq, 51);
        assert_eq!(route.header.pid, 5);
        assert!(NlMsgFlags(route.header.flags).contains(NlMsgFlags::MULTI));
        let rtm = RtMsg::parse(route.payload).unwrap();
        assert_eq!(rtm.route_type, RTN_UNICAST);
        assert_eq!(rtm.protocol, RTPROT_KERNEL);
        assert_eq!(rtm.table, RT_TABLE_MAIN as u8);
    }
    let done = parse_message(&messages[2]);
    assert_eq!(done.header.msg_type, NLMSG_DONE);
    assert_eq!(done.header.seq, 51);
    assert_eq!(done.header.pid, 5);

    let bytes = request(
        RTM_GETROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        52,
        5,
        &[0u8; 12],
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 52, 5, Errno::EAFNOSUPPORT);
}

#[test]
fn validation_rejects_bad_frames_and_handles_multiple_messages() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let socket = route_socket();
    let creds = Ucred::default();

    assert_eq!(
        socket.send_message(0, 0, &[0u8; 8], creds).err().unwrap(),
        KernelError::InvalidArgument
    );
    assert!(!socket.readable());

    let mut short = request(RTM_GETLINK, NlMsgFlags::REQUEST, 1, 1, &[]);
    short[0..4].copy_from_slice(&8u32.to_le_bytes());
    assert_eq!(
        socket.send_message(0, 0, &short, creds).err().unwrap(),
        KernelError::InvalidArgument
    );

    let mut long = request(RTM_GETLINK, NlMsgFlags::REQUEST, 1, 1, &[]);
    long[0..4].copy_from_slice(&64u32.to_le_bytes());
    assert_eq!(
        socket.send_message(0, 0, &long, creds).err().unwrap(),
        KernelError::InvalidArgument
    );

    let mut unaligned = alloc::vec![0u8; 19];
    unaligned[0..4].copy_from_slice(&17u32.to_le_bytes());
    unaligned[4..6].copy_from_slice(&NLMSG_NOOP.to_le_bytes());
    assert_eq!(
        socket.send_message(0, 0, &unaligned, creds),
        Ok(unaligned.len())
    );
    assert!(!socket.readable());

    let noop = request(NLMSG_NOOP, NlMsgFlags::empty(), 2, 2, &[]);
    assert_eq!(socket.send_message(0, 0, &noop, creds), Ok(noop.len()));
    assert!(!socket.readable());

    let malformed = request(RTM_GETLINK, NlMsgFlags::REQUEST, 3, 3, &[0, 0]);
    let messages = send_and_drain(&socket, &malformed);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 3, 3, Errno::EINVAL);

    let unknown = request(RTM_DELLINK + 100, NlMsgFlags::REQUEST, 4, 4, &[]);
    let messages = send_and_drain(&socket, &unknown);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 4, 4, Errno::EOPNOTSUPP);

    let mut multi = request(
        RTM_SETLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        10,
        20,
        &IfInfoMsg {
            index: 1,
            flags: IFF_UP,
            change: IFF_UP,
            ..IfInfoMsg::default()
        }
        .to_bytes(),
    );
    let second = request(
        RTM_SETLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        11,
        20,
        &IfInfoMsg {
            index: 1,
            flags: IFF_UP | IFF_RUNNING,
            change: IFF_UP | IFF_RUNNING,
            ..IfInfoMsg::default()
        }
        .to_bytes(),
    );
    multi.extend_from_slice(&second);
    let messages = send_and_drain(&socket, &multi);
    assert_eq!(messages.len(), 2);
    assert_ack(&messages[0], 10, 20);
    assert_ack(&messages[1], 11, 20);
    clear_route_provider();
}
