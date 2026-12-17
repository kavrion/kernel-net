//! Host tests for rtnetlink route, neighbor and multicast operations.

use alloc::vec;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::structs::Ucred;

use crate::netlink::{
    NLMSG_DONE, NlMsgFlags, RTM_DELADDR, RTM_DELNEIGH, RTM_DELROUTE, RTM_GETNEIGH, RTM_GETROUTE,
    RTM_NEWADDR, RTM_NEWLINK, RTM_NEWNEIGH, RTM_NEWROUTE, RTM_SETLINK, RTNLGRP_IPV4_IFADDR,
    RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV6_IFADDR, RTNLGRP_IPV6_ROUTE, RTNLGRP_LINK, RTNLGRP_NEIGH,
    TEST_LOCK,
};

use super::tests::{
    assert_ack, assert_error, attr, attrs_after, drain_messages, ifaddr, parse_message,
    push_test_attr, request, route_socket, send_and_drain,
};
use super::*;

fn rtmsg_body(
    family: u8,
    dst_len: u8,
    protocol: u8,
    scope: u8,
    route_type: u8,
    table: u8,
) -> Vec<u8> {
    RtMsg {
        family,
        dst_len,
        src_len: 0,
        tos: 0,
        table,
        protocol,
        scope,
        route_type,
        flags: 0,
    }
    .to_bytes()
    .to_vec()
}

fn group_bit(group: u32) -> u32 {
    1u32 << (group - 1)
}

fn drain_one(socket: &NetlinkSocket) -> Vec<u8> {
    let mut buffer = [0u8; 2048];
    let received = socket.recv_message(&mut buffer).unwrap();
    buffer[..received.len].to_vec()
}

#[test]
fn getroute_dump_attributes_filters_and_lookup() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let socket = route_socket();

    let mut body = rtmsg_body(AF_INET, 0, RTPROT_UNSPEC, 0, 0, 0);
    let bytes = request(
        RTM_GETROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::DUMP | NlMsgFlags::ACK,
        101,
        7,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 2, "IPv4 loopback route plus DONE (no ACK)");
    let route = parse_message(&messages[0]);
    assert_eq!(route.header.msg_type, RTM_NEWROUTE);
    assert!(NlMsgFlags(route.header.flags).contains(NlMsgFlags::MULTI));
    let rtm = RtMsg::parse(route.payload).unwrap();
    assert_eq!(rtm.family, AF_INET);
    assert_eq!(rtm.dst_len, 8);
    let attrs = attrs_after(route.payload, RtMsg::LEN);
    assert_eq!(attr(&attrs, RTA_DST), Some(&[127, 0, 0, 0][..]));
    assert_eq!(attr(&attrs, RTA_OIF), Some(&1u32.to_le_bytes()[..]));
    assert_eq!(attr(&attrs, RTA_TABLE), Some(&254u32.to_le_bytes()[..]));
    assert_eq!(parse_message(&messages[1]).header.msg_type, NLMSG_DONE);

    // Protocol filter that matches nothing returns only NLMSG_DONE.
    body = rtmsg_body(AF_INET, 0, RTPROT_STATIC, 0, 0, 0);
    let bytes = request(
        RTM_GETROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::DUMP,
        102,
        7,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_eq!(parse_message(&messages[0]).header.msg_type, NLMSG_DONE);

    // Kernel protocol filter returns the IPv4 loopback route.
    body = rtmsg_body(AF_INET, 0, RTPROT_KERNEL, 0, 0, 0);
    let bytes = request(
        RTM_GETROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::DUMP,
        103,
        7,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 2);

    // Non-main table filter returns nothing.
    body = rtmsg_body(AF_INET, 0, RTPROT_UNSPEC, 0, 0, RT_TABLE_LOCAL as u8);
    let bytes = request(
        RTM_GETROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::DUMP,
        104,
        7,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);

    // Route lookup returns the longest matching prefix with RTM_F_CLONED.
    let mut lookup = rtmsg_body(AF_INET, 0, RTPROT_UNSPEC, 0, 0, 0);
    push_test_attr(&mut lookup, RTA_DST, &[127, 0, 0, 1]);
    let bytes = request(
        RTM_GETROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        105,
        7,
        &lookup,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 2);
    let reply = parse_message(&messages[0]);
    assert_eq!(reply.header.msg_type, RTM_NEWROUTE);
    assert_eq!(reply.header.flags & NlMsgFlags::MULTI.bits(), 0);
    let rtm = RtMsg::parse(reply.payload).unwrap();
    assert_eq!(rtm.flags & RTM_F_CLONED, RTM_F_CLONED);
    assert_ack(&messages[1], 105, 7);

    let mut miss = rtmsg_body(AF_INET, 0, RTPROT_UNSPEC, 0, 0, 0);
    push_test_attr(&mut miss, RTA_DST, &[192, 0, 2, 1]);
    let bytes = request(
        RTM_GETROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        106,
        7,
        &miss,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 106, 7, Errno::ENETUNREACH);

    // A lookup without RTA_DST is EINVAL.
    let bytes = request(
        RTM_GETROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        107,
        7,
        &rtmsg_body(AF_INET, 0, 0, 0, 0, 0),
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_error(&messages[0], 107, 7, Errno::EINVAL);
}

#[test]
fn newroute_delroute_ack_errors_and_multicast() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let socket = route_socket();
    let subscriber = route_socket();
    subscriber
        .bind(
            0,
            group_bit(RTNLGRP_IPV4_ROUTE) | group_bit(RTNLGRP_IPV6_ROUTE),
        )
        .unwrap();

    let mut body = rtmsg_body(AF_INET, 24, RTPROT_STATIC, RT_SCOPE_LINK, RTN_UNICAST, 254);
    push_test_attr(&mut body, RTA_DST, &[192, 0, 2, 0]);
    push_test_attr(&mut body, RTA_OIF, &1u32.to_le_bytes());
    push_test_attr(&mut body, RTA_PRIORITY, &100u32.to_le_bytes());
    push_test_attr(&mut body, RTA_GATEWAY, &[192, 0, 2, 1]);
    let bytes = request(
        RTM_NEWROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK | NlMsgFlags::ROOT | NlMsgFlags::MATCH,
        111,
        3,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_ack(&messages[0], 111, 3);

    let event = drain_one(&subscriber);
    let message = parse_message(&event);
    assert_eq!(message.header.msg_type, RTM_NEWROUTE);
    assert_eq!(message.header.pid, 0);
    let rtm = RtMsg::parse(message.payload).unwrap();
    assert_eq!(rtm.protocol, RTPROT_STATIC);
    assert_eq!(rtm.dst_len, 24);
    let attrs = attrs_after(message.payload, RtMsg::LEN);
    assert_eq!(attr(&attrs, RTA_GATEWAY), Some(&[192, 0, 2, 1][..]));
    assert_eq!(attr(&attrs, RTA_PRIORITY), Some(&100u32.to_le_bytes()[..]));
    let received = subscriber.recv_message(&mut [0u8; 0]);
    assert!(received.is_err());

    // Creating the same key with NLM_F_EXCL is EEXIST and broadcasts nothing.
    let bytes = request(
        RTM_NEWROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK | NlMsgFlags::MATCH,
        112,
        3,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 112, 3, Errno::EEXIST);
    assert!(!subscriber.readable());

    // The new route is visible in a protocol-filtered dump.
    let dump = rtmsg_body(AF_INET, 0, RTPROT_STATIC, 0, 0, 0);
    let bytes = request(
        RTM_GETROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::DUMP,
        113,
        3,
        &dump,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 2);
    let parsed = parse_message(&messages[0]);
    let rtm = RtMsg::parse(parsed.payload).unwrap();
    assert_eq!(rtm.dst_len, 24);

    // IPv6 route broadcasts on RTNLGRP_IPV6_ROUTE.
    let mut v6 = rtmsg_body(
        AF_INET6,
        64,
        RTPROT_STATIC,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
        254,
    );
    let mut dst = [0u8; 16];
    dst[0] = 0x20;
    dst[1] = 0x01;
    push_test_attr(&mut v6, RTA_DST, &dst);
    push_test_attr(&mut v6, RTA_OIF, &1u32.to_le_bytes());
    let bytes = request(
        RTM_NEWROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        114,
        3,
        &v6,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_ack(&messages[0], 114, 3);
    let mut buffer = [0u8; 2048];
    let received = subscriber.recv_message(&mut buffer).unwrap();
    assert_eq!(received.source_groups, group_bit(RTNLGRP_IPV6_ROUTE));
    assert_eq!(
        parse_message(&buffer[..received.len]).header.msg_type,
        RTM_NEWROUTE
    );

    // Delete returns ACK and broadcasts RTM_DELROUTE; a second delete is ESRCH.
    let bytes = request(
        RTM_DELROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        115,
        3,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_ack(&messages[0], 115, 3);
    let event = drain_one(&subscriber);
    assert_eq!(parse_message(&event).header.msg_type, RTM_DELROUTE);
    let bytes = request(
        RTM_DELROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        116,
        3,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_error(&messages[0], 116, 3, Errno::ESRCH);

    // Validation: unknown device, bad family, bad prefix and multipath.
    let mut unknown = rtmsg_body(AF_INET, 24, RTPROT_STATIC, 0, RTN_UNICAST, 254);
    push_test_attr(&mut unknown, RTA_DST, &[192, 0, 2, 0]);
    push_test_attr(&mut unknown, RTA_OIF, &99u32.to_le_bytes());
    let bytes = request(
        RTM_NEWROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        117,
        3,
        &unknown,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_error(&messages[0], 117, 3, Errno::ENODEV);

    let bad_family = rtmsg_body(99, 0, RTPROT_STATIC, 0, RTN_UNICAST, 254);
    let bytes = request(
        RTM_NEWROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        118,
        3,
        &bad_family,
    );
    assert_error(
        &send_and_drain(&socket, &bytes)[0],
        118,
        3,
        Errno::EAFNOSUPPORT,
    );

    let mut bad_prefix = rtmsg_body(AF_INET, 33, RTPROT_STATIC, 0, RTN_UNICAST, 254);
    push_test_attr(&mut bad_prefix, RTA_DST, &[192, 0, 2, 0]);
    push_test_attr(&mut bad_prefix, RTA_OIF, &1u32.to_le_bytes());
    let bytes = request(
        RTM_NEWROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        119,
        3,
        &bad_prefix,
    );
    assert_error(&send_and_drain(&socket, &bytes)[0], 119, 3, Errno::EINVAL);

    let mut multipath = rtmsg_body(AF_INET, 24, RTPROT_STATIC, 0, RTN_UNICAST, 254);
    push_test_attr(&mut multipath, RTA_DST, &[192, 0, 2, 0]);
    push_test_attr(&mut multipath, RTA_MULTIPATH, &[0u8; 8]);
    let bytes = request(
        RTM_NEWROUTE,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        120,
        3,
        &multipath,
    );
    assert_error(
        &send_and_drain(&socket, &bytes)[0],
        120,
        3,
        Errno::EOPNOTSUPP,
    );
}

#[test]
fn link_address_and_neighbor_mutations_broadcast_groups() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let socket = route_socket();
    let subscriber = route_socket();
    subscriber
        .bind(
            0,
            group_bit(RTNLGRP_LINK)
                | group_bit(RTNLGRP_IPV4_IFADDR)
                | group_bit(RTNLGRP_IPV6_IFADDR)
                | group_bit(RTNLGRP_NEIGH),
        )
        .unwrap();

    // Link down/up sends RTM_NEWLINK with the updated flags.
    let down = IfInfoMsg {
        index: 1,
        flags: 0,
        change: IFF_UP,
        ..IfInfoMsg::default()
    }
    .to_bytes();
    let bytes = request(
        RTM_SETLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        121,
        2,
        &down,
    );
    assert_ack(&send_and_drain(&socket, &bytes)[0], 121, 2);
    let event = drain_one(&subscriber);
    let message = parse_message(&event);
    assert_eq!(message.header.msg_type, RTM_NEWLINK);
    let ifi = IfInfoMsg::parse(message.payload).unwrap();
    assert_eq!(ifi.index, 1);
    assert_eq!(ifi.flags & IFF_UP, 0);
    assert_eq!(ifi.flags & IFF_LOOPBACK, IFF_LOOPBACK);

    let up = IfInfoMsg {
        index: 1,
        flags: IFF_UP | IFF_RUNNING,
        change: IFF_UP | IFF_RUNNING,
        ..IfInfoMsg::default()
    }
    .to_bytes();
    let bytes = request(
        RTM_NEWLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        122,
        2,
        &up,
    );
    assert_ack(&send_and_drain(&socket, &bytes)[0], 122, 2);
    let event = drain_one(&subscriber);
    let message = parse_message(&event);
    assert_eq!(message.header.msg_type, RTM_NEWLINK);
    assert_eq!(
        IfInfoMsg::parse(message.payload).unwrap().flags & IFF_UP,
        IFF_UP
    );

    // IPv6 address add/delete broadcasts on RTNLGRP_IPV6_IFADDR.
    let mut addr6 = ifaddr(AF_INET6, 64, RT_SCOPE_LINK, 1);
    let mut v6 = [0u8; 16];
    v6[0] = 0xfd;
    push_test_attr(&mut addr6, IFA_ADDRESS, &v6);
    push_test_attr(&mut addr6, IFA_LOCAL, &v6);
    let bytes = request(
        RTM_NEWADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        123,
        2,
        &addr6,
    );
    assert_ack(&send_and_drain(&socket, &bytes)[0], 123, 2);
    let mut buffer = [0u8; 2048];
    let received = subscriber.recv_message(&mut buffer).unwrap();
    assert_eq!(received.source_groups, group_bit(RTNLGRP_IPV6_IFADDR));
    let message = parse_message(&buffer[..received.len]);
    assert_eq!(message.header.msg_type, RTM_NEWADDR);
    let attrs = attrs_after(message.payload, IfAddrMsg::LEN);
    assert_eq!(attr(&attrs, IFA_LOCAL), Some(&v6[..]));

    let bytes = request(
        RTM_DELADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        124,
        2,
        &addr6,
    );
    assert_ack(&send_and_drain(&socket, &bytes)[0], 124, 2);
    let received = subscriber.recv_message(&mut buffer).unwrap();
    assert_eq!(received.source_groups, group_bit(RTNLGRP_IPV6_IFADDR));
    assert_eq!(
        parse_message(&buffer[..received.len]).header.msg_type,
        RTM_DELADDR
    );

    // IPv4 address add broadcasts on RTNLGRP_IPV4_IFADDR.
    let mut addr4 = ifaddr(AF_INET, 32, RT_SCOPE_HOST, 1);
    push_test_attr(&mut addr4, IFA_LOCAL, &[127, 0, 0, 5]);
    let bytes = request(
        RTM_NEWADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        125,
        2,
        &addr4,
    );
    assert_ack(&send_and_drain(&socket, &bytes)[0], 125, 2);
    let received = subscriber.recv_message(&mut buffer).unwrap();
    assert_eq!(received.source_groups, group_bit(RTNLGRP_IPV4_IFADDR));
    assert_eq!(
        parse_message(&buffer[..received.len]).header.msg_type,
        RTM_NEWADDR
    );

    // Neighbor add/dump/lookup/delete and RTNLGRP_NEIGH notification.
    let mut neighbor = NdMsg {
        family: AF_INET,
        pad1: 0,
        pad2: 0,
        index: 1,
        state: NUD_PERMANENT,
        flags: 0,
        route_type: RTN_UNICAST,
    }
    .to_bytes()
    .to_vec();
    push_test_attr(&mut neighbor, NDA_DST, &[127, 0, 0, 9]);
    push_test_attr(&mut neighbor, NDA_LLADDR, &[0x02, 0, 0, 0, 0, 9]);
    let bytes = request(
        RTM_NEWNEIGH,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        126,
        2,
        &neighbor,
    );
    assert_ack(&send_and_drain(&socket, &bytes)[0], 126, 2);
    let received = subscriber.recv_message(&mut buffer).unwrap();
    assert_eq!(received.source_groups, group_bit(RTNLGRP_NEIGH));
    let message = parse_message(&buffer[..received.len]);
    assert_eq!(message.header.msg_type, RTM_NEWNEIGH);
    let attrs = attrs_after(message.payload, NdMsg::LEN);
    assert_eq!(attr(&attrs, NDA_DST), Some(&[127, 0, 0, 9][..]));
    assert_eq!(attr(&attrs, NDA_LLADDR), Some(&[0x02, 0, 0, 0, 0, 9][..]));

    let bytes = request(
        RTM_GETNEIGH,
        NlMsgFlags::REQUEST | NlMsgFlags::DUMP,
        127,
        2,
        &[],
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 2);
    assert_eq!(parse_message(&messages[0]).header.msg_type, RTM_NEWNEIGH);
    assert_eq!(parse_message(&messages[1]).header.msg_type, NLMSG_DONE);

    let mut lookup = NdMsg {
        family: AF_INET,
        pad1: 0,
        pad2: 0,
        index: 1,
        state: 0,
        flags: 0,
        route_type: 0,
    }
    .to_bytes()
    .to_vec();
    push_test_attr(&mut lookup, NDA_DST, &[127, 0, 0, 9]);
    let bytes = request(
        RTM_GETNEIGH,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        128,
        2,
        &lookup,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 2);
    assert_eq!(parse_message(&messages[0]).header.msg_type, RTM_NEWNEIGH);
    assert_ack(&messages[1], 128, 2);

    let bytes = request(
        RTM_DELNEIGH,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        129,
        2,
        &neighbor,
    );
    assert_ack(&send_and_drain(&socket, &bytes)[0], 129, 2);
    let received = subscriber.recv_message(&mut buffer).unwrap();
    assert_eq!(
        parse_message(&buffer[..received.len]).header.msg_type,
        RTM_DELNEIGH
    );
    let bytes = request(
        RTM_DELNEIGH,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        130,
        2,
        &neighbor,
    );
    assert_error(&send_and_drain(&socket, &bytes)[0], 130, 2, Errno::ENOENT);

    let mut bad_neighbor = neighbor.clone();
    bad_neighbor[..NdMsg::LEN].copy_from_slice(
        &NdMsg {
            family: AF_INET,
            pad1: 0,
            pad2: 0,
            index: 99,
            state: NUD_PERMANENT,
            flags: 0,
            route_type: RTN_UNICAST,
        }
        .to_bytes(),
    );
    let bytes = request(
        RTM_NEWNEIGH,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        131,
        2,
        &bad_neighbor,
    );
    assert_error(&send_and_drain(&socket, &bytes)[0], 131, 2, Errno::ENODEV);
    let _ = vec![0u8; 0];
    let _ = Ucred::default();
    let _ = drain_messages(&socket);
    clear_route_provider();
}
