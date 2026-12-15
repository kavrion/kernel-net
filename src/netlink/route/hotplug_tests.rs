//! Host tests for rtnetlink multicast hotplug notifications.

use kernel_abi::structs::Ucred;

use crate::netlink::{
    KOBJECT_UEVENT_KERNEL_GROUP, NetlinkProtocol, NetlinkSocket, NetlinkSocketType, RTM_DELADDR,
    RTM_DELLINK, RTM_NEWADDR, RTM_NEWLINK, TEST_LOCK,
};

use super::tests::{attr, attrs_after, drain_messages, parse_message, route_socket};
use super::*;

#[test]
fn hotplug_multicast_link_and_address_groups() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();

    let link_sub = route_socket();
    let ipv4_sub = route_socket();
    let ipv6_sub = route_socket();
    let unsubscribed = route_socket();
    let kobject = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
    link_sub.bind(0, 1 << (RTNLGRP_LINK - 1)).unwrap();
    ipv4_sub.bind(0, 1 << (RTNLGRP_IPV4_IFADDR - 1)).unwrap();
    ipv6_sub.bind(0, 1 << (RTNLGRP_IPV6_IFADDR - 1)).unwrap();
    unsubscribed.bind(0, 0).unwrap();
    kobject.bind(0, KOBJECT_UEVENT_KERNEL_GROUP).unwrap();
    let _ = drain_messages(&kobject);

    let link = RouteLink::loopback();
    assert_eq!(broadcast_route_link(&link, true), 1);
    let mut buffer = [0u8; 2048];
    let received = link_sub.recv_message(&mut buffer).unwrap();
    assert_eq!(received.source_pid, 0);
    assert_eq!(received.source_groups, 1 << (RTNLGRP_LINK - 1));
    assert_eq!(received.creds, Ucred::default());
    let message = parse_message(&buffer[..received.len]);
    assert_eq!(message.header.msg_type, RTM_NEWLINK);
    assert_eq!(message.header.seq, 0);
    assert_eq!(message.header.pid, 0);
    let attrs = attrs_after(message.payload, IfInfoMsg::LEN);
    assert_eq!(attr(&attrs, IFLA_IFNAME), Some(&b"lo\0"[..]));
    assert!(!ipv4_sub.readable());
    assert!(!unsubscribed.readable());
    assert!(!kobject.readable());

    assert_eq!(broadcast_route_link(&link, false), 1);
    let received = link_sub.recv_message(&mut buffer).unwrap();
    let message = parse_message(&buffer[..received.len]);
    assert_eq!(message.header.msg_type, RTM_DELLINK);

    let addr_v4 = RouteAddr::loopback_ipv4();
    assert_eq!(broadcast_route_addr(&addr_v4, true), 1);
    let received = ipv4_sub.recv_message(&mut buffer).unwrap();
    assert_eq!(received.source_pid, 0);
    assert_eq!(received.source_groups, 1 << (RTNLGRP_IPV4_IFADDR - 1));
    assert_eq!(received.creds, Ucred::default());
    let message = parse_message(&buffer[..received.len]);
    assert_eq!(message.header.msg_type, RTM_NEWADDR);
    assert_eq!(message.header.seq, 0);
    assert_eq!(message.header.pid, 0);
    let attrs = attrs_after(message.payload, IfAddrMsg::LEN);
    assert_eq!(attr(&attrs, IFA_LOCAL), Some(&[127, 0, 0, 1][..]));
    assert_eq!(attr(&attrs, IFA_LABEL), Some(&b"lo\0"[..]));
    assert!(!link_sub.readable());
    assert!(!ipv6_sub.readable());

    assert_eq!(broadcast_route_addr(&addr_v4, false), 1);
    let received = ipv4_sub.recv_message(&mut buffer).unwrap();
    let message = parse_message(&buffer[..received.len]);
    assert_eq!(message.header.msg_type, RTM_DELADDR);

    let addr_v6 = RouteAddr::loopback_ipv6();
    assert_eq!(broadcast_route_addr(&addr_v6, true), 1);
    let received = ipv6_sub.recv_message(&mut buffer).unwrap();
    assert_eq!(received.source_groups, 1 << (RTNLGRP_IPV6_IFADDR - 1));
    let message = parse_message(&buffer[..received.len]);
    assert_eq!(message.header.msg_type, RTM_NEWADDR);
    let attrs = attrs_after(message.payload, IfAddrMsg::LEN);
    assert_eq!(
        attr(&attrs, IFA_LOCAL),
        Some(&RouteIp::LOOPBACK_V6.octets().0[..])
    );
    assert!(!ipv4_sub.readable());
    assert!(!kobject.readable());
    clear_route_provider();
}

#[test]
fn membership_updates_route_groups() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let addr_v4 = RouteAddr::loopback_ipv4();
    let member = route_socket();
    member.bind(0, 0).unwrap();
    assert!(!member.readable());
    member.set_membership(RTNLGRP_IPV4_IFADDR, true).unwrap();
    assert_eq!(member.groups_mask(), 1 << (RTNLGRP_IPV4_IFADDR - 1));
    assert_eq!(broadcast_route_addr(&addr_v4, true), 1);
    assert_eq!(drain_messages(&member).len(), 1);
    member.set_membership(RTNLGRP_IPV4_IFADDR, false).unwrap();
    assert_eq!(member.groups_mask(), 0);
    assert_eq!(broadcast_route_addr(&addr_v4, true), 0);
    assert!(!member.readable());
    clear_route_provider();
}
