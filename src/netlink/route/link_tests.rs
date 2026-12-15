//! Host tests for rtnetlink link and address mutations.

use kernel_abi::Errno;

use crate::addr::Ipv4Addr;
use crate::netlink::{
    NlMsgFlags, RTM_DELADDR, RTM_GETADDR, RTM_NEWADDR, RTM_NEWLINK, RTM_SETLINK, TEST_LOCK,
};

use super::tests::{
    assert_ack, assert_error, ifaddr, push_test_attr, request, route_socket, send_and_drain,
};
use super::*;

#[test]
fn newlink_setlink_loopback_flags_and_unknown_index() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let socket = route_socket();

    let body = IfInfoMsg {
        index: 1,
        flags: 0,
        change: IFF_UP,
        ..IfInfoMsg::default()
    }
    .to_bytes();
    let bytes = request(
        RTM_SETLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        61,
        10,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_ack(&messages[0], 61, 10);
    let snapshot = route_snapshot();
    assert_eq!(snapshot.link(1).unwrap().flags, IFF_LOOPBACK);

    let body = IfInfoMsg {
        index: 1,
        flags: IFF_UP,
        change: IFF_UP,
        ..IfInfoMsg::default()
    }
    .to_bytes();
    let bytes = request(
        RTM_NEWLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        62,
        10,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_ack(&messages[0], 62, 10);
    assert_eq!(route_snapshot().link(1).unwrap().flags, LOOPBACK_FLAGS);

    let body = IfInfoMsg {
        index: 99,
        flags: IFF_UP,
        change: IFF_UP,
        ..IfInfoMsg::default()
    }
    .to_bytes();
    let bytes = request(
        RTM_NEWLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        63,
        10,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 63, 10, Errno::ENODEV);

    let body = IfInfoMsg {
        index: 1,
        flags: IFF_PROMISC,
        change: IFF_PROMISC,
        ..IfInfoMsg::default()
    }
    .to_bytes();
    let bytes = request(
        RTM_SETLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        64,
        10,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 64, 10, Errno::EOPNOTSUPP);

    let mut by_name = IfInfoMsg {
        index: 0,
        flags: IFF_UP | IFF_RUNNING,
        change: IFF_UP | IFF_RUNNING,
        ..IfInfoMsg::default()
    }
    .to_bytes()
    .to_vec();
    push_test_attr(&mut by_name, IFLA_IFNAME, b"lo\0");
    let bytes = request(
        RTM_SETLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        65,
        10,
        &by_name,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_ack(&messages[0], 65, 10);
    clear_route_provider();
}

#[test]
fn newaddr_deladdr_update_default_inventory() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let socket = route_socket();

    let mut body = ifaddr(AF_INET, 32, RT_SCOPE_HOST, 1);
    push_test_attr(&mut body, IFA_LOCAL, &[127, 0, 0, 2]);
    push_test_attr(&mut body, IFA_ADDRESS, &[127, 0, 0, 2]);
    push_test_attr(&mut body, IFA_LABEL, b"lo\0");
    push_test_attr(&mut body, IFA_BROADCAST, &[127, 0, 0, 2]);
    let bytes = request(
        RTM_NEWADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        71,
        12,
        &body,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_ack(&messages[0], 71, 12);
    let snapshot = route_snapshot();
    assert_eq!(snapshot.addrs.len(), 3);
    let added = snapshot
        .addrs
        .iter()
        .find(|entry| entry.address == RouteIp::V4(Ipv4Addr::new(127, 0, 0, 2)))
        .unwrap();
    assert_eq!(added.prefix_len, 32);
    assert_eq!(added.scope, RT_SCOPE_HOST);
    assert_eq!(added.label, "lo");
    assert_eq!(added.broadcast, Some(Ipv4Addr::new(127, 0, 0, 2)));

    let bytes = request(
        RTM_GETADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::DUMP,
        72,
        12,
        &[],
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 4);

    let mut del = ifaddr(AF_INET, 32, RT_SCOPE_HOST, 1);
    push_test_attr(&mut del, IFA_LOCAL, &[127, 0, 0, 2]);
    let bytes = request(
        RTM_DELADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        73,
        12,
        &del,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_ack(&messages[0], 73, 12);
    assert_eq!(route_snapshot().addrs.len(), 2);

    let bytes = request(
        RTM_DELADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        74,
        12,
        &del,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 74, 12, Errno::EADDRNOTAVAIL);

    let mut bad = ifaddr(AF_INET, 32, RT_SCOPE_HOST, 55);
    push_test_attr(&mut bad, IFA_LOCAL, &[10, 0, 0, 1]);
    let bytes = request(
        RTM_NEWADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        75,
        12,
        &bad,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 75, 12, Errno::ENODEV);

    let missing = ifaddr(AF_INET, 32, RT_SCOPE_HOST, 1);
    let bytes = request(
        RTM_NEWADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        76,
        12,
        &missing,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 76, 12, Errno::EINVAL);

    let mut bad_prefix = ifaddr(AF_INET, 33, RT_SCOPE_HOST, 1);
    push_test_attr(&mut bad_prefix, IFA_LOCAL, &[127, 0, 0, 3]);
    let bytes = request(
        RTM_NEWADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        77,
        12,
        &bad_prefix,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 77, 12, Errno::EINVAL);

    clear_route_provider();
}
