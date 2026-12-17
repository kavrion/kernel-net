//! Host tests for the rtnetlink route provider hook.

use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::addr::{Ipv4Addr, MacAddr};
use crate::netlink::{
    NLMSG_DONE, NlMsgFlags, RTM_DELADDR, RTM_GETLINK, RTM_NEWADDR, RTM_NEWLINK, RTM_SETLINK,
    TEST_LOCK,
};

use super::tests::{
    assert_ack, assert_error, attr, attrs_after, ifaddr, parse_message, push_test_attr, request,
    route_socket, send_and_drain,
};
use super::*;

struct TestProvider {
    snapshot: RouteSnapshot,
}

impl RouteProvider for TestProvider {
    fn snapshot(&self) -> RouteSnapshot {
        self.snapshot.clone()
    }
}

struct MutableProvider {
    snapshot: SpinLock<RouteSnapshot>,
}

impl RouteProvider for MutableProvider {
    fn snapshot(&self) -> RouteSnapshot {
        self.snapshot.lock().clone()
    }

    fn set_link_flags(&self, ifindex: u32, flags: u32) -> KernelResult<()> {
        let mut snapshot = self.snapshot.lock();
        let Some(link) = snapshot.link_mut(ifindex) else {
            return Err(KernelError::Abi(Errno::ENODEV));
        };
        link.flags = flags;
        Ok(())
    }

    fn add_addr(&self, addr: &RouteAddr) -> KernelResult<()> {
        let mut snapshot = self.snapshot.lock();
        if snapshot.link(addr.ifindex).is_none() {
            return Err(KernelError::Abi(Errno::ENODEV));
        }
        snapshot.addrs.push(addr.clone());
        Ok(())
    }

    fn del_addr(&self, addr: &RouteAddr) -> KernelResult<()> {
        let mut snapshot = self.snapshot.lock();
        let before = snapshot.addrs.len();
        snapshot
            .addrs
            .retain(|entry| !(entry.ifindex == addr.ifindex && entry.address == addr.address));
        if snapshot.addrs.len() == before {
            return Err(KernelError::Abi(Errno::EADDRNOTAVAIL));
        }
        Ok(())
    }
}

#[test]
fn provider_snapshot_and_readonly_mutation_errors() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let provider = Arc::new(TestProvider {
        snapshot: RouteSnapshot {
            links: alloc::vec![RouteLink::ethernet(
                2,
                "eth0",
                MacAddr::new([0x02, 0, 0, 0, 0, 1])
            )],
            addrs: alloc::vec![RouteAddr::ipv4(2, Ipv4Addr::new(10, 0, 0, 2), 24)],
            routes: alloc::vec::Vec::new(),
            neighbors: alloc::vec::Vec::new(),
        },
    });
    let dynamic: Arc<dyn RouteProvider> = provider.clone();
    set_route_provider(dynamic);

    let snapshot = route_snapshot();
    assert_eq!(snapshot.links.len(), 1);
    assert_eq!(snapshot.links[0].name, "eth0");
    assert_eq!(snapshot.addrs.len(), 1);

    let socket = route_socket();
    let bytes = request(
        RTM_GETLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::DUMP,
        81,
        1,
        &[],
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 2);
    let link_reply = parse_message(&messages[0]);
    let attrs = attrs_after(link_reply.payload, IfInfoMsg::LEN);
    assert_eq!(attr(&attrs, IFLA_IFNAME), Some(&b"eth0\0"[..]));
    assert_eq!(attr(&attrs, IFLA_ADDRESS), Some(&[0x02, 0, 0, 0, 0, 1][..]));
    assert_eq!(attr(&attrs, IFLA_LINKINFO), None);

    let mut new_addr = ifaddr(AF_INET, 24, RT_SCOPE_UNIVERSE, 2);
    push_test_attr(&mut new_addr, IFA_LOCAL, &[10, 0, 0, 3]);
    let bytes = request(
        RTM_NEWADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        82,
        1,
        &new_addr,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 82, 1, Errno::EOPNOTSUPP);

    let set = IfInfoMsg {
        index: 2,
        flags: IFF_UP,
        change: IFF_UP,
        ..IfInfoMsg::default()
    }
    .to_bytes();
    let bytes = request(
        RTM_NEWLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        83,
        1,
        &set,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 83, 1, Errno::EOPNOTSUPP);

    let mut del = ifaddr(AF_INET, 24, RT_SCOPE_UNIVERSE, 2);
    push_test_attr(&mut del, IFA_LOCAL, &[10, 0, 0, 2]);
    let bytes = request(
        RTM_DELADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        84,
        1,
        &del,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 84, 1, Errno::EOPNOTSUPP);

    clear_route_provider();
    assert_eq!(route_snapshot(), RouteSnapshot::loopback());
}

#[test]
fn readonly_provider_accepts_loopback_flags_with_overlay() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let provider = Arc::new(TestProvider {
        snapshot: RouteSnapshot::loopback(),
    });
    let dynamic: Arc<dyn RouteProvider> = provider.clone();
    set_route_provider(dynamic);
    let socket = route_socket();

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
        85,
        1,
        &down,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_ack(&messages[0], 85, 1);
    assert_eq!(route_snapshot().link(1).unwrap().flags, IFF_LOOPBACK);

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
        86,
        1,
        &up,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_ack(&messages[0], 86, 1);
    assert_eq!(route_snapshot().link(1).unwrap().flags, LOOPBACK_FLAGS);
    assert_eq!(provider.snapshot().link(1).unwrap().flags, LOOPBACK_FLAGS);

    let mut new_addr = ifaddr(AF_INET, 32, RT_SCOPE_HOST, 1);
    push_test_attr(&mut new_addr, IFA_LOCAL, &[127, 0, 0, 9]);
    let bytes = request(
        RTM_NEWADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        87,
        1,
        &new_addr,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_error(&messages[0], 87, 1, Errno::EOPNOTSUPP);

    clear_route_provider();
    assert_eq!(route_snapshot(), RouteSnapshot::loopback());
}

#[test]
fn mutable_provider_receives_link_and_address_changes() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let mut initial = RouteSnapshot {
        links: alloc::vec![RouteLink::ethernet(
            2,
            "eth0",
            MacAddr::new([0x02, 0, 0, 0, 0, 1])
        )],
        addrs: alloc::vec::Vec::new(),
        routes: alloc::vec::Vec::new(),
        neighbors: alloc::vec::Vec::new(),
    };
    initial.links[0].flags = 0;
    let provider = Arc::new(MutableProvider {
        snapshot: SpinLock::new(initial),
    });
    let dynamic: Arc<dyn RouteProvider> = provider.clone();
    set_route_provider(dynamic);
    let socket = route_socket();

    let set = IfInfoMsg {
        index: 2,
        flags: IFF_UP | IFF_RUNNING,
        change: IFF_UP,
        ..IfInfoMsg::default()
    }
    .to_bytes();
    let bytes = request(
        RTM_SETLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        91,
        2,
        &set,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_ack(&messages[0], 91, 2);
    assert_eq!(provider.snapshot().links[0].flags, IFF_UP);

    let mut new_addr = ifaddr(AF_INET6, 64, RT_SCOPE_LINK, 2);
    let mut v6 = [0u8; 16];
    v6[0] = 0xfe;
    v6[1] = 0x80;
    push_test_attr(&mut new_addr, IFA_ADDRESS, &v6);
    let bytes = request(
        RTM_NEWADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        92,
        2,
        &new_addr,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_ack(&messages[0], 92, 2);
    let snapshot = provider.snapshot();
    assert_eq!(snapshot.addrs.len(), 1);
    assert_eq!(snapshot.addrs[0].prefix_len, 64);
    assert_eq!(snapshot.addrs[0].label, "eth0");

    let mut del = ifaddr(AF_INET6, 64, RT_SCOPE_LINK, 2);
    push_test_attr(&mut del, IFA_ADDRESS, &v6);
    let bytes = request(
        RTM_DELADDR,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        93,
        2,
        &del,
    );
    let messages = send_and_drain(&socket, &bytes);
    assert_eq!(messages.len(), 1);
    assert_ack(&messages[0], 93, 2);
    assert!(provider.snapshot().addrs.is_empty());
    clear_route_provider();
}

#[test]
fn dump_request_tolerates_zero_padding_after_the_last_message() {
    let _guard = TEST_LOCK.lock().unwrap();
    clear_route_provider();
    let socket = route_socket();
    let bytes = request(
        RTM_GETLINK,
        NlMsgFlags::REQUEST | NlMsgFlags::DUMP,
        91,
        3,
        &[],
    );
    let mut padded = bytes;
    padded.resize(padded.len() + 24, 0);
    let messages = send_and_drain(&socket, &padded);
    assert_eq!(messages.len(), 2);
    assert_eq!(parse_message(&messages[0]).header.msg_type, RTM_NEWLINK);
    assert_eq!(parse_message(&messages[1]).header.msg_type, NLMSG_DONE);
}
