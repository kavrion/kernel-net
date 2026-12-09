//! Host tests for `NetStack`: ARP and the UDP socket API.

mod support;

use std::sync::Arc;

use kernel_core::KernelError;
use kernel_net::ethernet::ETH_MIN_FRAME_LEN;
use kernel_net::ipv4::{IPV4_MIN_HEADER_LEN, verify_header_checksum};
use kernel_net::stack::{EPHEMERAL_PORT_END, EPHEMERAL_PORT_START, NetConfig};
use kernel_net::udp::UDP_HEADER_LEN;
use kernel_net::{
    ArpOperation, ArpPacket, ETHERTYPE_ARP, ETHERTYPE_IPV4, EthernetHeader, IPPROTO_UDP, Ipv4Addr,
    Ipv4Header, MacAddr, NetDevice, UdpHeader,
};
use support::*;

#[test]
fn config_and_device_accessors() {
    let (stack, device) = stack();
    assert_eq!(stack.config().ip, LOCAL);
    assert_eq!(stack.config().prefix_len, 24);
    assert_eq!(stack.config().gateway, GW);
    assert_eq!(stack.config().dns, None);
    assert!(Arc::ptr_eq(stack.device(), &device));
    assert_eq!(stack.device().mac(), LOCAL_MAC);
    assert_eq!(stack.device().mtu(), 1500);
}

#[test]
fn arp_miss_sends_broadcast_request() {
    let (mut stack, device) = stack();
    assert_eq!(
        stack.arp_resolve(PEER).err().unwrap(),
        KernelError::WouldBlock
    );
    assert!(stack.arp_pending(PEER));

    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].len(), ETH_MIN_FRAME_LEN);
    let (eth, payload) = EthernetHeader::parse(&frames[0]).unwrap();
    assert_eq!(eth.dst, MacAddr::BROADCAST);
    assert_eq!(eth.src, LOCAL_MAC);
    assert_eq!(eth.ethertype, ETHERTYPE_ARP);
    let arp = ArpPacket::parse(payload).unwrap();
    assert_eq!(arp.operation, ArpOperation::Request);
    assert_eq!(arp.sender_hw, LOCAL_MAC);
    assert_eq!(arp.sender_ip, LOCAL);
    assert_eq!(arp.target_hw, MacAddr::ZERO);
    assert_eq!(arp.target_ip, PEER);
}

#[test]
fn poll_reports_whether_any_frame_was_processed() {
    let (mut stack, device) = stack();
    assert!(!stack.poll());
    device.inject(arp_request_from(PEER_MAC, PEER, LOCAL));
    assert!(stack.poll());
    assert!(!stack.poll());
}

#[test]
fn arp_reply_updates_cache_and_notifies() {
    let (mut stack, device) = stack();
    assert!(stack.arp_resolve(PEER).is_err());
    device.sent();
    device.inject(arp_reply_for(PEER_MAC, PEER));
    assert!(stack.poll());
    assert!(!stack.poll());

    assert!(!stack.arp_pending(PEER));
    assert_eq!(stack.arp_resolve(PEER).unwrap(), PEER_MAC);
    assert_eq!(stack.take_arp_event(), Some((PEER, PEER_MAC)));
    assert_eq!(stack.take_arp_event(), None);
    assert_eq!(stack.arp_cache().len(), 1);
    assert!(device.sent().is_empty());
}

#[test]
fn arp_request_for_us_is_answered() {
    let (mut stack, device) = stack();
    device.inject(arp_request_from(PEER_MAC, PEER, LOCAL));
    stack.poll();

    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (eth, payload) = EthernetHeader::parse(&frames[0]).unwrap();
    assert_eq!(eth.dst, PEER_MAC);
    assert_eq!(eth.src, LOCAL_MAC);
    let arp = ArpPacket::parse(payload).unwrap();
    assert_eq!(arp.operation, ArpOperation::Reply);
    assert_eq!(arp.sender_hw, LOCAL_MAC);
    assert_eq!(arp.sender_ip, LOCAL);
    assert_eq!(arp.target_hw, PEER_MAC);
    assert_eq!(arp.target_ip, PEER);
    assert_eq!(stack.arp_resolve(PEER).unwrap(), PEER_MAC);
}

#[test]
fn ephemeral_ports_bind_and_unbind() {
    let (mut stack, _) = stack();
    let first = stack.udp_alloc().unwrap();
    assert!((EPHEMERAL_PORT_START..=EPHEMERAL_PORT_END).contains(&first));
    let second = stack.udp_alloc().unwrap();
    assert_eq!(second, first + 1);
    assert_eq!(
        stack.udp_bind(first).err().unwrap(),
        KernelError::Abi(kernel_abi::Errno::EADDRINUSE)
    );
    assert_eq!(
        stack.udp_bind(0).err().unwrap(),
        KernelError::InvalidArgument
    );

    stack.udp_unbind(first);
    stack.udp_bind(first).unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(stack.udp_recv(first, &mut buf).unwrap(), None);
    assert!(!stack.udp_readable(first));
    assert_eq!(
        stack.udp_recv(65000, &mut buf).err().unwrap(),
        KernelError::InvalidArgument
    );
}

#[test]
fn udp_send_builds_ethernet_ipv4_udp_frame() {
    let (mut stack, device) = stack();
    device.inject(arp_reply_for(PEER_MAC, PEER));
    stack.poll();
    stack.udp_bind(5000).unwrap();
    stack.udp_send(5000, PEER, 53, b"hello").unwrap();

    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].len(), ETH_MIN_FRAME_LEN);
    let (eth, payload) = EthernetHeader::parse(&frames[0]).unwrap();
    assert_eq!(eth.dst, PEER_MAC);
    assert_eq!(eth.src, LOCAL_MAC);
    assert_eq!(eth.ethertype, ETHERTYPE_IPV4);

    assert!(verify_header_checksum(payload));
    let (ip, body) = Ipv4Header::parse(payload).unwrap();
    assert_eq!(ip.src, LOCAL);
    assert_eq!(ip.dst, PEER);
    assert_eq!(ip.protocol, IPPROTO_UDP);
    assert_eq!(ip.ttl, 64);
    assert!(!ip.is_fragment());
    assert_eq!(
        usize::from(ip.total_len),
        IPV4_MIN_HEADER_LEN + UDP_HEADER_LEN + 5
    );

    let (udp, data) = UdpHeader::parse(body).unwrap();
    assert_eq!(udp.src_port, 5000);
    assert_eq!(udp.dst_port, 53);
    assert_eq!(usize::from(udp.len), UDP_HEADER_LEN + 5);
    assert_eq!(udp.checksum, 0);
    assert_eq!(data, b"hello");
}

#[test]
fn udp_send_without_arp_returns_would_block() {
    let (mut stack, device) = stack();
    assert_eq!(
        stack.udp_send(5000, PEER, 53, b"x").err().unwrap(),
        KernelError::WouldBlock
    );

    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (eth, payload) = EthernetHeader::parse(&frames[0]).unwrap();
    assert_eq!(eth.ethertype, ETHERTYPE_ARP);
    let arp = ArpPacket::parse(payload).unwrap();
    assert_eq!(arp.operation, ArpOperation::Request);
    assert_eq!(arp.target_ip, PEER);

    device.inject(arp_reply_for(PEER_MAC, PEER));
    stack.poll();
    stack.udp_send(5000, PEER, 53, b"x").unwrap();
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    assert_eq!(
        EthernetHeader::parse(&frames[0]).unwrap().0.ethertype,
        ETHERTYPE_IPV4
    );
}

#[test]
fn off_link_udp_resolves_gateway_mac() {
    let (mut stack, device) = stack();
    assert_eq!(
        stack.udp_send(5000, REMOTE, 53, b"x").err().unwrap(),
        KernelError::WouldBlock
    );
    let frames = device.sent();
    let arp = ArpPacket::parse(EthernetHeader::parse(&frames[0]).unwrap().1).unwrap();
    assert_eq!(arp.target_ip, GW);

    device.inject(arp_reply_for(GW_MAC, GW));
    stack.poll();
    stack.udp_send(5000, REMOTE, 53, b"x").unwrap();
    let frames = device.sent();
    let (eth, payload) = EthernetHeader::parse(&frames[0]).unwrap();
    assert_eq!(eth.dst, GW_MAC);
    let (ip, _) = Ipv4Header::parse(payload).unwrap();
    assert_eq!(ip.src, LOCAL);
    assert_eq!(ip.dst, REMOTE);
}

#[test]
fn off_link_udp_without_gateway_is_unreachable() {
    let (mut stack, device) = stack_with_mtu(
        NetConfig {
            ip: LOCAL,
            prefix_len: 24,
            gateway: Ipv4Addr::ANY,
            dns: None,
        },
        1500,
    );
    assert_eq!(
        stack.udp_send(5000, REMOTE, 53, b"x").err().unwrap(),
        KernelError::Abi(kernel_abi::Errno::ENETUNREACH)
    );
    assert!(device.sent().is_empty());
}

#[test]
fn udp_broadcast_uses_broadcast_mac_without_arp() {
    let (mut stack, device) = stack();
    stack.udp_bind(5000).unwrap();
    stack.udp_send(5000, Ipv4Addr::BROADCAST, 9, b"hi").unwrap();
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (eth, _) = EthernetHeader::parse(&frames[0]).unwrap();
    assert_eq!(eth.dst, MacAddr::BROADCAST);
}

#[test]
fn udp_receive_demuxes_and_truncates() {
    let (mut stack, device) = stack();
    stack.udp_bind(5000).unwrap();
    stack.udp_bind(5001).unwrap();
    let datagram = udp_datagram(1234, 5000, b"hello world");
    device.inject(udp_frame(PEER, LOCAL, PEER_MAC, LOCAL_MAC, &datagram));
    stack.poll();

    assert!(stack.udp_readable(5000));
    assert!(!stack.udp_readable(5001));
    let mut buf = [0u8; 5];
    assert_eq!(
        stack.udp_recv(5000, &mut buf).unwrap(),
        Some((PEER, 1234, 5))
    );
    assert_eq!(&buf, b"hello");
    assert_eq!(stack.udp_recv(5000, &mut buf).unwrap(), None);
    assert!(!stack.udp_readable(5000));
}

#[test]
fn udp_receive_checks_checksum() {
    let (mut stack, device) = stack();
    stack.udp_bind(5000).unwrap();

    let valid = udp_with_checksum(PEER, LOCAL, 1, b"valid");
    device.inject(udp_frame(PEER, LOCAL, PEER_MAC, LOCAL_MAC, &valid));
    let zero = udp_datagram(2, 5000, b"zero");
    device.inject(udp_frame(PEER, LOCAL, PEER_MAC, LOCAL_MAC, &zero));
    let mut corrupt = udp_with_checksum(PEER, LOCAL, 3, b"bad");
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    device.inject(udp_frame(PEER, LOCAL, PEER_MAC, LOCAL_MAC, &corrupt));
    stack.poll();

    let mut buf = [0u8; 16];
    assert_eq!(stack.udp_recv(5000, &mut buf).unwrap(), Some((PEER, 1, 5)));
    assert_eq!(&buf[..5], b"valid");
    assert_eq!(stack.udp_recv(5000, &mut buf).unwrap(), Some((PEER, 2, 4)));
    assert_eq!(&buf[..4], b"zero");
    assert_eq!(stack.udp_recv(5000, &mut buf).unwrap(), None);
}

#[test]
fn udp_queue_drops_oldest_when_full() {
    let (mut stack, device) = stack();
    stack.udp_bind(5000).unwrap();
    for i in 0..17u8 {
        let datagram = udp_datagram(9, 5000, &[i]);
        device.inject(udp_frame(PEER, LOCAL, PEER_MAC, LOCAL_MAC, &datagram));
    }
    stack.poll();

    let mut buf = [0u8; 1];
    for i in 1..17u8 {
        assert_eq!(stack.udp_recv(5000, &mut buf).unwrap(), Some((PEER, 9, 1)));
        assert_eq!(buf[0], i);
    }
    assert_eq!(stack.udp_recv(5000, &mut buf).unwrap(), None);
}

#[test]
fn udp_queue_respects_byte_limit() {
    let (mut stack, device) = stack_with_mtu(default_config(), 65536);
    stack.udp_bind(5000).unwrap();
    let payload = [0xabu8; 16 * 1024];
    for i in 0..5u8 {
        let mut datagram = udp_datagram(9, 5000, &payload);
        datagram[UDP_HEADER_LEN] = i;
        device.inject(udp_frame(PEER, LOCAL, PEER_MAC, LOCAL_MAC, &datagram));
    }
    stack.poll();

    let mut buf = [0u8; 16 * 1024];
    let mut count = 0;
    while stack.udp_recv(5000, &mut buf).unwrap().is_some() {
        count += 1;
    }
    assert_eq!(count, 4);
}

#[test]
fn udp_send_rejects_invalid_ports_and_oversized_payload() {
    let (mut stack, device) = stack();
    assert_eq!(
        stack.udp_send(0, PEER, 53, b"x").err().unwrap(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        stack.udp_send(5000, PEER, 0, b"x").err().unwrap(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        stack.udp_send(5000, PEER, 53, &[0u8; 65508]).err().unwrap(),
        KernelError::InvalidArgument
    );
    assert!(device.sent().is_empty());
}
