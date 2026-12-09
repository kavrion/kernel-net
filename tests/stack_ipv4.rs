//! Host tests for `NetStack`: IPv4 acceptance, ICMP echo and malformed input.

mod support;

use kernel_net::checksum::verify_checksum;
use kernel_net::ethernet::ETH_HEADER_LEN;
use kernel_net::ipv4::verify_header_checksum;
use kernel_net::{
    ETHERTYPE_ARP, ETHERTYPE_IPV4, EthernetHeader, IPPROTO_ICMP, IPPROTO_UDP, Ipv4Addr, Ipv4Header,
    MacAddr,
};
use support::*;

#[test]
fn icmp_echo_request_gets_reply() {
    let (mut stack, device) = stack();
    let request = icmp_echo(0x1234, 7, b"ping");
    let packet = ipv4_packet(PEER, LOCAL, IPPROTO_ICMP, &request);
    device.inject(ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &packet));
    stack.poll();

    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (eth, payload) = EthernetHeader::parse(&frames[0]).unwrap();
    assert_eq!(eth.dst, PEER_MAC);
    assert_eq!(eth.src, LOCAL_MAC);
    assert!(verify_header_checksum(payload));

    let (ip, body) = Ipv4Header::parse(payload).unwrap();
    assert_eq!(ip.src, LOCAL);
    assert_eq!(ip.dst, PEER);
    assert_eq!(ip.protocol, IPPROTO_ICMP);
    assert_eq!(body.len(), request.len());
    assert_eq!(body[0], 0);
    assert_eq!(body[1], 0);
    assert!(verify_checksum(body));
    assert_eq!(u16::from_be_bytes([body[4], body[5]]), 0x1234);
    assert_eq!(u16::from_be_bytes([body[6], body[7]]), 7);
    assert_eq!(&body[8..], b"ping");
}

#[test]
fn icmp_with_bad_checksum_is_ignored() {
    let (mut stack, device) = stack();
    let mut request = icmp_echo(1, 1, b"ping");
    let last = request.len() - 1;
    request[last] ^= 1;
    let packet = ipv4_packet(PEER, LOCAL, IPPROTO_ICMP, &request);
    device.inject(ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &packet));
    stack.poll();
    assert!(device.sent().is_empty());
}

#[test]
fn ipv4_header_checksum_is_verified() {
    let (mut stack, device) = stack();
    stack.udp_bind(5000).unwrap();
    let datagram = udp_datagram(1, 5000, b"x");
    let mut packet = ipv4_packet(PEER, LOCAL, IPPROTO_UDP, &datagram);
    packet[8] ^= 0x40;
    device.inject(ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &packet));
    stack.poll();
    assert!(!stack.udp_readable(5000));
}

#[test]
fn ipv4_fragments_are_dropped() {
    let (mut stack, device) = stack();
    stack.udp_bind(5000).unwrap();
    let datagram = udp_datagram(1, 5000, b"x");
    let packet = ipv4_packet_frag(PEER, LOCAL, IPPROTO_UDP, &datagram, 0x2000);
    device.inject(ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &packet));
    stack.poll();
    assert!(!stack.udp_readable(5000));
}

#[test]
fn malformed_frames_are_dropped_without_panic() {
    let (mut stack, device) = stack();
    stack.udp_bind(5000).unwrap();

    let mut bad_version = ipv4_packet(PEER, LOCAL, IPPROTO_UDP, &udp_datagram(1, 5000, b"x"));
    bad_version[0] = 0x65;
    let mut short_ip = ipv4_packet(PEER, LOCAL, IPPROTO_UDP, &udp_datagram(1, 5000, b"x"));
    short_ip.truncate(10);
    let mut bad_udp = udp_datagram(1, 5000, b"x");
    bad_udp[4..6].copy_from_slice(&2u16.to_be_bytes());
    let bad_udp = ipv4_packet(PEER, LOCAL, IPPROTO_UDP, &bad_udp);
    let wrong_mac = udp_frame(PEER, LOCAL, PEER_MAC, GW_MAC, &udp_datagram(1, 5000, b"x"));

    let frames = vec![
        Vec::new(),
        vec![0u8; ETH_HEADER_LEN - 1],
        ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_ARP, &[0u8; 10]),
        ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &[0x45; 10]),
        ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &bad_version),
        ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &short_ip),
        ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &bad_udp),
        ethernet(LOCAL_MAC, PEER_MAC, 0x1234, b"unknown"),
        wrong_mac,
    ];
    for frame in frames {
        device.inject(frame);
    }
    stack.poll();

    assert!(!stack.udp_readable(5000));
    assert!(device.sent().is_empty());
}

#[test]
fn packets_for_another_host_are_dropped() {
    let (mut stack, device) = stack();
    stack.udp_bind(5000).unwrap();
    let datagram = udp_datagram(1, 5000, b"x");
    device.inject(udp_frame(PEER, OTHER, PEER_MAC, LOCAL_MAC, &datagram));
    stack.poll();
    assert!(!stack.udp_readable(5000));
}

#[test]
fn broadcast_udp_is_accepted() {
    let (mut stack, device) = stack();
    stack.udp_bind(5000).unwrap();
    let global = udp_datagram(77, 5000, b"cast");
    device.inject(udp_frame(
        PEER,
        Ipv4Addr::BROADCAST,
        PEER_MAC,
        MacAddr::BROADCAST,
        &global,
    ));
    let subnet = udp_datagram(78, 5000, b"subn");
    device.inject(udp_frame(
        PEER,
        Ipv4Addr::new(192, 168, 1, 255),
        PEER_MAC,
        MacAddr::BROADCAST,
        &subnet,
    ));
    stack.poll();

    let mut buf = [0u8; 4];
    assert_eq!(stack.udp_recv(5000, &mut buf).unwrap(), Some((PEER, 77, 4)));
    assert_eq!(&buf, b"cast");
    assert_eq!(stack.udp_recv(5000, &mut buf).unwrap(), Some((PEER, 78, 4)));
    assert_eq!(&buf, b"subn");
}
