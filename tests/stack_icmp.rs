//! Host integration tests for ICMP ping/raw sockets on `NetStack`.

mod support;

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_net::icmp::{ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, build_echo};
use kernel_net::ipv4::{IPV4_MIN_HEADER_LEN, verify_header_checksum};
use kernel_net::stack::{EPHEMERAL_PORT_END, EPHEMERAL_PORT_START};
use kernel_net::{
    ETHERTYPE_IPV4, EthernetHeader, ICMP_HEADER_LEN, IPPROTO_ICMP, IcmpHeader, IcmpKind, Ipv4Addr,
    Ipv4Header, MacAddr,
};
use support::*;

fn connect_peer(stack: &mut kernel_net::NetStack<MockDevice>, device: &MockDevice) {
    let _ = stack.arp_resolve(PEER);
    device.sent();
    device.inject(arp_reply_for(PEER_MAC, PEER));
    stack.poll();
    assert!(device.sent().is_empty());
}

#[test]
fn dgram_ping_rewrites_id_checksum_and_receives_echo_reply() {
    let (mut stack, device) = stack();
    let handle = stack.icmp_open(IcmpKind::Datagram).unwrap();
    let id = stack.icmp_bind(handle, Ipv4Addr::ANY, 0).unwrap();
    assert!((EPHEMERAL_PORT_START..=EPHEMERAL_PORT_END).contains(&id));
    assert!(!stack.icmp_readable(handle));

    connect_peer(&mut stack, &device);
    let request = build_echo(ICMP_ECHO_REQUEST, 0x1234, 7, b"ping");
    assert_eq!(
        stack.icmp_send(handle, PEER, &request).unwrap(),
        request.len()
    );

    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (eth, payload) = EthernetHeader::parse(&frames[0]).unwrap();
    assert_eq!(eth.dst, PEER_MAC);
    assert_eq!(eth.src, LOCAL_MAC);
    assert_eq!(eth.ethertype, ETHERTYPE_IPV4);
    assert!(verify_header_checksum(payload));
    let (ip, body) = Ipv4Header::parse(payload).unwrap();
    assert_eq!(ip.src, LOCAL);
    assert_eq!(ip.dst, PEER);
    assert_eq!(ip.protocol, IPPROTO_ICMP);
    let (icmp, data) = IcmpHeader::parse(body).unwrap();
    assert_eq!(icmp.kind, ICMP_ECHO_REQUEST);
    assert_eq!(icmp.code, 0);
    assert_eq!(icmp.id, id);
    assert_eq!(icmp.seq, 7);
    assert_eq!(data, b"ping");
    assert!(kernel_net::checksum::verify_checksum(body));

    let reply = build_echo(ICMP_ECHO_REPLY, id, 7, b"ping");
    let packet = ipv4_packet(PEER, LOCAL, IPPROTO_ICMP, &reply);
    device.inject(ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &packet));
    stack.poll();
    assert!(stack.icmp_readable(handle));

    let mut buf = [0u8; 64];
    let (src, copied, original) = stack.icmp_recv(handle, &mut buf).unwrap().unwrap();
    assert_eq!(src, PEER);
    assert_eq!(copied, reply.len());
    assert_eq!(original, reply.len());
    assert_eq!(&buf[..copied], &reply[..]);
    assert!(!stack.icmp_readable(handle));
    assert_eq!(stack.icmp_recv(handle, &mut buf).unwrap(), None);
}

#[test]
fn dgram_filters_other_ids_bad_checksums_and_truncates_buffer() {
    let (mut stack, device) = stack();
    let handle = stack.icmp_open(IcmpKind::Datagram).unwrap();
    let id = stack.icmp_bind(handle, Ipv4Addr::ANY, 0).unwrap();

    // Wrong identifier.
    let wrong = build_echo(ICMP_ECHO_REPLY, id.wrapping_add(1), 1, b"x");
    device.inject(ethernet(
        LOCAL_MAC,
        PEER_MAC,
        ETHERTYPE_IPV4,
        &ipv4_packet(PEER, LOCAL, IPPROTO_ICMP, &wrong),
    ));
    // Bad checksum.
    let mut bad = build_echo(ICMP_ECHO_REPLY, id, 2, b"y");
    let last = bad.len() - 1;
    bad[last] ^= 0x40;
    device.inject(ethernet(
        LOCAL_MAC,
        PEER_MAC,
        ETHERTYPE_IPV4,
        &ipv4_packet(PEER, LOCAL, IPPROTO_ICMP, &bad),
    ));
    stack.poll();
    assert!(!stack.icmp_readable(handle));

    let reply = build_echo(ICMP_ECHO_REPLY, id, 9, b"payload");
    device.inject(ethernet(
        LOCAL_MAC,
        PEER_MAC,
        ETHERTYPE_IPV4,
        &ipv4_packet(PEER, LOCAL, IPPROTO_ICMP, &reply),
    ));
    stack.poll();
    let mut small = [0u8; 8];
    let (src, copied, original) = stack.icmp_recv(handle, &mut small).unwrap().unwrap();
    assert_eq!(src, PEER);
    assert_eq!(copied, ICMP_HEADER_LEN);
    assert_eq!(original, reply.len());
    assert_eq!(&small, &reply[..ICMP_HEADER_LEN]);
}

#[test]
fn raw_icmp_preserves_payload_and_receives_the_ip_header() {
    let (mut stack, device) = stack();
    let handle = stack.icmp_open(IcmpKind::Raw).unwrap();
    assert_eq!(stack.icmp_bind(handle, Ipv4Addr::ANY, 1234).unwrap(), 0);
    connect_peer(&mut stack, &device);

    let mut request = build_echo(ICMP_ECHO_REQUEST, 0x2222, 3, b"raw");
    // Make the raw checksum deliberately different; raw sends it unchanged.
    request[2] ^= 0xff;
    assert_eq!(
        stack.icmp_send(handle, PEER, &request).unwrap(),
        request.len()
    );
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (_, payload) = EthernetHeader::parse(&frames[0]).unwrap();
    let (ip, body) = Ipv4Header::parse(payload).unwrap();
    assert_eq!(ip.protocol, IPPROTO_ICMP);
    assert_eq!(body, &request[..]);

    let reply = build_echo(ICMP_ECHO_REPLY, 0x2222, 3, b"raw");
    let packet = ipv4_packet(PEER, LOCAL, IPPROTO_ICMP, &reply);
    device.inject(ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &packet));
    stack.poll();
    let mut buf = [0u8; 128];
    let (src, copied, original) = stack.icmp_recv(handle, &mut buf).unwrap().unwrap();
    assert_eq!(src, PEER);
    assert_eq!(original, packet.len());
    assert_eq!(copied, packet.len());
    assert_eq!(&buf[..copied], &packet[..]);
    let (ip, body) = Ipv4Header::parse(&buf[..copied]).unwrap();
    assert_eq!(ip.src, PEER);
    assert_eq!(ip.dst, LOCAL);
    let (icmp, data) = IcmpHeader::parse(body).unwrap();
    assert_eq!(icmp.kind, ICMP_ECHO_REPLY);
    assert_eq!(data, b"raw");
}

#[test]
fn raw_icmp_bound_address_filters_destination() {
    let (mut stack, device) = stack();
    let handle = stack.icmp_open(IcmpKind::Raw).unwrap();
    stack.icmp_bind(handle, LOCAL, 0).unwrap();
    let reply = build_echo(ICMP_ECHO_REPLY, 1, 1, b"b");
    let broadcast = ipv4_packet(PEER, Ipv4Addr::BROADCAST, IPPROTO_ICMP, &reply);
    device.inject(ethernet(
        MacAddr::BROADCAST,
        PEER_MAC,
        ETHERTYPE_IPV4,
        &broadcast,
    ));
    stack.poll();
    assert!(!stack.icmp_readable(handle));

    let unicast = ipv4_packet(PEER, LOCAL, IPPROTO_ICMP, &reply);
    device.inject(ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &unicast));
    stack.poll();
    assert!(stack.icmp_readable(handle));
}

#[test]
fn loopback_ping_reply_is_delivered_without_transmitting() {
    let (mut stack, device) = stack();
    let handle = stack.icmp_open(IcmpKind::Datagram).unwrap();
    let id = stack.icmp_bind(handle, Ipv4Addr::ANY, 0).unwrap();
    let request = build_echo(ICMP_ECHO_REQUEST, 0x9999, 4, b"loop");
    assert_eq!(
        stack
            .icmp_send(handle, Ipv4Addr::LOOPBACK, &request)
            .unwrap(),
        request.len()
    );
    assert!(device.sent().is_empty());
    assert!(stack.icmp_readable(handle));

    let mut buf = [0u8; 64];
    let (src, copied, _) = stack.icmp_recv(handle, &mut buf).unwrap().unwrap();
    assert_eq!(src, Ipv4Addr::LOOPBACK);
    let (icmp, data) = IcmpHeader::parse(&buf[..copied]).unwrap();
    assert!(icmp.is_echo_reply());
    assert_eq!(icmp.id, id);
    assert_eq!(icmp.seq, 4);
    assert_eq!(data, b"loop");
    assert!(kernel_net::checksum::verify_checksum(&buf[..copied]));
}

#[test]
fn own_address_ping_reply_is_delivered_locally() {
    let (mut stack, device) = stack();
    let handle = stack.icmp_open(IcmpKind::Datagram).unwrap();
    let id = stack.icmp_bind(handle, Ipv4Addr::ANY, 0).unwrap();
    let request = build_echo(ICMP_ECHO_REQUEST, 0, 1, b"self");
    stack.icmp_send(handle, LOCAL, &request).unwrap();
    assert!(device.sent().is_empty());
    let mut buf = [0u8; 64];
    let (src, copied, _) = stack.icmp_recv(handle, &mut buf).unwrap().unwrap();
    assert_eq!(src, LOCAL);
    let (icmp, _) = IcmpHeader::parse(&buf[..copied]).unwrap();
    assert!(icmp.is_echo_reply());
    assert_eq!(icmp.id, id);
}

#[test]
fn raw_loopback_receives_request_and_reply_with_ip_header() {
    let (mut stack, device) = stack();
    let handle = stack.icmp_open(IcmpKind::Raw).unwrap();
    stack.icmp_bind(handle, Ipv4Addr::ANY, 0).unwrap();
    let request = build_echo(ICMP_ECHO_REQUEST, 0x4444, 5, b"rawlo");
    stack
        .icmp_send(handle, Ipv4Addr::LOOPBACK, &request)
        .unwrap();
    assert!(device.sent().is_empty());

    let mut first = [0u8; 128];
    let (src, copied, original) = stack.icmp_recv(handle, &mut first).unwrap().unwrap();
    assert_eq!(src, Ipv4Addr::LOOPBACK);
    assert_eq!(copied, original);
    let (ip, body) = Ipv4Header::parse(&first[..copied]).unwrap();
    assert_eq!(ip.src, Ipv4Addr::LOOPBACK);
    assert_eq!(ip.dst, Ipv4Addr::LOOPBACK);
    assert_eq!(ip.protocol, IPPROTO_ICMP);
    assert_eq!(ip.total_len as usize, copied);
    assert_eq!(copied, IPV4_MIN_HEADER_LEN + request.len());
    let (icmp, data) = IcmpHeader::parse(body).unwrap();
    assert!(icmp.is_echo_request());
    assert_eq!(icmp.id, 0x4444);
    assert_eq!(data, b"rawlo");

    let mut second = [0u8; 128];
    let (_, copied, _) = stack.icmp_recv(handle, &mut second).unwrap().unwrap();
    let (_, body) = Ipv4Header::parse(&second[..copied]).unwrap();
    let (icmp, data) = IcmpHeader::parse(body).unwrap();
    assert!(icmp.is_echo_reply());
    assert_eq!(icmp.id, 0x4444);
    assert_eq!(data, b"rawlo");
    assert!(kernel_net::checksum::verify_checksum(body));
}

#[test]
fn bind_send_and_validation_errors_follow_linux_shapes() {
    let (mut stack, device) = stack();
    let handle = stack.icmp_open(IcmpKind::Datagram).unwrap();
    assert_eq!(
        stack.icmp_bind(handle, Ipv4Addr::new(192, 0, 2, 1), 0),
        Err(KernelError::Abi(Errno::EADDRNOTAVAIL))
    );
    let id = stack.icmp_bind(handle, Ipv4Addr::ANY, 40000).unwrap();
    assert_eq!(id, 40000);
    assert_eq!(
        stack.icmp_bind(handle, Ipv4Addr::ANY, 0),
        Err(KernelError::InvalidArgument)
    );
    let other = stack.icmp_open(IcmpKind::Datagram).unwrap();
    assert_eq!(
        stack.icmp_bind(other, Ipv4Addr::ANY, 40000),
        Err(KernelError::Abi(Errno::EADDRINUSE))
    );
    connect_peer(&mut stack, &device);
    assert_eq!(
        stack.icmp_send(handle, PEER, &[8, 0, 0, 0]),
        Err(KernelError::InvalidArgument)
    );

    let raw = stack.icmp_open(IcmpKind::Raw).unwrap();
    // Oversized raw payload on a real link reports EMSGSIZE.
    let oversized = vec![0u8; 1500];
    assert_eq!(
        stack.icmp_send(raw, PEER, &oversized),
        Err(KernelError::Abi(Errno::EMSGSIZE))
    );
    stack.icmp_close(handle);
    stack.icmp_close(other);
    stack.icmp_close(raw);
    assert!(!stack.icmp_readable(handle));
    assert_eq!(
        stack.icmp_recv(handle, &mut [0u8; 8]),
        Err(KernelError::InvalidArgument)
    );
}

#[test]
fn arp_miss_is_reported_without_buffering() {
    let (mut stack, device) = stack();
    let handle = stack.icmp_open(IcmpKind::Datagram).unwrap();
    stack.icmp_bind(handle, Ipv4Addr::ANY, 0).unwrap();
    let request = build_echo(ICMP_ECHO_REQUEST, 1, 1, b"a");
    assert_eq!(
        stack.icmp_send(handle, PEER, &request),
        Err(KernelError::WouldBlock)
    );
    // Only the ARP request went out; nothing was queued for the ICMP socket.
    assert!(!stack.icmp_readable(handle));
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (_, payload) = EthernetHeader::parse(&frames[0]).unwrap();
    let arp = kernel_net::ArpPacket::parse(payload).unwrap();
    assert_eq!(arp.operation, kernel_net::ArpOperation::Request);
    assert_eq!(arp.sender_ip, LOCAL);
    assert_eq!(arp.sender_hw, LOCAL_MAC);
    assert_eq!(arp.target_ip, PEER);
}
