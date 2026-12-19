//! Host tests for the active TCP client API on top of `NetStack`.

mod support;

use kernel_core::KernelError;
use kernel_net::ipv4::verify_header_checksum;
use kernel_net::stack::{TCP_WINDOW, tcp_checksum};
use kernel_net::tcp::{
    TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN, TcpHeader, TcpState,
};
use kernel_net::{
    ETHERTYPE_IPV4, EthernetHeader, IPPROTO_TCP, Ipv4Addr, Ipv4Header, MacAddr, NetStack,
};
use support::*;

const SERVER_PORT: u16 = 8080;
const SERVER_SEQ: u32 = 0x5000;

type TestStack = NetStack<MockDevice>;

#[allow(clippy::too_many_arguments)]
fn tcp_segment(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut segment = vec![0u8; TcpHeader::LEN + payload.len()];
    let header = TcpHeader::new(src_port, dst_port, seq, ack, window, flags);
    header.write_to(&mut segment).unwrap();
    segment[TcpHeader::LEN..].copy_from_slice(payload);
    let checksum = tcp_checksum(src, dst, &segment);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    segment
}

fn server_frame(
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let segment = tcp_segment(
        PEER,
        LOCAL,
        SERVER_PORT,
        dst_port,
        seq,
        ack,
        flags,
        window,
        payload,
    );
    let packet = ipv4_packet(PEER, LOCAL, IPPROTO_TCP, &segment);
    ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &packet)
}

fn parse_tcp(frame: &[u8]) -> (Ipv4Header, TcpHeader, Vec<u8>, Vec<u8>) {
    let (eth, packet) = EthernetHeader::parse(frame).unwrap();
    assert_eq!(eth.src, LOCAL_MAC);
    assert_eq!(eth.dst, PEER_MAC);
    assert_eq!(eth.ethertype, ETHERTYPE_IPV4);
    assert!(verify_header_checksum(packet));
    let (ip, body) = Ipv4Header::parse(packet).unwrap();
    assert_eq!(ip.protocol, IPPROTO_TCP);
    assert_eq!(ip.src, LOCAL);
    assert_eq!(ip.dst, PEER);
    let (tcp, payload) = TcpHeader::parse(body).unwrap();
    assert_eq!(tcp_checksum(ip.src, ip.dst, body), 0);
    (ip, tcp, body.to_vec(), payload.to_vec())
}

fn prime_arp(stack: &mut TestStack, device: &std::sync::Arc<MockDevice>) {
    assert_eq!(
        stack.tcp_connect(PEER, SERVER_PORT).err(),
        Some(KernelError::WouldBlock)
    );
    device.inject(arp_reply_for(PEER_MAC, PEER));
    stack.poll();
    let arp = device.sent();
    assert_eq!(arp.len(), 1);
}

fn established() -> (TestStack, std::sync::Arc<MockDevice>, u16, u32) {
    let (mut stack, device) = stack();
    prime_arp(&mut stack, &device);
    let port = stack.tcp_connect(PEER, SERVER_PORT).unwrap();
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (_, syn, _, payload) = parse_tcp(&frames[0]);
    assert!(syn.has_flag(TCP_FLAG_SYN));
    assert!(!syn.has_flag(TCP_FLAG_ACK));
    assert_eq!(syn.dst_port, SERVER_PORT);
    assert_eq!(syn.ack, 0);
    assert_eq!(syn.window, TCP_WINDOW);
    assert!(payload.is_empty());
    let iss = syn.seq;
    assert_eq!(stack.tcp_state(port), Some(TcpState::SynSent));

    device.inject(server_frame(
        port,
        SERVER_SEQ,
        iss.wrapping_add(1),
        TCP_FLAG_SYN | TCP_FLAG_ACK,
        0x7000,
        &[],
    ));
    stack.poll();
    assert_eq!(stack.tcp_state(port), Some(TcpState::Established));

    let acks = device.sent();
    assert_eq!(acks.len(), 1);
    let (_, ack, _, payload) = parse_tcp(&acks[0]);
    assert!(ack.has_flag(TCP_FLAG_ACK));
    assert!(!ack.has_flag(TCP_FLAG_SYN));
    assert_eq!(ack.seq, iss.wrapping_add(1));
    assert_eq!(ack.ack, SERVER_SEQ.wrapping_add(1));
    assert!(payload.is_empty());
    (stack, device, port, iss)
}

#[test]
fn active_open_handshake_uses_arp_syn_and_ack() {
    let (stack, _device, port, iss) = established();
    assert_eq!(stack.tcp_remote(port), Some((PEER, SERVER_PORT)));
    assert!(stack.tcp_writable(port));
    assert!(!stack.tcp_readable(port));
    assert!(
        stack
            .tcp_state(port)
            .is_some_and(|state| state == TcpState::Established)
    );
    assert_eq!(iss, 0x1234_5678);
}

#[test]
fn tcp_send_emits_psh_ack_with_pseudo_header_checksum() {
    let (mut stack, device, port, iss) = established();
    assert_eq!(stack.tcp_send(port, b"ping").unwrap(), 4);
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (_, tcp, segment, payload) = parse_tcp(&frames[0]);
    assert_eq!(payload, b"ping");
    assert!(tcp.has_flag(TCP_FLAG_PSH));
    assert!(tcp.has_flag(TCP_FLAG_ACK));
    assert_eq!(tcp.seq, iss.wrapping_add(1));
    assert_eq!(tcp.ack, SERVER_SEQ.wrapping_add(1));
    assert_eq!(tcp.window, TCP_WINDOW);
    assert_eq!(segment.len(), TcpHeader::LEN + 4);
}

#[test]
fn tcp_receive_queues_in_order_bytes_and_acknowledges() {
    let (mut stack, device, port, iss) = established();
    assert_eq!(stack.tcp_send(port, b"ping").unwrap(), 4);
    let _ = device.sent();

    device.inject(server_frame(
        port,
        SERVER_SEQ.wrapping_add(1),
        iss.wrapping_add(5),
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        TCP_WINDOW,
        b"pong",
    ));
    stack.poll();
    assert!(stack.tcp_readable(port));

    let mut buffer = [0u8; 2];
    assert_eq!(stack.tcp_recv(port, &mut buffer).unwrap(), Some(2));
    assert_eq!(&buffer, b"po");
    let mut rest = [0u8; 8];
    assert_eq!(stack.tcp_recv(port, &mut rest).unwrap(), Some(2));
    assert_eq!(&rest[..2], b"ng");
    assert_eq!(stack.tcp_recv(port, &mut rest).unwrap(), None);

    let acks = device.sent();
    assert_eq!(acks.len(), 1);
    let (_, ack, _, payload) = parse_tcp(&acks[0]);
    assert!(ack.has_flag(TCP_FLAG_ACK));
    assert_eq!(ack.seq, iss.wrapping_add(5));
    assert_eq!(ack.ack, SERVER_SEQ.wrapping_add(5));
    assert!(payload.is_empty());
}

#[test]
fn future_segments_are_reassembled_and_duplicates_are_acknowledged() {
    let (mut stack, device, port, iss) = established();
    let _ = device.sent();

    device.inject(server_frame(
        port,
        SERVER_SEQ.wrapping_add(5),
        iss.wrapping_add(1),
        TCP_FLAG_ACK,
        TCP_WINDOW,
        b"future",
    ));
    stack.poll();
    assert!(!stack.tcp_readable(port));
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (_, ack, _, _) = parse_tcp(&frames[0]);
    assert_eq!(ack.ack, SERVER_SEQ.wrapping_add(1));

    device.inject(server_frame(
        port,
        SERVER_SEQ.wrapping_add(1),
        iss.wrapping_add(1),
        TCP_FLAG_ACK,
        TCP_WINDOW,
        b"data",
    ));
    stack.poll();
    device.inject(server_frame(
        port,
        SERVER_SEQ.wrapping_add(1),
        iss.wrapping_add(1),
        TCP_FLAG_ACK,
        TCP_WINDOW,
        b"data",
    ));
    stack.poll();
    let mut buffer = [0u8; 16];
    assert_eq!(stack.tcp_recv(port, &mut buffer).unwrap(), Some(10));
    assert_eq!(&buffer[..10], b"datafuture");
    assert_eq!(stack.tcp_recv(port, &mut buffer).unwrap(), None);
}

#[test]
fn fin_marks_eof_and_close_sends_fin_ack() {
    let (mut stack, device, port, iss) = established();
    let _ = device.sent();

    device.inject(server_frame(
        port,
        SERVER_SEQ.wrapping_add(1),
        iss.wrapping_add(1),
        TCP_FLAG_FIN | TCP_FLAG_ACK,
        TCP_WINDOW,
        &[],
    ));
    stack.poll();
    assert!(stack.tcp_eof(port));
    assert_eq!(stack.tcp_state(port), Some(TcpState::CloseWait));
    assert!(stack.tcp_readable(port));

    let mut buffer = [0u8; 4];
    assert_eq!(stack.tcp_recv(port, &mut buffer).unwrap(), None);
    let acks = device.sent();
    assert_eq!(acks.len(), 1);
    let (_, ack, _, _) = parse_tcp(&acks[0]);
    assert_eq!(ack.ack, SERVER_SEQ.wrapping_add(2));

    stack.tcp_close(port).unwrap();
    assert_eq!(stack.tcp_state(port), Some(TcpState::LastAck));
    let fins = device.sent();
    assert_eq!(fins.len(), 1);
    let (_, fin, _, _) = parse_tcp(&fins[0]);
    assert!(fin.has_flag(TCP_FLAG_FIN));
    assert!(fin.has_flag(TCP_FLAG_ACK));
    assert_eq!(fin.seq, iss.wrapping_add(1));
    assert_eq!(fin.ack, SERVER_SEQ.wrapping_add(2));
}

#[test]
fn reset_closes_the_connection_and_reports_eof() {
    let (mut stack, device, port, _) = established();
    let _ = device.sent();
    device.inject(server_frame(
        port,
        SERVER_SEQ.wrapping_add(1),
        0,
        TCP_FLAG_RST,
        0,
        &[],
    ));
    stack.poll();
    assert_eq!(stack.tcp_state(port), Some(TcpState::Closed));
    assert!(stack.tcp_eof(port));
    assert!(!stack.tcp_writable(port));
    let mut buffer = [0u8; 4];
    assert_eq!(
        stack.tcp_send(port, b"x").err(),
        Some(KernelError::Abi(kernel_abi::Errno::ENOTCONN))
    );
    assert_eq!(stack.tcp_recv(port, &mut buffer).unwrap(), None);
}

#[test]
fn corrupt_tcp_checksum_is_dropped() {
    let (mut stack, device, port, iss) = established();
    let _ = device.sent();

    let mut frame = server_frame(
        port,
        SERVER_SEQ.wrapping_add(1),
        iss.wrapping_add(1),
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        TCP_WINDOW,
        b"bad!",
    );
    let last = frame.len() - 1;
    frame[last] ^= 0x01;
    device.inject(frame);
    stack.poll();
    assert!(!stack.tcp_readable(port));
    assert!(device.sent().is_empty());
    assert_eq!(stack.tcp_state(port), Some(TcpState::Established));
}

#[test]
fn malformed_tcp_input_never_panics() {
    let (mut stack, device, port, _) = established();
    let _ = device.sent();
    let mut short = vec![0u8; 8];
    short.fill(0xa5);
    let bad_offset = {
        let mut segment = vec![0u8; TcpHeader::LEN];
        let header = TcpHeader::new(SERVER_PORT, port, 1, 1, 10, TCP_FLAG_ACK);
        header.write_to(&mut segment).unwrap();
        segment[12] = 0xf0;
        let packet = ipv4_packet(PEER, LOCAL, IPPROTO_TCP, &segment);
        ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &packet)
    };
    let truncated = {
        let segment = tcp_segment(
            PEER,
            LOCAL,
            SERVER_PORT,
            port,
            1,
            1,
            TCP_FLAG_ACK,
            TCP_WINDOW,
            b"abc",
        );
        let packet = ipv4_packet(PEER, LOCAL, IPPROTO_TCP, &segment[..10]);
        ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &packet)
    };
    device.inject(ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &short));
    device.inject(bad_offset);
    device.inject(truncated);
    device.inject(vec![0u8; 3]);
    stack.poll();
    assert_eq!(stack.tcp_state(port), Some(TcpState::Established));
    assert!(device.sent().is_empty());
}

#[test]
fn bind_and_close_allocate_and_release_ports() {
    let (mut stack, _device) = stack();
    assert_eq!(stack.tcp_bind(0), Err(KernelError::InvalidArgument));
    stack.tcp_bind(40000).unwrap();
    assert_eq!(
        stack.tcp_bind(40000).err(),
        Some(KernelError::Abi(kernel_abi::Errno::EADDRINUSE))
    );
    assert_eq!(stack.tcp_state(40000), Some(TcpState::Closed));
    stack.tcp_unbind(40000);
    assert_eq!(stack.tcp_state(40000), None);

    let first = stack.tcp_alloc().unwrap();
    let second = stack.tcp_alloc().unwrap();
    assert_ne!(first, second);
    stack.tcp_unbind(first);
    stack.tcp_unbind(second);
}

#[test]
fn tcp_connect_bound_uses_the_reserved_port() {
    let (mut stack, device) = stack();
    stack.tcp_bind(41000).unwrap();
    assert_eq!(
        stack.tcp_connect_bound(41000, PEER, SERVER_PORT).err(),
        Some(KernelError::WouldBlock)
    );
    device.inject(arp_reply_for(PEER_MAC, PEER));
    stack.poll();
    let _ = device.sent();
    stack.tcp_connect_bound(41000, PEER, SERVER_PORT).unwrap();
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (_, syn, _, _) = parse_tcp(&frames[0]);
    assert!(syn.has_flag(TCP_FLAG_SYN));
    assert_eq!(syn.src_port, 41000);
    let iss = syn.seq;
    device.inject(server_frame(
        41000,
        SERVER_SEQ,
        iss.wrapping_add(1),
        TCP_FLAG_SYN | TCP_FLAG_ACK,
        0x7000,
        &[],
    ));
    stack.poll();
    assert_eq!(stack.tcp_state(41000), Some(TcpState::Established));
}

#[test]
fn ethernet_destination_mac_of_replies_is_preserved() {
    // A reply must go to the MAC that delivered the segment, not rely on a
    // fresh ARP lookup.
    let (mut stack, device, port, iss) = established();
    let _ = device.sent();
    let other_mac = MacAddr::new([0x02, 0, 0, 0, 0, 9]);
    let segment = tcp_segment(
        PEER,
        LOCAL,
        SERVER_PORT,
        port,
        SERVER_SEQ.wrapping_add(1),
        iss.wrapping_add(1),
        TCP_FLAG_ACK,
        TCP_WINDOW,
        b"x",
    );
    let packet = ipv4_packet(PEER, LOCAL, IPPROTO_TCP, &segment);
    device.inject(ethernet(LOCAL_MAC, other_mac, ETHERTYPE_IPV4, &packet));
    stack.poll();
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (eth, _) = EthernetHeader::parse(&frames[0]).unwrap();
    assert_eq!(eth.dst, other_mac);
}
