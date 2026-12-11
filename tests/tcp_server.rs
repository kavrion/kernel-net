//! Host tests for the passive TCP open API on top of `NetStack`.

mod support;

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_net::ipv4::verify_header_checksum;
use kernel_net::stack::{TCP_MAX_BACKLOG, TCP_WINDOW, tcp_checksum};
use kernel_net::tcp::{
    TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN, TcpHeader, TcpState,
};
use kernel_net::{ETHERTYPE_IPV4, EthernetHeader, IPPROTO_TCP, Ipv4Header, NetStack};
use support::*;

const LISTEN_PORT: u16 = 9000;
const CLIENT_A: u16 = 40_001;
const CLIENT_B: u16 = 40_002;
const CLIENT_SEQ: u32 = 0x2000;

type TestStack = NetStack<MockDevice>;

#[allow(clippy::too_many_arguments)]
fn tcp_segment(
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut segment = vec![0u8; TcpHeader::LEN + payload.len()];
    let header = TcpHeader::new(src_port, dst_port, seq, ack, TCP_WINDOW, flags);
    header.write_to(&mut segment).unwrap();
    segment[TcpHeader::LEN..].copy_from_slice(payload);
    let checksum = tcp_checksum(PEER, LOCAL, &segment);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    segment
}

fn wrap(segment: &[u8]) -> Vec<u8> {
    let packet = ipv4_packet(PEER, LOCAL, IPPROTO_TCP, segment);
    ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &packet)
}

fn client_frame(client_port: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    wrap(&tcp_segment(
        client_port,
        LISTEN_PORT,
        seq,
        ack,
        flags,
        payload,
    ))
}

fn client_syn(client_port: u16, seq: u32, mss: Option<u16>) -> Vec<u8> {
    let options_len = if mss.is_some() { 4 } else { 0 };
    let mut segment = vec![0u8; TcpHeader::LEN + options_len];
    let mut header = TcpHeader::new(client_port, LISTEN_PORT, seq, 0, TCP_WINDOW, TCP_FLAG_SYN);
    if mss.is_some() {
        header.data_offset_flags = (6 << 12) | u16::from(TCP_FLAG_SYN);
    }
    header.write_to(&mut segment).unwrap();
    if let Some(mss) = mss {
        let bytes = mss.to_be_bytes();
        segment[20..24].copy_from_slice(&[2, 4, bytes[0], bytes[1]]);
    }
    let checksum = tcp_checksum(PEER, LOCAL, &segment);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    wrap(&segment)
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
    assert_eq!(stack.arp_resolve(PEER).err(), Some(KernelError::WouldBlock));
    device.inject(arp_reply_for(PEER_MAC, PEER));
    stack.poll();
    let _ = device.sent();
}

fn passive_handshake(
    stack: &mut TestStack,
    device: &std::sync::Arc<MockDevice>,
    client_port: u16,
    client_seq: u32,
) -> (u16, u32) {
    device.inject(client_syn(client_port, client_seq, Some(1460)));
    stack.poll();
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (_, syn_ack, segment, payload) = parse_tcp(&frames[0]);
    assert!(syn_ack.has_flag(TCP_FLAG_SYN));
    assert!(syn_ack.has_flag(TCP_FLAG_ACK));
    assert_eq!(syn_ack.src_port, LISTEN_PORT);
    assert_eq!(syn_ack.dst_port, client_port);
    assert_eq!(syn_ack.ack, client_seq.wrapping_add(1));
    assert_eq!(syn_ack.window, TCP_WINDOW);
    assert_eq!(syn_ack.data_offset(), 24);
    assert_eq!(&segment[20..22], &[2, 4]);
    assert_eq!(u16::from_be_bytes([segment[22], segment[23]]), 1460);
    assert!(payload.is_empty());
    let server_seq = syn_ack.seq;
    assert_eq!(stack.tcp_state(LISTEN_PORT), Some(TcpState::Listen));
    assert_eq!(stack.tcp_accept(LISTEN_PORT).unwrap(), None);

    device.inject(client_frame(
        client_port,
        client_seq.wrapping_add(1),
        server_seq.wrapping_add(1),
        TCP_FLAG_ACK,
        &[],
    ));
    stack.poll();
    assert!(device.sent().is_empty());
    let accepted = stack.tcp_accept(LISTEN_PORT).unwrap().unwrap();
    assert_eq!(accepted.remote_ip, PEER);
    assert_eq!(accepted.remote_port, client_port);
    assert_eq!(
        stack.tcp_state(accepted.handle),
        Some(TcpState::Established)
    );
    assert_eq!(stack.tcp_remote(accepted.handle), Some((PEER, client_port)));
    assert!(stack.tcp_writable(accepted.handle));
    (accepted.handle, server_seq)
}

#[test]
fn listen_reserves_a_port_and_conflicts_with_bind() {
    let (mut stack, device) = stack();
    stack.tcp_listen(LISTEN_PORT).unwrap();
    assert_eq!(stack.tcp_state(LISTEN_PORT), Some(TcpState::Listen));
    assert_eq!(stack.tcp_accept(LISTEN_PORT).unwrap(), None);
    assert_eq!(
        stack.tcp_listen(LISTEN_PORT).err(),
        Some(KernelError::Abi(Errno::EADDRINUSE))
    );
    assert_eq!(
        stack.tcp_bind(LISTEN_PORT).err(),
        Some(KernelError::Abi(Errno::EADDRINUSE))
    );
    assert_eq!(
        stack.tcp_accept(41000).err(),
        Some(KernelError::InvalidArgument)
    );
    assert!(device.sent().is_empty());

    stack.tcp_unlisten(LISTEN_PORT).unwrap();
    assert_eq!(stack.tcp_state(LISTEN_PORT), None);
    assert_eq!(
        stack.tcp_unlisten(LISTEN_PORT).err(),
        Some(KernelError::InvalidArgument)
    );
    stack.tcp_bind(LISTEN_PORT).unwrap();
    assert_eq!(
        stack.tcp_listen(LISTEN_PORT).err(),
        Some(KernelError::Abi(Errno::EADDRINUSE))
    );

    stack.tcp_unbind(LISTEN_PORT);
    stack.tcp_listen(LISTEN_PORT).unwrap();
    stack.tcp_unbind(LISTEN_PORT);
    assert_eq!(stack.tcp_state(LISTEN_PORT), None);
}

#[test]
fn passive_open_handshake_is_syn_synack_ack() {
    let (mut stack, device) = stack();
    stack.tcp_listen(LISTEN_PORT).unwrap();
    let (handle, server_seq) = passive_handshake(&mut stack, &device, CLIENT_A, CLIENT_SEQ);

    assert_ne!(handle, LISTEN_PORT);
    assert_ne!(handle, CLIENT_A);
    assert_eq!(server_seq, 0x1234_5678);
    assert_eq!(stack.tcp_state(LISTEN_PORT), Some(TcpState::Listen));
}

#[test]
fn accepted_connection_transfers_data_in_both_directions() {
    let (mut stack, device) = stack();
    stack.tcp_listen(LISTEN_PORT).unwrap();
    let (handle, server_seq) = passive_handshake(&mut stack, &device, CLIENT_A, CLIENT_SEQ);
    prime_arp(&mut stack, &device);

    device.inject(client_frame(
        CLIENT_A,
        CLIENT_SEQ.wrapping_add(1),
        server_seq.wrapping_add(1),
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        b"hello",
    ));
    stack.poll();
    assert!(stack.tcp_readable(handle));
    let mut buffer = [0u8; 8];
    assert_eq!(stack.tcp_recv(handle, &mut buffer).unwrap(), Some(5));
    assert_eq!(&buffer[..5], b"hello");

    let acks = device.sent();
    assert_eq!(acks.len(), 1);
    let (_, ack, _, payload) = parse_tcp(&acks[0]);
    assert!(ack.has_flag(TCP_FLAG_ACK));
    assert!(!ack.has_flag(TCP_FLAG_PSH));
    assert_eq!(ack.src_port, LISTEN_PORT);
    assert_eq!(ack.dst_port, CLIENT_A);
    assert_eq!(ack.seq, server_seq.wrapping_add(1));
    assert_eq!(ack.ack, CLIENT_SEQ.wrapping_add(6));
    assert!(payload.is_empty());

    assert_eq!(stack.tcp_send(handle, b"world").unwrap(), 5);
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (_, data, _, payload) = parse_tcp(&frames[0]);
    assert!(data.has_flag(TCP_FLAG_PSH));
    assert!(data.has_flag(TCP_FLAG_ACK));
    assert_eq!(data.src_port, LISTEN_PORT);
    assert_eq!(data.dst_port, CLIENT_A);
    assert_eq!(data.seq, server_seq.wrapping_add(1));
    assert_eq!(data.ack, CLIENT_SEQ.wrapping_add(6));
    assert_eq!(payload, b"world");

    device.inject(client_frame(
        CLIENT_A,
        CLIENT_SEQ.wrapping_add(6),
        server_seq.wrapping_add(6),
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        b"again",
    ));
    stack.poll();
    assert_eq!(stack.tcp_recv(handle, &mut buffer).unwrap(), Some(5));
    assert_eq!(&buffer[..5], b"again");
}

#[test]
fn peer_fin_and_server_close_reach_last_ack_then_closed() {
    let (mut stack, device) = stack();
    stack.tcp_listen(LISTEN_PORT).unwrap();
    let (handle, server_seq) = passive_handshake(&mut stack, &device, CLIENT_A, CLIENT_SEQ);
    prime_arp(&mut stack, &device);

    device.inject(client_frame(
        CLIENT_A,
        CLIENT_SEQ.wrapping_add(1),
        server_seq.wrapping_add(1),
        TCP_FLAG_FIN | TCP_FLAG_ACK,
        &[],
    ));
    stack.poll();
    assert_eq!(stack.tcp_state(handle), Some(TcpState::CloseWait));
    assert!(stack.tcp_eof(handle));
    assert!(stack.tcp_readable(handle));
    let acks = device.sent();
    assert_eq!(acks.len(), 1);
    let (_, ack, _, _) = parse_tcp(&acks[0]);
    assert_eq!(ack.ack, CLIENT_SEQ.wrapping_add(2));

    stack.tcp_close(handle).unwrap();
    assert_eq!(stack.tcp_state(handle), Some(TcpState::LastAck));
    let fins = device.sent();
    assert_eq!(fins.len(), 1);
    let (_, fin, _, _) = parse_tcp(&fins[0]);
    assert!(fin.has_flag(TCP_FLAG_FIN));
    assert!(fin.has_flag(TCP_FLAG_ACK));
    assert_eq!(fin.seq, server_seq.wrapping_add(1));
    assert_eq!(fin.ack, CLIENT_SEQ.wrapping_add(2));

    device.inject(client_frame(
        CLIENT_A,
        CLIENT_SEQ.wrapping_add(2),
        server_seq.wrapping_add(2),
        TCP_FLAG_ACK,
        &[],
    ));
    stack.poll();
    assert_eq!(stack.tcp_state(handle), Some(TcpState::Closed));
    assert!(!stack.tcp_writable(handle));
    stack.tcp_unbind(handle);
    assert_eq!(stack.tcp_state(handle), None);
    assert_eq!(stack.tcp_state(LISTEN_PORT), Some(TcpState::Listen));
}

#[test]
fn retransmitted_syn_resends_the_same_syn_ack() {
    let (mut stack, device) = stack();
    stack.tcp_listen(LISTEN_PORT).unwrap();
    device.inject(client_syn(CLIENT_A, CLIENT_SEQ, None));
    stack.poll();
    let first = device.sent();
    assert_eq!(first.len(), 1);
    let (_, first_syn_ack, _, _) = parse_tcp(&first[0]);

    device.inject(client_syn(CLIENT_A, CLIENT_SEQ, None));
    stack.poll();
    let second = device.sent();
    assert_eq!(second.len(), 1);
    let (_, second_syn_ack, _, _) = parse_tcp(&second[0]);
    assert_eq!(first_syn_ack.seq, second_syn_ack.seq);
    assert_eq!(first_syn_ack.ack, second_syn_ack.ack);
    assert_eq!(stack.tcp_accept(LISTEN_PORT).unwrap(), None);

    device.inject(client_frame(
        CLIENT_A,
        CLIENT_SEQ.wrapping_add(1),
        first_syn_ack.seq.wrapping_add(1),
        TCP_FLAG_ACK,
        &[],
    ));
    stack.poll();
    let accepted = stack.tcp_accept(LISTEN_PORT).unwrap().unwrap();
    assert_ne!(accepted.handle, LISTEN_PORT);
}

#[test]
fn rst_cancels_pending_opens_and_closes_established_connections() {
    let (mut stack, device) = stack();
    stack.tcp_listen(LISTEN_PORT).unwrap();
    device.inject(client_syn(CLIENT_A, CLIENT_SEQ, None));
    stack.poll();
    let _ = device.sent();
    device.inject(client_frame(
        CLIENT_A,
        CLIENT_SEQ.wrapping_add(1),
        0,
        TCP_FLAG_RST,
        &[],
    ));
    stack.poll();
    assert!(device.sent().is_empty());
    assert_eq!(stack.tcp_accept(LISTEN_PORT).unwrap(), None);

    device.inject(client_syn(CLIENT_A, CLIENT_SEQ, None));
    stack.poll();
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (_, syn_ack, _, _) = parse_tcp(&frames[0]);
    device.inject(client_frame(
        CLIENT_A,
        CLIENT_SEQ.wrapping_add(1),
        syn_ack.seq.wrapping_add(1),
        TCP_FLAG_ACK,
        &[],
    ));
    stack.poll();
    let accepted = stack.tcp_accept(LISTEN_PORT).unwrap().unwrap();

    device.inject(client_frame(
        CLIENT_A,
        CLIENT_SEQ.wrapping_add(1),
        0,
        TCP_FLAG_RST,
        &[],
    ));
    stack.poll();
    assert!(device.sent().is_empty());
    assert_eq!(stack.tcp_state(accepted.handle), Some(TcpState::Closed));
    assert!(stack.tcp_eof(accepted.handle));
    assert!(!stack.tcp_writable(accepted.handle));
    assert_eq!(
        stack.tcp_send(accepted.handle, b"x").err(),
        Some(KernelError::Abi(Errno::ENOTCONN))
    );

    // The closed child is no longer mapped, so the same 4-tuple can start a
    // fresh handshake while the old handle stays readable until unbound.
    device.inject(client_syn(CLIENT_A, CLIENT_SEQ, None));
    stack.poll();
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (_, syn_ack, _, _) = parse_tcp(&frames[0]);
    device.inject(client_frame(
        CLIENT_A,
        CLIENT_SEQ.wrapping_add(1),
        syn_ack.seq.wrapping_add(1),
        TCP_FLAG_ACK,
        &[],
    ));
    stack.poll();
    let second = stack.tcp_accept(LISTEN_PORT).unwrap().unwrap();
    assert_ne!(second.handle, accepted.handle);
    assert_eq!(stack.tcp_state(second.handle), Some(TcpState::Established));
}

#[test]
fn stray_segments_for_a_listener_get_a_reset() {
    let (mut stack, device) = stack();
    stack.tcp_listen(LISTEN_PORT).unwrap();
    device.inject(client_frame(
        CLIENT_A,
        CLIENT_SEQ,
        CLIENT_SEQ.wrapping_add(1),
        TCP_FLAG_ACK,
        &[],
    ));
    stack.poll();
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (_, reset, _, payload) = parse_tcp(&frames[0]);
    assert!(reset.has_flag(TCP_FLAG_RST));
    assert!(!reset.has_flag(TCP_FLAG_ACK));
    assert_eq!(reset.seq, CLIENT_SEQ.wrapping_add(1));
    assert!(payload.is_empty());

    device.inject(client_frame(CLIENT_B, CLIENT_SEQ, 0, TCP_FLAG_RST, &[]));
    stack.poll();
    assert!(device.sent().is_empty());
}

#[test]
fn multiple_pending_handshakes_are_demultiplexed_by_remote() {
    let (mut stack, device) = stack();
    stack.tcp_listen_with_backlog(LISTEN_PORT, 2).unwrap();
    device.inject(client_syn(CLIENT_A, CLIENT_SEQ, None));
    stack.poll();
    device.inject(client_syn(CLIENT_B, CLIENT_SEQ.wrapping_add(100), None));
    stack.poll();
    let frames = device.sent();
    assert_eq!(frames.len(), 2);
    let (_, syn_ack_a, _, _) = parse_tcp(&frames[0]);
    let (_, syn_ack_b, _, _) = parse_tcp(&frames[1]);
    assert_eq!(syn_ack_a.dst_port, CLIENT_A);
    assert_eq!(syn_ack_b.dst_port, CLIENT_B);
    assert_ne!(syn_ack_a.seq, syn_ack_b.seq);
    assert_eq!(stack.tcp_accept(LISTEN_PORT).unwrap(), None);

    device.inject(client_frame(
        CLIENT_A,
        CLIENT_SEQ.wrapping_add(1),
        syn_ack_a.seq.wrapping_add(1),
        TCP_FLAG_ACK,
        &[],
    ));
    device.inject(client_frame(
        CLIENT_B,
        CLIENT_SEQ.wrapping_add(101),
        syn_ack_b.seq.wrapping_add(1),
        TCP_FLAG_ACK,
        &[],
    ));
    stack.poll();
    let first = stack.tcp_accept(LISTEN_PORT).unwrap().unwrap();
    let second = stack.tcp_accept(LISTEN_PORT).unwrap().unwrap();
    assert_eq!(first.remote_port, CLIENT_A);
    assert_eq!(second.remote_port, CLIENT_B);
    assert_ne!(first.handle, second.handle);
    assert_eq!(stack.tcp_state(first.handle), Some(TcpState::Established));
    assert_eq!(stack.tcp_state(second.handle), Some(TcpState::Established));

    device.inject(client_frame(
        CLIENT_A,
        CLIENT_SEQ.wrapping_add(1),
        syn_ack_a.seq.wrapping_add(1),
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        b"a",
    ));
    device.inject(client_frame(
        CLIENT_B,
        CLIENT_SEQ.wrapping_add(101),
        syn_ack_b.seq.wrapping_add(1),
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        b"bb",
    ));
    stack.poll();
    let mut buffer = [0u8; 4];
    assert_eq!(stack.tcp_recv(first.handle, &mut buffer).unwrap(), Some(1));
    assert_eq!(&buffer[..1], b"a");
    assert_eq!(stack.tcp_recv(second.handle, &mut buffer).unwrap(), Some(2));
    assert_eq!(&buffer[..2], b"bb");
}

#[test]
fn accept_backlog_is_bounded_and_recovers_after_accept() {
    let (mut stack, device) = stack();
    stack.tcp_listen_with_backlog(LISTEN_PORT, 1).unwrap();
    device.inject(client_syn(CLIENT_A, CLIENT_SEQ, None));
    stack.poll();
    let first_ack = device.sent();
    assert_eq!(first_ack.len(), 1);
    let (_, syn_ack_a, _, _) = parse_tcp(&first_ack[0]);
    device.inject(client_frame(
        CLIENT_A,
        CLIENT_SEQ.wrapping_add(1),
        syn_ack_a.seq.wrapping_add(1),
        TCP_FLAG_ACK,
        &[],
    ));
    stack.poll();

    // The completed handshake is queued but not accepted, so the backlog is
    // full and a second SYN is refused with RST|ACK instead of a SYN-ACK.
    device.inject(client_syn(CLIENT_B, CLIENT_SEQ, None));
    stack.poll();
    let refused = device.sent();
    assert_eq!(refused.len(), 1);
    let (_, reset, _, _) = parse_tcp(&refused[0]);
    assert!(reset.has_flag(TCP_FLAG_RST));
    assert_eq!(reset.dst_port, CLIENT_B);
    let first = stack.tcp_accept(LISTEN_PORT).unwrap().unwrap();
    assert_eq!(first.remote_port, CLIENT_A);
    assert_eq!(stack.tcp_accept(LISTEN_PORT).unwrap(), None);

    // Accepting frees one slot, so B can now complete.
    device.inject(client_syn(CLIENT_B, CLIENT_SEQ, None));
    stack.poll();
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (_, syn_ack_b, _, _) = parse_tcp(&frames[0]);
    assert_eq!(syn_ack_b.dst_port, CLIENT_B);
    device.inject(client_frame(
        CLIENT_B,
        CLIENT_SEQ.wrapping_add(1),
        syn_ack_b.seq.wrapping_add(1),
        TCP_FLAG_ACK,
        &[],
    ));
    stack.poll();
    let second = stack.tcp_accept(LISTEN_PORT).unwrap().unwrap();
    assert_eq!(second.remote_port, CLIENT_B);
    assert_eq!(stack.tcp_state(first.handle), Some(TcpState::Established));
    assert_eq!(stack.tcp_state(second.handle), Some(TcpState::Established));
}

#[test]
fn server_handles_do_not_collide_with_bound_clients_or_listeners() {
    let (mut stack, device) = stack();
    stack.tcp_bind(49_152).unwrap();
    stack.tcp_listen(LISTEN_PORT).unwrap();
    assert_eq!(stack.tcp_state(49_152), Some(TcpState::Closed));
    let (handle, _) = passive_handshake(&mut stack, &device, CLIENT_A, CLIENT_SEQ);
    assert_ne!(handle, LISTEN_PORT);
    assert_ne!(handle, 49_152);
    assert_eq!(handle, 49_153);
    assert_eq!(stack.tcp_state(49_152), Some(TcpState::Closed));
    assert_eq!(stack.tcp_state(handle), Some(TcpState::Established));
}

#[test]
fn unlisten_and_unbind_release_child_connections() {
    let (mut stack, device) = stack();
    stack.tcp_listen(LISTEN_PORT).unwrap();
    let (handle, _) = passive_handshake(&mut stack, &device, CLIENT_A, CLIENT_SEQ);
    stack.tcp_unlisten(LISTEN_PORT).unwrap();
    assert_eq!(stack.tcp_state(LISTEN_PORT), None);
    assert_eq!(stack.tcp_state(handle), None);
    assert_eq!(
        stack.tcp_recv(handle, &mut [0u8; 4]).err(),
        Some(KernelError::InvalidArgument)
    );

    stack.tcp_listen(LISTEN_PORT).unwrap();
    let (handle, _) = passive_handshake(&mut stack, &device, CLIENT_A, CLIENT_SEQ);
    stack.tcp_unbind(LISTEN_PORT);
    assert_eq!(stack.tcp_state(LISTEN_PORT), None);
    assert_eq!(stack.tcp_state(handle), None);
}

#[test]
fn listen_backlog_is_clamped_to_the_hard_limit() {
    let (mut stack, _device) = stack();
    stack
        .tcp_listen_with_backlog(LISTEN_PORT, TCP_MAX_BACKLOG + 100)
        .unwrap();
    assert_eq!(stack.tcp_state(LISTEN_PORT), Some(TcpState::Listen));
    assert_eq!(
        stack.tcp_listen_with_backlog(LISTEN_PORT, 0).err(),
        Some(KernelError::InvalidArgument)
    );
    assert_eq!(
        stack.tcp_listen_with_backlog(0, TCP_MAX_BACKLOG).err(),
        Some(KernelError::InvalidArgument)
    );
}
