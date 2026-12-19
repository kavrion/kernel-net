//! Host tests for reliable TCP: retransmission, OOO reassembly, windows,
//! close/TIME_WAIT, RST, keepalive and ICMP error delivery.

mod support;

use kernel_abi::Errno;
use kernel_core::KernelError;
use kernel_net::ipv4::verify_header_checksum;
use kernel_net::stack::{TCP_WINDOW, tcp_checksum};
use kernel_net::tcp::{
    TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN, TcpHeader, TcpState,
};
use kernel_net::{ETHERTYPE_IPV4, EthernetHeader, IPPROTO_ICMP, IPPROTO_TCP, Ipv4Header, NetStack};
use support::*;

const SERVER_PORT: u16 = 8080;
const SERVER_SEQ: u32 = 0x5000;

type TestStack = NetStack<MockDevice>;

fn server_frame_with_options(
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let header_len = TcpHeader::LEN + options.len();
    let mut segment = vec![0u8; header_len + payload.len()];
    let mut header = TcpHeader::new(SERVER_PORT, dst_port, seq, ack, window, flags);
    header.data_offset_flags = (((header_len / 4) as u16) << 12) | u16::from(flags);
    header.write_to(&mut segment).unwrap();
    segment[TcpHeader::LEN..header_len].copy_from_slice(options);
    segment[header_len..].copy_from_slice(payload);
    let checksum = tcp_checksum(PEER, LOCAL, &segment);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    let packet = ipv4_packet(PEER, LOCAL, IPPROTO_TCP, &segment);
    ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &packet)
}

fn server_frame(
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    server_frame_with_options(dst_port, seq, ack, flags, window, &[], payload)
}

fn parse_tcp(frame: &[u8]) -> (TcpHeader, Vec<u8>) {
    let (eth, packet) = EthernetHeader::parse(frame).unwrap();
    assert_eq!(eth.src, LOCAL_MAC);
    assert_eq!(eth.dst, PEER_MAC);
    assert_eq!(eth.ethertype, ETHERTYPE_IPV4);
    assert!(verify_header_checksum(packet));
    let (ip, body) = Ipv4Header::parse(packet).unwrap();
    assert_eq!(ip.protocol, IPPROTO_TCP);
    assert_eq!(ip.src, LOCAL);
    assert_eq!(ip.dst, PEER);
    assert_eq!(tcp_checksum(ip.src, ip.dst, body), 0);
    let (tcp, payload) = TcpHeader::parse(body).unwrap();
    (tcp, payload.to_vec())
}

fn prime_arp(stack: &mut TestStack, device: &std::sync::Arc<MockDevice>) {
    assert_eq!(
        stack.tcp_connect(PEER, SERVER_PORT).err(),
        Some(KernelError::WouldBlock)
    );
    device.inject(arp_reply_for(PEER_MAC, PEER));
    stack.poll();
    let _ = device.sent();
}

fn established_with(
    window: u16,
    syn_options: &[u8],
) -> (TestStack, std::sync::Arc<MockDevice>, u16, u32) {
    let (mut stack, device) = stack();
    prime_arp(&mut stack, &device);
    let port = stack.tcp_connect(PEER, SERVER_PORT).unwrap();
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (syn, _) = parse_tcp(&frames[0]);
    let iss = syn.seq;
    device.inject(server_frame_with_options(
        port,
        SERVER_SEQ,
        iss.wrapping_add(1),
        TCP_FLAG_SYN | TCP_FLAG_ACK,
        window,
        syn_options,
        &[],
    ));
    stack.poll();
    assert_eq!(stack.tcp_state(port), Some(TcpState::Established));
    let acks = device.sent();
    assert_eq!(acks.len(), 1);
    (stack, device, port, SERVER_SEQ.wrapping_add(1))
}

fn established() -> (TestStack, std::sync::Arc<MockDevice>, u16, u32) {
    established_with(TCP_WINDOW, &[])
}

#[test]
fn syn_is_retransmitted_with_rto_backoff_and_times_out() {
    let (mut stack, device) = stack();
    prime_arp(&mut stack, &device);
    let port = stack.tcp_connect(PEER, SERVER_PORT).unwrap();
    let first = device.sent();
    assert_eq!(first.len(), 1);
    let (syn, _) = parse_tcp(&first[0]);
    let start = stack.now_ms();

    // No retransmission before the initial RTO (1000 ms).
    assert!(!stack.poll_at(start + 999));
    assert!(device.sent().is_empty());
    // First retransmission at 1000 ms with the same sequence.
    assert!(stack.poll_at(start + 1000));
    let resent = device.sent();
    assert_eq!(resent.len(), 1);
    let (syn2, _) = parse_tcp(&resent[0]);
    assert_eq!(syn2.seq, syn.seq);
    assert!(syn2.has_flag(TCP_FLAG_SYN));
    assert_eq!(syn2.dst_port, SERVER_PORT);
    assert_eq!(stack.tcp_state(port), Some(TcpState::SynSent));

    // Backoff doubles the RTO: after 1999 ms from the retransmit nothing,
    // after 2000 ms a second retransmission fires.
    let second = start + 1000;
    assert!(!stack.poll_at(second + 1999));
    assert!(device.sent().is_empty());
    assert!(stack.poll_at(second + 2000));
    assert_eq!(device.sent().len(), 1);

    // Keep advancing past all retries until the connect times out.
    let mut now = second + 2000;
    let mut timed_out = false;
    for _ in 0..20 {
        now += 65_000;
        stack.poll_at(now);
        if stack.tcp_state(port) == Some(TcpState::Closed) {
            timed_out = true;
            break;
        }
    }
    assert!(timed_out, "SYN retries never timed out");
    assert_eq!(stack.tcp_take_error(port), Some(Errno::ETIMEDOUT));
}

#[test]
fn data_segment_is_retransmitted_until_acknowledged() {
    let (mut stack, device, port, _) = established();
    let sent = stack.tcp_send(port, b"hello").unwrap();
    assert_eq!(sent, 5);
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (data, payload) = parse_tcp(&frames[0]);
    assert_eq!(payload, b"hello");
    let data_seq = data.seq;

    // RTO of 1000 ms retransmits the same bytes.
    let sent_at = stack.now_ms();
    assert!(stack.poll_at(sent_at + 1000));
    let retrans = device.sent();
    assert_eq!(retrans.len(), 1);
    let (again, payload) = parse_tcp(&retrans[0]);
    assert_eq!(again.seq, data_seq);
    assert_eq!(payload, b"hello");

    // Acknowledging the data cancels further retransmissions.
    let local_ack = data_seq.wrapping_add(5);
    device.inject(server_frame(
        port,
        SERVER_SEQ.wrapping_add(1),
        local_ack,
        TCP_FLAG_ACK,
        TCP_WINDOW,
        &[],
    ));
    stack.poll_at(sent_at + 1500);
    let _ = device.sent();
    assert!(!stack.poll_at(sent_at + 10_000));
    assert!(device.sent().is_empty());
}

#[test]
fn peer_window_limits_sending_and_reopens_when_updated() {
    // Peer advertises a four-byte receive window in the SYN|ACK.
    let (mut stack, device, port, _) = established_with(4, &[]);
    let _ = device.sent();
    let accepted = stack.tcp_send(port, b"abcdefghij").unwrap();
    assert_eq!(accepted, 10);
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (data, payload) = parse_tcp(&frames[0]);
    assert_eq!(payload, b"abcd");
    let first_seq = data.seq;

    // The peer acknowledges four bytes and opens the window to 16 bytes.
    device.inject(server_frame(
        port,
        SERVER_SEQ.wrapping_add(1),
        first_seq.wrapping_add(4),
        TCP_FLAG_ACK,
        16,
        &[],
    ));
    stack.poll();
    let frames = device.sent();
    assert!(!frames.is_empty());
    let mut sent = Vec::new();
    for frame in &frames {
        let (tcp, payload) = parse_tcp(frame);
        assert!(tcp.has_flag(TCP_FLAG_ACK));
        if !payload.is_empty() {
            assert_eq!(tcp.seq, first_seq.wrapping_add(4 + sent.len() as u32));
            sent.extend_from_slice(&payload);
        }
    }
    assert_eq!(sent, b"efghij");
}

#[test]
fn zero_peer_window_queues_without_transmitting_until_ack_opens_it() {
    let (mut stack, device, port, _) = established_with(0, &[]);
    let _ = device.sent();
    assert_eq!(stack.tcp_send(port, b"buffered").unwrap(), 8);
    assert!(device.sent().is_empty());
    device.inject(server_frame(
        port,
        SERVER_SEQ.wrapping_add(1),
        0,
        TCP_FLAG_ACK,
        100,
        &[],
    ));
    stack.poll();
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (tcp, payload) = parse_tcp(&frames[0]);
    assert!(tcp.has_flag(TCP_FLAG_PSH));
    assert_eq!(payload, b"buffered");
}

#[test]
fn out_of_order_segments_are_reassembled_after_the_gap() {
    let (mut stack, device, port, base) = established();
    let _ = device.sent();
    device.inject(server_frame(
        port,
        base.wrapping_add(5),
        0,
        TCP_FLAG_ACK,
        TCP_WINDOW,
        b"world",
    ));
    device.inject(server_frame(
        port,
        base.wrapping_add(10),
        0,
        TCP_FLAG_ACK,
        TCP_WINDOW,
        b"!",
    ));
    stack.poll();
    assert!(!stack.tcp_readable(port));
    let acks = device.sent();
    assert_eq!(acks.len(), 2);
    for frame in &acks {
        let (tcp, _) = parse_tcp(frame);
        assert_eq!(tcp.ack, base);
    }
    device.inject(server_frame(
        port,
        base,
        0,
        TCP_FLAG_ACK,
        TCP_WINDOW,
        b"hello",
    ));
    stack.poll();
    assert!(stack.tcp_readable(port));
    let mut buffer = [0u8; 32];
    assert_eq!(stack.tcp_recv(port, &mut buffer).unwrap(), Some(11));
    assert_eq!(&buffer[..11], b"helloworld!");
    assert_eq!(stack.tcp_recv(port, &mut buffer).unwrap(), None);
    // The ACK after the gap covers the whole reassembled stream.
    let acks = device.sent();
    let (ack, _) = parse_tcp(&acks[0]);
    assert_eq!(ack.ack, base.wrapping_add(11));
}

#[test]
fn active_close_reaches_time_wait_and_expires() {
    let (mut stack, device, port, _) = established();
    let _ = device.sent();
    stack.tcp_close(port).unwrap();
    assert_eq!(stack.tcp_state(port), Some(TcpState::FinWait1));
    let fins = device.sent();
    assert_eq!(fins.len(), 1);
    let (fin, _) = parse_tcp(&fins[0]);
    let fin_seq = fin.seq;
    // Peer ACKs our FIN: FinWait1 -> FinWait2.
    device.inject(server_frame(
        port,
        SERVER_SEQ.wrapping_add(1),
        fin_seq.wrapping_add(1),
        TCP_FLAG_ACK,
        TCP_WINDOW,
        &[],
    ));
    stack.poll();
    assert_eq!(stack.tcp_state(port), Some(TcpState::FinWait2));
    // Peer FIN: FinWait2 -> TimeWait, acknowledged and re-ACKed on duplicate.
    device.inject(server_frame(
        port,
        SERVER_SEQ.wrapping_add(1),
        fin_seq.wrapping_add(1),
        TCP_FLAG_FIN | TCP_FLAG_ACK,
        TCP_WINDOW,
        &[],
    ));
    stack.poll();
    assert_eq!(stack.tcp_state(port), Some(TcpState::TimeWait));
    let acks = device.sent();
    assert_eq!(acks.len(), 1);
    let (ack, _) = parse_tcp(&acks[0]);
    assert_eq!(ack.ack, SERVER_SEQ.wrapping_add(2));
    device.inject(server_frame(
        port,
        SERVER_SEQ.wrapping_add(1),
        fin_seq.wrapping_add(1),
        TCP_FLAG_FIN | TCP_FLAG_ACK,
        TCP_WINDOW,
        &[],
    ));
    stack.poll();
    let acks = device.sent();
    assert_eq!(acks.len(), 1);
    let (ack, _) = parse_tcp(&acks[0]);
    assert!(ack.has_flag(TCP_FLAG_ACK));
    assert_eq!(ack.ack, SERVER_SEQ.wrapping_add(2));
    // TIME_WAIT expires after 60 s.
    let entered = stack.now_ms();
    assert!(!stack.poll_at(entered + 59_000));
    assert_eq!(stack.tcp_state(port), Some(TcpState::TimeWait));
    assert!(stack.poll_at(entered + 60_000));
    assert_eq!(stack.tcp_state(port), Some(TcpState::Closed));
}

#[test]
fn fin_is_retransmitted_until_acknowledged() {
    let (mut stack, device, port, _) = established();
    let _ = device.sent();
    stack.tcp_close(port).unwrap();
    let fin = device.sent();
    assert_eq!(fin.len(), 1);
    let (first, _) = parse_tcp(&fin[0]);
    let sent_at = stack.now_ms();
    assert!(stack.poll_at(sent_at + 1000));
    let resent = device.sent();
    assert_eq!(resent.len(), 1);
    let (again, _) = parse_tcp(&resent[0]);
    assert_eq!(again.seq, first.seq);
    assert!(again.has_flag(TCP_FLAG_FIN));
}

#[test]
fn rst_sets_socket_error_and_closes() {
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
    assert_eq!(stack.tcp_take_error(port), Some(Errno::ECONNRESET));
    assert_eq!(stack.tcp_take_error(port), None);
    assert_eq!(
        stack.tcp_send(port, b"x").err(),
        Some(KernelError::Abi(Errno::ENOTCONN))
    );
}

#[test]
fn keepalive_probes_and_times_out() {
    let (mut stack, device, port, _) = established();
    let _ = device.sent();
    stack.tcp_set_keepalive(port, 100, 50, 2);
    let start = stack.now_ms();
    assert!(!stack.poll_at(start + 50));
    assert!(device.sent().is_empty());
    assert!(stack.poll_at(start + 100));
    let probes = device.sent();
    assert_eq!(probes.len(), 1);
    let (probe, payload) = parse_tcp(&probes[0]);
    assert!(probe.has_flag(TCP_FLAG_ACK));
    assert!(payload.is_empty());
    assert_eq!(probe.seq, 0x1234_5678u32);
    assert!(stack.poll_at(start + 150));
    let probes = device.sent();
    assert_eq!(probes.len(), 1);
    assert!(!stack.poll_at(start + 199));
    assert!(device.sent().is_empty());
    assert!(stack.poll_at(start + 200));
    assert_eq!(stack.tcp_state(port), Some(TcpState::Closed));
    assert_eq!(stack.tcp_take_error(port), Some(Errno::ETIMEDOUT));
}

#[test]
fn icmp_unreachable_delivers_error_to_connection() {
    let (mut stack, device, port, _) = established();
    let (syn_iss, _) = {
        let frames = device.sent();
        let _ = frames;
        (0u32, ())
    };
    let _ = syn_iss;
    // Send data so we know a sequence number from this side and can quote a
    // plausible original packet.
    let _ = device.sent();
    let sent = stack.tcp_send(port, b"ping").unwrap();
    assert_eq!(sent, 4);
    let frames = device.sent();
    let (data, _) = parse_tcp(&frames[0]);
    // Build an ICMP destination unreachable quoting the original IPv4 header
    // and the first eight bytes of the TCP segment.
    let tcp_header_bytes = {
        let mut seg = vec![0u8; 20];
        TcpHeader::new(
            port,
            SERVER_PORT,
            data.seq,
            data.ack,
            TCP_WINDOW,
            TCP_FLAG_ACK,
        )
        .write_to(&mut seg)
        .unwrap();
        seg
    };
    let quoted_ip = ipv4_packet(LOCAL, PEER, IPPROTO_TCP, &tcp_header_bytes);
    let mut icmp = vec![0u8; 8];
    icmp[0] = 3; // destination unreachable
    icmp[1] = 3; // port unreachable
    icmp.extend_from_slice(&quoted_ip[..20]);
    icmp.extend_from_slice(&tcp_header_bytes[..8]);
    let checksum = kernel_net::checksum::internet_checksum(&icmp);
    icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
    let packet = ipv4_packet(PEER, LOCAL, IPPROTO_ICMP, &icmp);
    device.inject(ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &packet));
    stack.poll();
    assert_eq!(stack.tcp_state(port), Some(TcpState::Closed));
    assert_eq!(stack.tcp_take_error(port), Some(Errno::ECONNREFUSED));
}

#[test]
fn window_scale_option_scales_peer_window() {
    // Peer SYN|ACK advertises window 1000 with window scale shift 2: 4000 bytes.
    let options = [2u8, 4, 0x05, 0xb4, 1, 3, 3, 2];
    let (mut stack, device, port, _) = established_with(1000, &options);
    let _ = device.sent();
    let data = vec![0x55u8; 6000];
    assert_eq!(stack.tcp_send(port, &data).unwrap(), 6000);
    let frames = device.sent();
    let total: usize = frames.iter().map(|frame| parse_tcp(frame).1.len()).sum();
    assert_eq!(total, 4000, "peer window scale was not applied");
}

#[test]
fn fast_retransmit_after_three_duplicate_acks() {
    let (mut stack, device, port, _) = established();
    let _ = device.sent();
    assert_eq!(stack.tcp_send(port, b"save-me").unwrap(), 7);
    let frames = device.sent();
    let (data, payload) = parse_tcp(&frames[0]);
    assert_eq!(payload, b"save-me");
    // Three duplicate ACKs while the segment is outstanding.
    for _ in 0..3 {
        device.inject(server_frame(
            port,
            SERVER_SEQ.wrapping_add(1),
            data.seq,
            TCP_FLAG_ACK,
            TCP_WINDOW,
            &[],
        ));
        stack.poll();
    }
    let retrans = device.sent();
    assert!(!retrans.is_empty());
    let (tcp, payload) = parse_tcp(&retrans[0]);
    assert_eq!(tcp.seq, data.seq);
    assert_eq!(payload, b"save-me");
}
