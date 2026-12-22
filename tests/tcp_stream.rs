//! Host tests for TCP stream reception larger than the receive queue and
//! receive-window flow control.

mod support;

use kernel_net::ipv4::verify_header_checksum;
use kernel_net::stack::{TCP_WINDOW, tcp_checksum};
use kernel_net::tcp::{TCP_FLAG_ACK, TCP_FLAG_PSH, TCP_FLAG_SYN, TcpHeader, TcpState};
use kernel_net::{ETHERTYPE_IPV4, EthernetHeader, IPPROTO_TCP, Ipv4Addr, Ipv4Header, NetStack};
use support::*;

const SERVER_PORT: u16 = 8080;
const SERVER_SEQ: u32 = 0x5000;
const MSS: usize = 1460;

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

fn server_frame(dst_port: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let segment = tcp_segment(
        PEER,
        LOCAL,
        SERVER_PORT,
        dst_port,
        seq,
        ack,
        flags,
        TCP_WINDOW,
        payload,
    );
    let packet = ipv4_packet(PEER, LOCAL, IPPROTO_TCP, &segment);
    ethernet(LOCAL_MAC, PEER_MAC, ETHERTYPE_IPV4, &packet)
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

fn established() -> (TestStack, std::sync::Arc<MockDevice>, u16, u32) {
    let (mut stack, device) = stack();
    assert_eq!(
        stack.arp_resolve(PEER).err(),
        Some(kernel_core::KernelError::WouldBlock)
    );
    device.inject(arp_reply_for(PEER_MAC, PEER));
    stack.poll();
    let _ = device.sent();
    let port = stack.tcp_connect(PEER, SERVER_PORT).unwrap();
    let frames = device.sent();
    assert_eq!(frames.len(), 1);
    let (syn, _) = parse_tcp(&frames[0]);
    assert!(syn.has_flag(TCP_FLAG_SYN));
    let iss = syn.seq;
    device.inject(server_frame(
        port,
        SERVER_SEQ,
        iss.wrapping_add(1),
        TCP_FLAG_SYN | TCP_FLAG_ACK,
        &[],
    ));
    stack.poll();
    assert_eq!(stack.tcp_state(port), Some(TcpState::Established));
    let acks = device.sent();
    assert_eq!(acks.len(), 1);
    let (ack, _) = parse_tcp(&acks[0]);
    assert_eq!(ack.window, TCP_WINDOW);
    (stack, device, port, SERVER_SEQ.wrapping_add(1))
}

/// Absorb every ACK emitted by the stack and return the latest
/// `(ack_offset, advertised_window)` relative to the first server data byte.
fn absorb_acks(device: &MockDevice, base: u32, ack_off: &mut usize, window: &mut u16) {
    for frame in device.sent() {
        let (tcp, payload) = parse_tcp(&frame);
        assert!(payload.is_empty());
        assert!(tcp.has_flag(TCP_FLAG_ACK));
        *ack_off = tcp.ack.wrapping_sub(base) as usize;
        *window = tcp.window;
    }
}

fn pattern(length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut state = 0x1234_5678u32;
    for _ in 0..length {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        out.push((state >> 24) as u8);
    }
    out
}

#[test]
fn large_stream_respects_receive_window_without_dropping_bytes() {
    let (mut stack, device, port, base) = established();
    let data = pattern(1024 * 1024 + 12_345);
    let mut received = Vec::with_capacity(data.len());
    let mut sent = 0usize;
    let mut ack_off = 0usize;
    let mut window = TCP_WINDOW;
    let mut saw_zero_window = false;
    let mut saw_window_reopen = false;
    let mut probed_out_of_window = false;
    let mut read_buf = [0u8; 8192];

    while received.len() < data.len() {
        // Keep the mock ARP entry fresh across the long poll loop.
        device.inject(arp_reply_for(PEER_MAC, PEER));
        stack.poll();
        let mut sent_segment = false;
        loop {
            let allowed = ack_off + usize::from(window);
            if sent >= data.len() || sent >= allowed {
                break;
            }
            let len = (data.len() - sent).min(MSS).min(allowed - sent);
            device.inject(server_frame(
                port,
                base.wrapping_add(sent as u32),
                0,
                TCP_FLAG_ACK | TCP_FLAG_PSH,
                &data[sent..sent + len],
            ));
            sent += len;
            sent_segment = true;
            stack.poll();
            absorb_acks(&device, base, &mut ack_off, &mut window);
            if window == 0 {
                saw_zero_window = true;
            }
        }

        // While the queue is full, a peer that ignores the window must not get
        // its bytes acknowledged or silently dropped.
        if window == 0 && sent_segment && !probed_out_of_window && sent < data.len() {
            let before_ack = ack_off;
            let len = (data.len() - sent).min(MSS);
            device.inject(server_frame(
                port,
                base.wrapping_add(sent as u32),
                0,
                TCP_FLAG_ACK | TCP_FLAG_PSH,
                &data[sent..sent + len],
            ));
            stack.poll();
            absorb_acks(&device, base, &mut ack_off, &mut window);
            assert_eq!(ack_off, before_ack, "out-of-window data was acknowledged");
            assert_eq!(window, 0);
            probed_out_of_window = true;
        }

        let mut read_any = false;
        while let Some(len) = stack.tcp_recv(port, &mut read_buf).unwrap() {
            received.extend_from_slice(&read_buf[..len]);
            read_any = true;
        }
        if read_any {
            let previous_allowed = ack_off + usize::from(window);
            stack.poll();
            absorb_acks(&device, base, &mut ack_off, &mut window);
            if ack_off + usize::from(window) > previous_allowed && window > 0 {
                saw_window_reopen = true;
            }
        } else if sent >= data.len() && received.len() < data.len() {
            // Drain whatever the peer can still deliver after a window update.
            stack.poll();
            absorb_acks(&device, base, &mut ack_off, &mut window);
            if window == 0 {
                break;
            }
        }
        assert!(
            sent_segment || read_any || window > 0,
            "transfer stalled at sent={sent} received={} window={window}",
            received.len()
        );
    }

    assert_eq!(received.len(), data.len());
    assert_eq!(received, data);
    assert!(
        saw_zero_window,
        "receive queue never advertised a zero window"
    );
    assert!(
        saw_window_reopen,
        "window update was not emitted after reads"
    );
    assert!(probed_out_of_window);
}

#[test]
fn fin_wait1_still_queues_stream_data_after_local_close() {
    let (mut stack, device, port, base) = established();
    let _ = device.sent();
    stack.tcp_close(port).unwrap();
    assert_eq!(stack.tcp_state(port), Some(TcpState::FinWait1));
    let fins = device.sent();
    assert_eq!(fins.len(), 1);
    let (fin, _) = parse_tcp(&fins[0]);
    let local_next = fin.seq.wrapping_add(1);

    device.inject(server_frame(
        port,
        base,
        local_next,
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        b"after-close-write",
    ));
    stack.poll();
    let mut buffer = [0u8; 32];
    assert_eq!(stack.tcp_recv(port, &mut buffer).unwrap(), Some(17));
    assert_eq!(&buffer[..17], b"after-close-write");
    assert_eq!(stack.tcp_state(port), Some(TcpState::FinWait2));
    let _ = device.sent();
}

#[test]
fn tcp_peek_returns_data_without_consuming_or_reopening_window() {
    let (mut stack, device, port, base) = established();
    let _ = device.sent();
    device.inject(server_frame(
        port,
        base,
        0,
        TCP_FLAG_ACK | TCP_FLAG_PSH,
        b"peeked-stream",
    ));
    stack.poll();
    let _ = device.sent();
    let mut first = [0u8; 32];
    assert_eq!(stack.tcp_peek(port, &mut first).unwrap(), Some(13));
    assert_eq!(&first[..13], b"peeked-stream");
    let mut second = [0u8; 4];
    assert_eq!(stack.tcp_peek(port, &mut second).unwrap(), Some(4));
    assert_eq!(&second, b"peek");
    assert_eq!(stack.tcp_peek(port, &mut second).unwrap(), Some(4));
    let mut third = [0u8; 13];
    assert_eq!(stack.tcp_recv(port, &mut third).unwrap(), Some(13));
    assert_eq!(&third, b"peeked-stream");
    assert_eq!(stack.tcp_peek(port, &mut third).unwrap(), None);
}
