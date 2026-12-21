//! Host tests for the pure DHCP client codec and state machine.

use kernel_core::KernelError;
use kernel_net::dhcp::{
    DHCP_BOOTREPLY, DHCP_BOOTREQUEST, DHCP_FLAG_BROADCAST, DHCP_HEADER_LEN, DHCP_MAGIC_COOKIE,
    DHCP_MIN_MESSAGE_LEN, DhcpClient, DhcpClientState, DhcpEvent, DhcpHeader, DhcpLease,
    DhcpMessage, DhcpMessageType, DhcpOptions,
};
use kernel_net::{Ipv4Addr, MacAddr};

const CLIENT_MAC: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 0x42]);
const XID: u32 = 0x1020_3040;
const SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const OFFERED: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 50);
const MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const DNS: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 53);

fn reply_header(xid: u32, yiaddr: Ipv4Addr) -> DhcpHeader {
    let mut header = DhcpHeader {
        op: DHCP_BOOTREPLY,
        htype: 1,
        hlen: 6,
        xid,
        yiaddr,
        siaddr: SERVER,
        ..DhcpHeader::default()
    };
    header.chaddr[..6].copy_from_slice(&CLIENT_MAC.octets());
    header
}

fn option_bytes(options: &[u8]) -> Vec<u8> {
    let mut message = vec![0u8; DHCP_MIN_MESSAGE_LEN];
    let mut header = reply_header(XID, OFFERED);
    header.op = DHCP_BOOTREPLY;
    header.write_to(&mut message[..DHCP_HEADER_LEN]).unwrap();
    message[DHCP_HEADER_LEN..DHCP_MIN_MESSAGE_LEN].copy_from_slice(&DHCP_MAGIC_COOKIE);
    message.extend_from_slice(options);
    message
}

fn offer() -> DhcpMessage {
    DhcpMessage {
        header: reply_header(XID, OFFERED),
        options: DhcpOptions {
            message_type: Some(DhcpMessageType::Offer),
            server_id: Some(SERVER),
            subnet_mask: Some(MASK),
            router: Some(ROUTER),
            dns: Some(DNS),
            lease_time: Some(3600),
            ..DhcpOptions::default()
        },
    }
}

fn ack(yiaddr: Ipv4Addr) -> DhcpMessage {
    DhcpMessage {
        header: reply_header(XID, yiaddr),
        options: DhcpOptions {
            message_type: Some(DhcpMessageType::Ack),
            server_id: Some(SERVER),
            subnet_mask: Some(MASK),
            router: Some(ROUTER),
            dns: Some(DNS),
            lease_time: Some(7200),
            ..DhcpOptions::default()
        },
    }
}

fn nak(server: Ipv4Addr) -> DhcpMessage {
    DhcpMessage {
        header: reply_header(XID, Ipv4Addr::ANY),
        options: DhcpOptions {
            message_type: Some(DhcpMessageType::Nak),
            server_id: Some(server),
            ..DhcpOptions::default()
        },
    }
}

#[test]
fn discover_roundtrip_and_wire_layout() {
    let message = DhcpMessage::discover(XID, CLIENT_MAC);
    assert_eq!(message.header.op, DHCP_BOOTREQUEST);
    assert_eq!(message.header.htype, 1);
    assert_eq!(message.header.hlen, 6);
    assert_eq!(message.header.xid, XID);
    assert_eq!(message.header.flags, DHCP_FLAG_BROADCAST);
    assert_eq!(&message.header.chaddr[..6], &CLIENT_MAC.octets());
    assert_eq!(
        message.options.message_type,
        Some(DhcpMessageType::Discover)
    );

    let encoded = message.encode().unwrap();
    assert_eq!(encoded.len(), 300);
    assert_eq!(
        &encoded[DHCP_HEADER_LEN..DHCP_MIN_MESSAGE_LEN],
        &DHCP_MAGIC_COOKIE
    );
    assert_eq!(
        &encoded[DHCP_MIN_MESSAGE_LEN..DHCP_MIN_MESSAGE_LEN + 4],
        &[53, 1, DhcpMessageType::Discover.value(), 255]
    );
    assert!(
        encoded[DHCP_MIN_MESSAGE_LEN + 4..]
            .iter()
            .all(|byte| *byte == 0)
    );
    assert_eq!(DhcpMessage::parse(&encoded).unwrap(), message);

    let header = DhcpHeader::parse(&encoded[..DHCP_HEADER_LEN]).unwrap();
    assert_eq!(header, message.header);
    let mut rebuilt = [0u8; DHCP_HEADER_LEN];
    header.write_to(&mut rebuilt).unwrap();
    assert_eq!(rebuilt, encoded[..DHCP_HEADER_LEN]);
}

#[test]
fn request_carries_requested_ip_and_server_id() {
    let message = DhcpMessage::request(XID, CLIENT_MAC, OFFERED, SERVER);
    let encoded = message.encode().unwrap();
    let parsed = DhcpMessage::parse(&encoded).unwrap();
    assert_eq!(parsed.options.message_type, Some(DhcpMessageType::Request));
    assert_eq!(parsed.options.requested_ip, Some(OFFERED));
    assert_eq!(parsed.options.server_id, Some(SERVER));
    assert_eq!(parsed.header.op, DHCP_BOOTREQUEST);
    assert_eq!(parsed.header.xid, XID);
}

#[test]
fn all_supported_options_roundtrip() {
    let message = DhcpMessage {
        header: reply_header(XID, OFFERED),
        options: DhcpOptions {
            message_type: Some(DhcpMessageType::Ack),
            server_id: Some(SERVER),
            requested_ip: Some(OFFERED),
            subnet_mask: Some(MASK),
            router: Some(ROUTER),
            dns: Some(DNS),
            lease_time: Some(3600),
            t1: None,
            t2: None,
        },
    };
    let encoded = message.encode().unwrap();
    let parsed = DhcpMessage::parse(&encoded).unwrap();
    assert_eq!(parsed, message);
    assert_eq!(parsed.options.lease_time, Some(3600));
}

#[test]
fn client_offer_request_ack_flow() {
    let mut client = DhcpClient::new(CLIENT_MAC);
    assert_eq!(client.state(), DhcpClientState::Init);

    let discover = client.start(XID).unwrap();
    assert_eq!(client.state(), DhcpClientState::Selecting);
    let parsed = DhcpMessage::parse(&discover).unwrap();
    assert_eq!(parsed.options.message_type, Some(DhcpMessageType::Discover));

    assert_eq!(
        client.on_packet(&offer().encode().unwrap()).unwrap(),
        DhcpEvent::Offer
    );
    assert_eq!(client.state(), DhcpClientState::Requesting);
    assert_eq!(client.offered_ip(), Some(OFFERED));
    assert_eq!(client.server_id(), Some(SERVER));

    let request = client.request().unwrap();
    let parsed = DhcpMessage::parse(&request).unwrap();
    assert_eq!(parsed.options.message_type, Some(DhcpMessageType::Request));
    assert_eq!(parsed.options.requested_ip, Some(OFFERED));
    assert_eq!(parsed.options.server_id, Some(SERVER));

    assert_eq!(
        client.on_packet(&ack(OFFERED).encode().unwrap()).unwrap(),
        DhcpEvent::Ack
    );
    assert_eq!(client.state(), DhcpClientState::Bound);
    assert_eq!(
        client.lease(),
        Some(DhcpLease {
            ip: OFFERED,
            subnet_mask: Some(MASK),
            router: Some(ROUTER),
            dns: Some(DNS),
            lease_time: Some(7200),
            server_id: Some(SERVER),
        })
    );
    assert_eq!(client.request().err(), Some(KernelError::InvalidArgument));
}

#[test]
fn packet_matching_rejects_wrong_xid_mac_or_op() {
    let mut client = DhcpClient::new(CLIENT_MAC);
    client.start(XID).unwrap();

    let mut wrong_xid = offer();
    wrong_xid.header.xid = XID.wrapping_add(1);
    assert_eq!(
        client.on_packet(&wrong_xid.encode().unwrap()).unwrap(),
        DhcpEvent::Ignored
    );

    let mut wrong_mac = offer();
    wrong_mac.header.chaddr[0] ^= 0xff;
    assert_eq!(
        client.on_packet(&wrong_mac.encode().unwrap()).unwrap(),
        DhcpEvent::Ignored
    );

    let mut request_op = offer();
    request_op.header.op = DHCP_BOOTREQUEST;
    assert_eq!(
        client.on_packet(&request_op.encode().unwrap()).unwrap(),
        DhcpEvent::Ignored
    );

    let mut no_server = offer();
    no_server.options.server_id = None;
    assert_eq!(
        client.on_packet(&no_server.encode().unwrap()).unwrap(),
        DhcpEvent::Ignored
    );
    assert_eq!(client.state(), DhcpClientState::Selecting);
}

#[test]
fn nak_resets_the_transaction_and_foreign_nak_is_ignored() {
    let mut client = DhcpClient::new(CLIENT_MAC);
    client.start(XID).unwrap();
    assert_eq!(
        client.on_packet(&offer().encode().unwrap()).unwrap(),
        DhcpEvent::Offer
    );

    assert_eq!(
        client
            .on_packet(&nak(Ipv4Addr::new(192, 168, 1, 2)).encode().unwrap())
            .unwrap(),
        DhcpEvent::Ignored
    );
    assert_eq!(client.state(), DhcpClientState::Requesting);

    assert_eq!(
        client.on_packet(&nak(SERVER).encode().unwrap()).unwrap(),
        DhcpEvent::Nak
    );
    assert_eq!(client.state(), DhcpClientState::Init);
    assert_eq!(client.offered_ip(), None);
    assert_eq!(client.server_id(), None);
    assert_eq!(client.lease(), None);
    assert_eq!(client.request().err(), Some(KernelError::InvalidArgument));
}

#[test]
fn ack_without_yiaddr_falls_back_to_the_offered_address() {
    let mut client = DhcpClient::new(CLIENT_MAC);
    client.start(XID).unwrap();
    client.on_packet(&offer().encode().unwrap()).unwrap();
    let mut ack = ack(Ipv4Addr::ANY);
    ack.options.subnet_mask = None;
    ack.options.router = None;
    ack.options.dns = None;
    ack.options.lease_time = None;
    assert_eq!(
        client.on_packet(&ack.encode().unwrap()).unwrap(),
        DhcpEvent::Ack
    );
    let lease = client.lease().unwrap();
    assert_eq!(lease.ip, OFFERED);
    assert_eq!(lease.subnet_mask, None);
    assert_eq!(lease.lease_time, None);
    assert_eq!(lease.server_id, Some(SERVER));
}

#[test]
fn malformed_packets_are_rejected() {
    assert_eq!(
        DhcpMessage::parse(&[0u8; DHCP_MIN_MESSAGE_LEN - 1]).err(),
        Some(KernelError::InvalidArgument)
    );

    let mut bad_cookie = offer().encode().unwrap();
    bad_cookie[DHCP_HEADER_LEN] ^= 0xff;
    assert_eq!(
        DhcpMessage::parse(&bad_cookie).err(),
        Some(KernelError::Corrupted)
    );

    let mut bad_op = offer().encode().unwrap();
    bad_op[0] = 9;
    assert_eq!(
        DhcpMessage::parse(&bad_op).err(),
        Some(KernelError::Corrupted)
    );

    let mut bad_hlen = offer().encode().unwrap();
    bad_hlen[2] = 17;
    assert_eq!(
        DhcpMessage::parse(&bad_hlen).err(),
        Some(KernelError::Corrupted)
    );

    // Option 53 announces one byte but the buffer ends after the code/len.
    assert_eq!(
        DhcpMessage::parse(&option_bytes(&[53, 1])).err(),
        Some(KernelError::Corrupted)
    );
    // Option length runs past the end of the options buffer.
    assert_eq!(
        DhcpMessage::parse(&option_bytes(&[1, 8, 255, 255])).err(),
        Some(KernelError::Corrupted)
    );
    // Known options with invalid length.
    assert_eq!(
        DhcpMessage::parse(&option_bytes(&[53, 2, 1, 2])).err(),
        Some(KernelError::Corrupted)
    );
    assert_eq!(
        DhcpMessage::parse(&option_bytes(&[1, 3, 255, 255, 0])).err(),
        Some(KernelError::Corrupted)
    );
    assert_eq!(
        DhcpMessage::parse(&option_bytes(&[3, 5, 192, 168, 1, 1, 0])).err(),
        Some(KernelError::Corrupted)
    );
    assert_eq!(
        DhcpMessage::parse(&option_bytes(&[51, 3, 0, 0, 60])).err(),
        Some(KernelError::Corrupted)
    );
}

#[test]
fn option_parser_handles_padding_end_and_bounds() {
    let options = DhcpOptions::parse(&[0, 0, 53, 1, 2, 255, 9, 9, 9]).unwrap();
    assert_eq!(options.message_type, Some(DhcpMessageType::Offer));

    let unknown = DhcpOptions::parse(&[200, 3, 1, 2, 3, 255]).unwrap();
    assert_eq!(unknown, DhcpOptions::default());

    let no_end = DhcpOptions::parse(&[54, 4, 192, 168, 1, 1]).unwrap();
    assert_eq!(no_end.server_id, Some(SERVER));

    let multi = DhcpOptions::parse(&[
        3, 8, 10, 0, 0, 1, 10, 0, 0, 2, 6, 8, 1, 1, 1, 1, 8, 8, 8, 8, 255,
    ])
    .unwrap();
    assert_eq!(multi.router, Some(Ipv4Addr::new(10, 0, 0, 1)));
    assert_eq!(multi.dns, Some(Ipv4Addr::new(1, 1, 1, 1)));
}

#[test]
fn client_ignores_packets_that_do_not_fit_the_current_state() {
    let mut client = DhcpClient::new(CLIENT_MAC);
    assert_eq!(
        client.on_packet(&offer().encode().unwrap()).unwrap(),
        DhcpEvent::Ignored
    );

    client.start(XID).unwrap();
    assert_eq!(
        client.on_packet(&ack(OFFERED).encode().unwrap()).unwrap(),
        DhcpEvent::Ignored
    );
    assert_eq!(client.state(), DhcpClientState::Selecting);

    client.on_packet(&offer().encode().unwrap()).unwrap();
    assert_eq!(
        client.on_packet(&offer().encode().unwrap()).unwrap(),
        DhcpEvent::Ignored
    );
    assert_eq!(client.state(), DhcpClientState::Requesting);

    client.on_packet(&ack(OFFERED).encode().unwrap()).unwrap();
    assert_eq!(client.state(), DhcpClientState::Bound);
    let lease = client.lease();
    assert_eq!(
        client.on_packet(&offer().encode().unwrap()).unwrap(),
        DhcpEvent::Ignored
    );
    assert_eq!(
        client
            .on_packet(&ack(Ipv4Addr::new(192, 168, 1, 99)).encode().unwrap())
            .unwrap(),
        DhcpEvent::Ignored
    );
    assert_eq!(client.lease(), lease);
    assert_eq!(client.state(), DhcpClientState::Bound);
}

#[test]
fn unknown_message_type_and_short_write_buffer() {
    let parsed = DhcpOptions::parse(&[53, 1, 99, 255]).unwrap();
    assert_eq!(parsed.message_type, None);

    let message = offer();
    let encoded = message.encode().unwrap();
    assert_eq!(encoded.len(), 300);
    let mut too_small = vec![0u8; DHCP_MIN_MESSAGE_LEN - 1];
    assert_eq!(
        message.write_to(&mut too_small).err(),
        Some(KernelError::InvalidArgument)
    );
}

fn bound_client() -> DhcpClient {
    let mut client = DhcpClient::new(CLIENT_MAC);
    client.start(XID).unwrap();
    client.on_packet(&offer().encode().unwrap()).unwrap();
    client.request().unwrap();
    let ack_message = ack(OFFERED);
    client.on_packet(&ack_message.encode().unwrap()).unwrap();
    assert_eq!(client.state(), DhcpClientState::Bound);
    client
}

#[test]
fn renew_builds_unicast_request_with_ciaddr_and_updates_lease() {
    let mut client = bound_client();
    let payload = client.renew(XID + 1).unwrap();
    assert_eq!(client.state(), DhcpClientState::Renewing);
    let parsed = DhcpMessage::parse(&payload).unwrap();
    assert_eq!(parsed.header.op, DHCP_BOOTREQUEST);
    assert_eq!(parsed.header.xid, XID + 1);
    assert_eq!(parsed.header.ciaddr, OFFERED);
    assert_eq!(parsed.header.flags & DHCP_FLAG_BROADCAST, 0);
    assert_eq!(parsed.options.message_type, Some(DhcpMessageType::Request));
    assert_eq!(parsed.options.requested_ip, None);
    assert_eq!(parsed.options.server_id, None);

    let mut renewed = ack(OFFERED);
    renewed.header.xid = XID + 1;
    renewed.header.ciaddr = OFFERED;
    renewed.header.yiaddr = OFFERED;
    renewed.options.dns = Some(Ipv4Addr::new(192, 168, 1, 54));
    renewed.options.lease_time = Some(7200);
    assert_eq!(
        client.on_packet(&renewed.encode().unwrap()).unwrap(),
        DhcpEvent::Ack
    );
    assert_eq!(client.state(), DhcpClientState::Bound);
    let lease = client.lease().unwrap();
    assert_eq!(lease.ip, OFFERED);
    assert_eq!(lease.dns, Some(Ipv4Addr::new(192, 168, 1, 54)));
    assert_eq!(lease.lease_time, Some(7200));
}

#[test]
fn rebind_broadcasts_and_accepts_ack_from_another_server() {
    let mut client = bound_client();
    client.renew(XID + 2).unwrap();
    let payload = client.rebind(XID + 3).unwrap();
    assert_eq!(client.state(), DhcpClientState::Rebinding);
    let parsed = DhcpMessage::parse(&payload).unwrap();
    assert_eq!(parsed.header.ciaddr, OFFERED);
    assert_ne!(parsed.header.flags & DHCP_FLAG_BROADCAST, 0);
    assert_eq!(parsed.header.xid, XID + 3);

    let other_server = Ipv4Addr::new(192, 168, 1, 2);
    let mut renewed = ack(OFFERED);
    renewed.header.xid = XID + 3;
    renewed.options.server_id = Some(other_server);
    assert_eq!(
        client.on_packet(&renewed.encode().unwrap()).unwrap(),
        DhcpEvent::Ack
    );
    assert_eq!(client.state(), DhcpClientState::Bound);
    assert_eq!(client.lease().unwrap().server_id, Some(other_server));
}

#[test]
fn nak_during_renewal_resets_to_init() {
    let mut client = bound_client();
    client.renew(XID + 4).unwrap();
    let mut refused = nak(SERVER);
    refused.header.xid = XID + 4;
    assert_eq!(
        client.on_packet(&refused.encode().unwrap()).unwrap(),
        DhcpEvent::Nak
    );
    assert_eq!(client.state(), DhcpClientState::Init);
    assert_eq!(client.lease(), None);
}

#[test]
fn timers_use_explicit_t1_t2_or_lease_fractions() {
    let client = bound_client();
    let timers = client.timers().unwrap();
    assert_eq!(timers.lease_secs, 7200);
    assert_eq!(timers.t1_secs, 3600);
    assert_eq!(timers.t2_secs, 6300);

    let mut explicit = client;
    let mut renewed = ack(OFFERED);
    renewed.options.t1 = Some(100);
    renewed.options.t2 = Some(200);
    renewed.options.lease_time = Some(400);
    // Must be in Bound/Requesting state to consume a renewal ACK.
    explicit.renew(XID + 5).unwrap();
    renewed.header.xid = XID + 5;
    assert_eq!(
        explicit.on_packet(&renewed.encode().unwrap()).unwrap(),
        DhcpEvent::Ack
    );
    let timers = explicit.timers().unwrap();
    assert_eq!(timers.t1_secs, 100);
    assert_eq!(timers.t2_secs, 200);
    assert_eq!(timers.lease_secs, 400);
}

#[test]
fn option_58_and_59_roundtrip() {
    let options = DhcpOptions {
        t1: Some(30),
        t2: Some(60),
        ..DhcpOptions::default()
    };
    let message = DhcpMessage {
        header: reply_header(XID, OFFERED),
        options,
    };
    let parsed = DhcpMessage::parse(&message.encode().unwrap()).unwrap();
    assert_eq!(parsed.options.t1, Some(30));
    assert_eq!(parsed.options.t2, Some(60));
}
