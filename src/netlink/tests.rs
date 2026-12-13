//! Host tests for the netlink wire helpers, socket queue and multicast.

use alloc::vec;
use std::sync::Mutex;

use super::*;

/// Serializes the tests that touch the global subscriber registry.
static REGISTRY_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn message_roundtrip() {
    let flags = NlMsgFlags::REQUEST | NlMsgFlags::ACK;
    let mut header = NlMsgHeader::new(RTM_NEWLINK, flags, 7, 1);
    header.len = 20;

    let mut buf = [0u8; 20];
    header.write_to(&mut buf).unwrap();
    buf[16..].copy_from_slice(b"abcd");

    let message = NetlinkMessage::parse(&buf).unwrap();
    assert_eq!(message.header, header);
    assert_eq!(message.payload, b"abcd");
    assert!(NlMsgFlags(message.header.flags).contains(NlMsgFlags::ACK));
}

#[test]
fn rejects_bad_lengths() {
    assert_eq!(
        NetlinkMessage::parse(&[0u8; 15]).err().unwrap(),
        KernelError::InvalidArgument
    );

    let mut buf = [0u8; NLMSG_HDRLEN];
    buf[0..4].copy_from_slice(&12u32.to_le_bytes());
    assert_eq!(
        NetlinkMessage::parse(&buf).err().unwrap(),
        KernelError::InvalidArgument
    );

    buf[0..4].copy_from_slice(&64u32.to_le_bytes());
    assert_eq!(
        NetlinkMessage::parse(&buf).err().unwrap(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        NlMsgHeader::new(1, NlMsgFlags::empty(), 0, 0)
            .write_to(&mut [0u8; 8])
            .err()
            .unwrap(),
        KernelError::InvalidArgument
    );
}

#[test]
fn alignment_rules() {
    assert_eq!(align(0), 0);
    assert_eq!(align(1), 4);
    assert_eq!(align(4), 4);
    assert_eq!(align(5), 8);
    assert_eq!(align(16), 16);
}

#[test]
fn attribute_parsing() {
    let mut buf = [0u8; 8];
    buf[0..2].copy_from_slice(&8u16.to_le_bytes());
    buf[2..4].copy_from_slice(&3u16.to_le_bytes());
    buf[4..8].copy_from_slice(b"data");

    let (header, payload) = NlAttrHeader::parse(&buf).unwrap();
    assert_eq!(header.attr_type, 3);
    assert_eq!(payload, b"data");
    assert_eq!(header.aligned_len(), 8);

    buf[0..2].copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(
        NlAttrHeader::parse(&buf).err().unwrap(),
        KernelError::InvalidArgument
    );
}

#[test]
fn abi_layout() {
    assert_eq!(core::mem::size_of::<NlMsgHeader>(), NLMSG_HDRLEN);
    assert_eq!(core::mem::offset_of!(NlMsgHeader, seq), 8);
    assert_eq!(core::mem::size_of::<NlAttrHeader>(), NLA_HDRLEN);
}

#[test]
fn sockaddr_nl_roundtrip_and_pad() {
    let bytes = encode_sockaddr_nl(4321, 0x3);
    assert_eq!(bytes.len(), SOCKADDR_NL_LEN);
    assert_eq!(u16::from_ne_bytes([bytes[0], bytes[1]]), AF_NETLINK);
    assert_eq!(&bytes[2..4], &[0u8; 2]);
    assert_eq!(decode_sockaddr_nl(&bytes), Ok((4321, 0x3)));
}

#[test]
fn sockaddr_nl_rejects_short_and_foreign_families() {
    assert_eq!(
        decode_sockaddr_nl(&[0u8; SOCKADDR_NL_LEN - 1])
            .err()
            .unwrap(),
        KernelError::InvalidArgument
    );
    let mut bytes = encode_sockaddr_nl(1, 0);
    bytes[0..2].copy_from_slice(&AF_NETLINK.wrapping_add(1).to_ne_bytes());
    assert_eq!(
        decode_sockaddr_nl(&bytes).err().unwrap(),
        KernelError::InvalidArgument
    );
}

#[test]
fn protocol_and_socket_type_values() {
    assert_eq!(NetlinkProtocol::from_raw(0), Some(NetlinkProtocol::Route));
    assert_eq!(
        NetlinkProtocol::from_raw(15),
        Some(NetlinkProtocol::KobjectUevent)
    );
    assert_eq!(NetlinkProtocol::from_raw(1), None);
    assert_eq!(NetlinkProtocol::Route.raw(), 0);
    assert_eq!(NetlinkProtocol::KobjectUevent.raw(), 15);
    assert_eq!(NetlinkSocketType::Raw.raw(), 3);
    assert_eq!(NetlinkSocketType::Datagram.raw(), 2);
}

#[test]
fn bind_stores_pid_and_groups() {
    let socket = NetlinkSocket::new(NetlinkProtocol::Route, NetlinkSocketType::Raw);
    assert_eq!(socket.local_addr(), None);
    socket.bind(42, 0x5).unwrap();
    assert_eq!(socket.local_addr(), Some((42, 0x5)));
    socket.bind(42, 0).unwrap();
    assert_eq!(socket.local_addr(), Some((42, 0)));
    socket.bind(0, 0x1).unwrap();
    assert_eq!(socket.local_addr(), Some((42, 0x1)));
    assert_eq!(
        socket.bind(43, 0).err().unwrap(),
        KernelError::InvalidArgument
    );
}

#[test]
fn bind_zero_assigns_unique_nonzero_port_ids() {
    let first = NetlinkSocket::new(NetlinkProtocol::Route, NetlinkSocketType::Raw);
    let second = NetlinkSocket::new(NetlinkProtocol::Route, NetlinkSocketType::Raw);
    first.bind(0, 0).unwrap();
    second.bind(0, 0).unwrap();
    let first_pid = first.local_addr().unwrap().0;
    let second_pid = second.local_addr().unwrap().0;
    assert_ne!(first_pid, 0);
    assert_ne!(second_pid, 0);
    assert_ne!(first_pid, second_pid);
}

#[test]
fn kobject_bind_only_accepts_the_kernel_group() {
    let socket = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
    assert_eq!(
        socket.bind(0, 0x2).err().unwrap(),
        KernelError::InvalidArgument
    );
    assert_eq!(
        socket.bind(0, u32::MAX).err().unwrap(),
        KernelError::InvalidArgument
    );
    assert_eq!(socket.local_addr(), None);
    socket.bind(0, KOBJECT_UEVENT_KERNEL_GROUP).unwrap();
    assert_eq!(socket.local_addr().unwrap().1, 1);
    socket.bind(0, 0).unwrap();
    assert_eq!(socket.local_addr().unwrap().1, 0);
}

#[test]
fn send_discards_unicast_and_denies_groups() {
    let socket = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
    assert_eq!(socket.send_to(0, 0), Ok(()));
    assert_eq!(socket.send_to(1234, 0), Ok(()));
    assert_eq!(
        socket.send_to(0, 1).err().unwrap(),
        KernelError::Abi(Errno::EPERM)
    );
}

#[test]
fn empty_queue_is_would_block_and_tracks_nonblock() {
    let socket = NetlinkSocket::new(NetlinkProtocol::Route, NetlinkSocketType::Datagram);
    assert!(!socket.push_event(b"add@/x\0ACTION=add\0".to_vec()));
    assert_eq!(
        socket.recv(&mut [0u8; 8]).err().unwrap(),
        KernelError::WouldBlock
    );
    assert!(!socket.readable());
    assert!(socket.writable());
    assert!(!socket.nonblock());
    socket.set_nonblock(true);
    assert!(socket.nonblock());
    socket.set_nonblock(false);
    assert!(!socket.nonblock());
}

#[test]
fn queue_push_recv_and_eagain() {
    let socket = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
    let event = b"add@/devices/a\0ACTION=add\0";
    assert!(socket.push_event(event.to_vec()));
    assert!(socket.readable());
    assert_eq!(socket.queued_messages(), 1);

    let mut buf = [0u8; 64];
    let read = socket.recv(&mut buf).unwrap();
    assert_eq!(&buf[..read], event);
    assert_eq!(read, event.len());
    assert!(!socket.readable());
    assert_eq!(
        socket.recv(&mut buf).err().unwrap(),
        KernelError::WouldBlock
    );
}

#[test]
fn queue_truncates_datagrams() {
    let socket = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
    assert!(socket.push_event(b"hello".to_vec()));
    let mut buf = [0u8; 3];
    assert_eq!(socket.recv(&mut buf).unwrap(), 3);
    assert_eq!(&buf, b"hel");
    assert!(!socket.readable());
    assert_eq!(
        socket.recv(&mut buf).err().unwrap(),
        KernelError::WouldBlock
    );
}

#[test]
fn queue_message_limit_counts_overflow() {
    let socket = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
    for _ in 0..MAX_QUEUED_MESSAGES {
        assert!(socket.push_event(b"e\0".to_vec()));
    }
    assert!(!socket.push_event(b"e\0".to_vec()));
    assert_eq!(socket.queued_messages(), MAX_QUEUED_MESSAGES);
    assert_eq!(socket.overflow_count(), 1);

    let mut buf = [0u8; 2];
    assert_eq!(socket.recv(&mut buf).unwrap(), 2);
    assert!(socket.push_event(b"e\0".to_vec()));
}

#[test]
fn queue_byte_limit_counts_overflow() {
    let socket = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
    let message = vec![0x5au8; MAX_QUEUED_BYTES / 2];
    assert!(socket.push_event(message.clone()));
    assert!(socket.push_event(message));
    assert!(!socket.push_event(vec![0x5au8; 1]));
    assert_eq!(socket.queued_messages(), 2);
    assert_eq!(socket.overflow_count(), 1);
}

#[test]
fn multicast_reaches_group_one_sockets_only() {
    let _guard = REGISTRY_TEST_LOCK.lock().unwrap();
    let first = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
    let second = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
    let unsubscribed = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
    let route = NetlinkSocket::new(NetlinkProtocol::Route, NetlinkSocketType::Raw);
    first.bind(0, KOBJECT_UEVENT_KERNEL_GROUP).unwrap();
    second.bind(0, KOBJECT_UEVENT_KERNEL_GROUP).unwrap();
    unsubscribed.bind(0, 0).unwrap();
    route.bind(0, 0x1).unwrap();

    let event = b"add@/devices/virtual/net/eth0\0ACTION=add\0";
    assert!(broadcast_uevent(event) >= 2);

    let mut buf = [0u8; 64];
    assert_eq!(first.recv(&mut buf).unwrap(), event.len());
    assert_eq!(&buf[..event.len()], event);
    assert_eq!(second.recv(&mut buf).unwrap(), event.len());
    assert_eq!(&buf[..event.len()], event);
    assert!(matches!(
        unsubscribed.recv(&mut buf),
        Err(KernelError::WouldBlock)
    ));
    assert!(matches!(route.recv(&mut buf), Err(KernelError::WouldBlock)));
}

#[test]
fn rebind_to_zero_unsubscribes() {
    let _guard = REGISTRY_TEST_LOCK.lock().unwrap();
    let socket = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
    socket.bind(0, KOBJECT_UEVENT_KERNEL_GROUP).unwrap();
    broadcast_uevent(b"add@/devices/x\0ACTION=add\0");
    let mut buf = [0u8; 64];
    assert!(socket.recv(&mut buf).is_ok());
    socket.bind(0, 0).unwrap();
    broadcast_uevent(b"add@/devices/y\0ACTION=add\0");
    assert!(!socket.readable());
}
