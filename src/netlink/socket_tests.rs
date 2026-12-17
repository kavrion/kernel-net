//! Host tests for netlink socket options and datagram peek semantics.

use kernel_abi::Errno;
use kernel_core::KernelError;

use crate::netlink::{
    NETLINK_BROADCAST_ERROR, NETLINK_CAP_ACK, NETLINK_EXT_ACK, NETLINK_GET_STRICT_CHK,
    NETLINK_LISTEN_ALL_NSID, NETLINK_NO_ENOBUFS, NETLINK_PKTINFO, NetlinkProtocol, NetlinkSocket,
    NetlinkSocketType, TEST_LOCK,
};

#[test]
fn netlink_boolean_options_roundtrip_and_reject_unknown() {
    let _guard = TEST_LOCK.lock().unwrap();
    let socket = NetlinkSocket::new(NetlinkProtocol::Route, NetlinkSocketType::Raw);
    for opt in [
        NETLINK_PKTINFO,
        NETLINK_BROADCAST_ERROR,
        NETLINK_NO_ENOBUFS,
        NETLINK_LISTEN_ALL_NSID,
        NETLINK_CAP_ACK,
        NETLINK_EXT_ACK,
        NETLINK_GET_STRICT_CHK,
    ] {
        assert!(!socket.option_flag(opt).unwrap());
        socket.set_option_flag(opt, true).unwrap();
        assert!(socket.option_flag(opt).unwrap());
        socket.set_option_flag(opt, false).unwrap();
        assert!(!socket.option_flag(opt).unwrap());
    }
    assert_eq!(
        socket.option_flag(99).err().unwrap(),
        KernelError::Abi(Errno::ENOPROTOOPT)
    );
    assert_eq!(
        socket.set_option_flag(99, true).err().unwrap(),
        KernelError::Abi(Errno::ENOPROTOOPT)
    );
}

#[test]
fn peek_reports_full_length_without_consuming() {
    let socket = NetlinkSocket::new(NetlinkProtocol::KobjectUevent, NetlinkSocketType::Raw);
    assert!(socket.push_event(b"hello".to_vec()));
    let mut small = [0u8; 2];
    let peeked = socket.peek_message(&mut small).unwrap();
    assert_eq!(peeked.len, 2);
    assert_eq!(peeked.datagram_len, 5);
    assert!(peeked.truncated);
    assert_eq!(&small, b"he");
    assert_eq!(socket.queued_messages(), 1);

    let mut full = [0u8; 8];
    let received = socket.recv_message(&mut full).unwrap();
    assert_eq!(received.len, 5);
    assert_eq!(received.datagram_len, 5);
    assert!(!received.truncated);
    assert_eq!(&full[..5], b"hello");
    assert!(!socket.readable());
}
