//! Host tests for the minimal `NETLINK_GENERIC` controller.

use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::structs::Ucred;

use crate::netlink::{
    CTRL_CMD_GETFAMILY, GENL_HDRLEN, GENL_ID_CTRL, NLMSG_DONE, NLMSG_ERROR, NetlinkProtocol,
    NetlinkSocket, NetlinkSocketType, NlMsgFlags, TEST_LOCK, align,
};

use super::route::tests::{parse_message, push_test_attr};

fn generic_socket() -> NetlinkSocket {
    NetlinkSocket::new(NetlinkProtocol::Generic, NetlinkSocketType::Raw)
}

fn generic_request(msg_type: u16, flags: NlMsgFlags, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let total = 16 + body.len();
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&msg_type.to_le_bytes());
    out.extend_from_slice(&flags.bits().to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(body);
    let aligned = align(total);
    if aligned > total {
        out.resize(aligned, 0);
    }
    out
}

fn drain(socket: &NetlinkSocket) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = [0u8; 512];
    while let Ok(received) = socket.recv_message(&mut buffer) {
        let datagram = &buffer[..received.len];
        let mut offset = 0usize;
        while offset < datagram.len() {
            let message = parse_message(&datagram[offset..]);
            let length = message.header.len as usize;
            out.push(datagram[offset..offset + length].to_vec());
            offset += align(length);
        }
    }
    out
}

#[test]
fn generic_socket_binds_and_answers_controller_dump() {
    let _guard = TEST_LOCK.lock().unwrap();
    let socket = generic_socket();
    socket.bind(0, 0).unwrap();
    let (pid, _) = socket.local_addr().unwrap();
    assert_ne!(pid, 0);
    socket.set_membership(16, true).unwrap();
    assert_eq!(socket.groups_mask(), 1 << 15);

    let mut body = alloc::vec![0u8; GENL_HDRLEN];
    body[0] = CTRL_CMD_GETFAMILY;
    body[1] = 1;
    let dump = generic_request(
        GENL_ID_CTRL,
        NlMsgFlags::REQUEST | NlMsgFlags::DUMP,
        7,
        &body,
    );
    assert_eq!(
        socket.send_message(0, 0, &dump, Ucred::default()),
        Ok(dump.len())
    );
    let messages = drain(&socket);
    assert_eq!(messages.len(), 1);
    let done = parse_message(&messages[0]);
    assert_eq!(done.header.msg_type, NLMSG_DONE);
    assert_eq!(done.header.seq, 7);

    let mut lookup_body = alloc::vec![0u8; GENL_HDRLEN];
    lookup_body[0] = CTRL_CMD_GETFAMILY;
    lookup_body[1] = 1;
    push_test_attr(
        &mut lookup_body,
        crate::netlink::CTRL_ATTR_FAMILY_NAME,
        b"nl80211\0",
    );
    let lookup = generic_request(
        GENL_ID_CTRL,
        NlMsgFlags::REQUEST | NlMsgFlags::ACK,
        8,
        &lookup_body,
    );
    assert_eq!(
        socket.send_message(0, 0, &lookup, Ucred::default()),
        Ok(lookup.len())
    );
    let messages = drain(&socket);
    assert_eq!(messages.len(), 1);
    let error = parse_message(&messages[0]);
    assert_eq!(error.header.msg_type, NLMSG_ERROR);
    let code = i32::from_le_bytes([
        error.payload[0],
        error.payload[1],
        error.payload[2],
        error.payload[3],
    ]);
    assert_eq!(code, -Errno::ENOENT.as_i32());
}

#[test]
fn generic_unknown_request_is_eopnotsupp() {
    let _guard = TEST_LOCK.lock().unwrap();
    let socket = generic_socket();
    socket.bind(0, 0).unwrap();
    let bytes = generic_request(0x42, NlMsgFlags::REQUEST | NlMsgFlags::ACK, 9, &[]);
    assert_eq!(
        socket.send_message(0, 0, &bytes, Ucred::default()),
        Ok(bytes.len())
    );
    let messages = drain(&socket);
    assert_eq!(messages.len(), 1);
    let error = parse_message(&messages[0]);
    assert_eq!(error.header.msg_type, NLMSG_ERROR);
    let code = i32::from_le_bytes([
        error.payload[0],
        error.payload[1],
        error.payload[2],
        error.payload[3],
    ]);
    assert_eq!(code, -Errno::EOPNOTSUPP.as_i32());
}
