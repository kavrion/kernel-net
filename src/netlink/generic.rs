//! Minimal `NETLINK_GENERIC` controller handling.
//!
//! NetworkManager opens two `NETLINK_GENERIC` sockets unconditionally while
//! probing the platform. The kernel exposes no generic-netlink families, so
//! this handler only answers the controller family dump with an empty
//! `NLMSG_DONE` and returns honest errors for family lookups and unsupported
//! requests. The socket still supports bind/autobind, memberships and
//! user-to-user delivery through the shared netlink socket machinery.

use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use super::route::{parse_attrs, push_done, push_error_code};
use super::socket::NetlinkSocket;
use super::{
    CTRL_CMD_GETFAMILY, GENL_HDRLEN, GENL_ID_CTRL, NLMSG_NOOP, NetlinkMessage, NlMsgFlags, align,
};

/// Validate and dispatch all messages in one generic-netlink datagram.
pub(crate) fn handle_request(socket: &NetlinkSocket, payload: &[u8]) -> KernelResult<usize> {
    let replies = dispatch(payload)?;
    if replies.is_empty() {
        return Ok(payload.len());
    }
    if socket.queue_kernel_reply(replies) {
        Ok(payload.len())
    } else {
        Err(KernelError::WouldBlock)
    }
}

fn dispatch(payload: &[u8]) -> KernelResult<Vec<u8>> {
    if payload.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let mut replies = Vec::new();
    let mut offset = 0usize;
    while offset < payload.len() {
        let rest = &payload[offset..];
        let message = NetlinkMessage::parse(rest)?;
        let length = message.header.len as usize;
        let aligned = align(length);
        if aligned > rest.len() {
            return Err(KernelError::InvalidArgument);
        }
        process_message(&message, &mut replies);
        offset += aligned;
    }
    Ok(replies)
}

fn process_message(message: &NetlinkMessage<'_>, replies: &mut Vec<u8>) {
    if message.header.msg_type == NLMSG_NOOP {
        return;
    }
    let flags = NlMsgFlags(message.header.flags);
    if message.header.msg_type == GENL_ID_CTRL && flags.contains(NlMsgFlags::DUMP) {
        if let Err(error) = validate_ctrl_payload(message.payload) {
            push_error_code(replies, &message.header, -error.as_errno().as_i32());
            return;
        }
        push_done(replies, &message.header);
        return;
    }
    if flags.contains(NlMsgFlags::DUMP) {
        push_error_code(replies, &message.header, -Errno::EOPNOTSUPP.as_i32());
        return;
    }
    let error = if message.header.msg_type != GENL_ID_CTRL {
        Errno::EOPNOTSUPP
    } else {
        match validate_ctrl_payload(message.payload) {
            Err(KernelError::Abi(errno)) => errno,
            Err(_) => Errno::EINVAL,
            Ok(()) => {
                if message.payload.first().copied() == Some(CTRL_CMD_GETFAMILY) {
                    Errno::ENOENT
                } else {
                    Errno::EOPNOTSUPP
                }
            }
        }
    };
    push_error_code(replies, &message.header, -error.as_i32());
}

fn validate_ctrl_payload(payload: &[u8]) -> KernelResult<()> {
    if payload.len() < GENL_HDRLEN {
        return Err(KernelError::InvalidArgument);
    }
    let _attrs = parse_attrs(&payload[GENL_HDRLEN..])?;
    Ok(())
}
