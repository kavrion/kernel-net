//! ICMPv4 echo message parsing, construction and checksum helpers.
//!
//! The stack uses this module for echo requests/replies and the ping sockets
//! (`SOCK_DGRAM`/`SOCK_RAW` with `IPPROTO_ICMP`). It only models the 8-byte
//! echo header; error messages and other ICMP types are parsed generically
//! and otherwise ignored.

use alloc::vec;
use alloc::vec::Vec;

use kernel_core::{KernelError, KernelResult};

use crate::checksum;

/// ICMP echo reply type.
pub const ICMP_ECHO_REPLY: u8 = 0;
/// ICMP echo request type.
pub const ICMP_ECHO_REQUEST: u8 = 8;
/// Length of the fixed ICMP header (type, code, checksum, id and sequence).
pub const ICMP_HEADER_LEN: usize = 8;

/// Decoded ICMP echo header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IcmpHeader {
    /// ICMP type (`8` request, `0` reply).
    pub kind: u8,
    /// ICMP code (zero for echo messages).
    pub code: u8,
    /// Header checksum in host byte order.
    pub checksum: u16,
    /// Echo identifier in host byte order.
    pub id: u16,
    /// Echo sequence number in host byte order.
    pub seq: u16,
}

impl IcmpHeader {
    /// Serialized header length.
    pub const LEN: usize = ICMP_HEADER_LEN;

    /// Build a header with a zero checksum.
    pub const fn new(kind: u8, code: u8, id: u16, seq: u16) -> Self {
        Self {
            kind,
            code,
            checksum: 0,
            id,
            seq,
        }
    }

    /// Parse the fixed header and return the remaining payload.
    pub fn parse(buf: &[u8]) -> KernelResult<(Self, &[u8])> {
        if buf.len() < ICMP_HEADER_LEN {
            return Err(KernelError::InvalidArgument);
        }
        let header = Self {
            kind: buf[0],
            code: buf[1],
            checksum: u16::from_be_bytes([buf[2], buf[3]]),
            id: u16::from_be_bytes([buf[4], buf[5]]),
            seq: u16::from_be_bytes([buf[6], buf[7]]),
        };
        Ok((header, &buf[ICMP_HEADER_LEN..]))
    }

    /// Serialize the header in network byte order.
    pub fn write_to(&self, buf: &mut [u8]) -> KernelResult<()> {
        if buf.len() < ICMP_HEADER_LEN {
            return Err(KernelError::InvalidArgument);
        }
        buf[0] = self.kind;
        buf[1] = self.code;
        buf[2..4].copy_from_slice(&self.checksum.to_be_bytes());
        buf[4..6].copy_from_slice(&self.id.to_be_bytes());
        buf[6..8].copy_from_slice(&self.seq.to_be_bytes());
        Ok(())
    }

    /// Whether this is an echo request with code zero.
    pub const fn is_echo_request(&self) -> bool {
        self.kind == ICMP_ECHO_REQUEST && self.code == 0
    }

    /// Whether this is an echo reply with code zero.
    pub const fn is_echo_reply(&self) -> bool {
        self.kind == ICMP_ECHO_REPLY && self.code == 0
    }
}

/// Build a complete ICMP echo message (header plus payload) with checksum.
pub fn build_echo(kind: u8, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut message = vec![0u8; ICMP_HEADER_LEN + payload.len()];
    let header = IcmpHeader::new(kind, 0, id, seq);
    let _ = header.write_to(&mut message);
    message[ICMP_HEADER_LEN..].copy_from_slice(payload);
    let csum = checksum::internet_checksum(&message);
    message[2..4].copy_from_slice(&csum.to_be_bytes());
    message
}

/// Recompute and store the checksum of an ICMP message in place.
pub fn refresh_checksum(message: &mut [u8]) -> KernelResult<()> {
    if message.len() < ICMP_HEADER_LEN {
        return Err(KernelError::InvalidArgument);
    }
    message[2..4].fill(0);
    let csum = checksum::internet_checksum(message);
    message[2..4].copy_from_slice(&csum.to_be_bytes());
    Ok(())
}

/// Prepare a userspace ping-socket message: replace the echo identifier with
/// the kernel-assigned socket id and recompute the checksum.
///
/// Mirrors Linux `ping_v4_sendmsg`, which always overwrites the identifier so
/// userspace cannot spoof another ping socket's id.
pub fn prepare_ping_message(message: &mut [u8], id: u16) -> KernelResult<()> {
    if message.len() < ICMP_HEADER_LEN {
        return Err(KernelError::InvalidArgument);
    }
    message[4..6].copy_from_slice(&id.to_be_bytes());
    refresh_checksum(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_header_roundtrip_and_checksum() {
        let message = build_echo(ICMP_ECHO_REQUEST, 0x1234, 7, b"ping");
        assert_eq!(message.len(), ICMP_HEADER_LEN + 4);
        assert!(checksum::verify_checksum(&message));
        let (header, payload) = IcmpHeader::parse(&message).unwrap();
        assert_eq!(header.kind, ICMP_ECHO_REQUEST);
        assert_eq!(header.code, 0);
        assert_eq!(header.id, 0x1234);
        assert_eq!(header.seq, 7);
        assert!(header.is_echo_request());
        assert!(!header.is_echo_reply());
        assert_eq!(payload, b"ping");
    }

    #[test]
    fn parse_rejects_short_messages() {
        assert_eq!(
            IcmpHeader::parse(&[8, 0, 0, 0, 0, 0, 0]).unwrap_err(),
            KernelError::InvalidArgument
        );
        let mut buf = [0u8; 8];
        let header = IcmpHeader::new(0, 0, 1, 2);
        header.write_to(&mut buf).unwrap();
        assert_eq!(buf, [0, 0, 0, 0, 0, 1, 0, 2]);
        assert_eq!(
            header.write_to(&mut buf[..7]).unwrap_err(),
            KernelError::InvalidArgument
        );
    }

    #[test]
    fn prepare_ping_message_rewrites_id_and_checksum() {
        let mut message = build_echo(ICMP_ECHO_REQUEST, 0xffff, 9, b"hello");
        let original = message.clone();
        prepare_ping_message(&mut message, 0x4242).unwrap();
        assert!(checksum::verify_checksum(&message));
        assert_eq!(&message[4..6], &0x4242u16.to_be_bytes());
        assert_eq!(&message[6..8], &original[6..8]);
        assert_eq!(&message[8..], b"hello");
        assert!(message[2..4] != original[2..4]);
        assert_eq!(
            prepare_ping_message(&mut message[..4], 1).unwrap_err(),
            KernelError::InvalidArgument
        );
    }

    #[test]
    fn refresh_checksum_fixes_corruption() {
        let mut message = build_echo(ICMP_ECHO_REPLY, 1, 1, b"x");
        message[2] ^= 0x55;
        assert!(!checksum::verify_checksum(&message));
        refresh_checksum(&mut message).unwrap();
        assert!(checksum::verify_checksum(&message));
    }
}
