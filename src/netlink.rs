//! netlink message header skeleton.
//!
//! Routing and uevent families are not registered yet; this module only
//! defines the wire header, alignment rules and length validation that every
//! future family will share.

use kernel_core::{KernelError, KernelResult};

/// netlink alignment granularity.
pub const NLMSG_ALIGNTO: usize = 4;
/// Fixed netlink message header length.
pub const NLMSG_HDRLEN: usize = 16;
/// netlink attribute alignment granularity.
pub const NLA_ALIGNTO: usize = 4;
/// Fixed netlink attribute header length.
pub const NLA_HDRLEN: usize = 4;

pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLMSG_OVERRUN: u16 = 4;
pub const NLMSG_MIN_TYPE: u16 = 16;
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;

/// Round `len` up to the netlink alignment.
pub fn align(len: usize) -> usize {
    (len + NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1)
}

/// `nlmsghdr` for the current ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NlMsgHeader {
    pub len: u32,
    pub msg_type: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
}

impl NlMsgHeader {
    pub const LEN: usize = NLMSG_HDRLEN;

    pub fn new(msg_type: u16, flags: NlMsgFlags, seq: u32, pid: u32) -> Self {
        Self {
            len: NLMSG_HDRLEN as u32,
            msg_type,
            flags: flags.bits(),
            seq,
            pid,
        }
    }

    pub fn write_to(&self, buf: &mut [u8]) -> KernelResult<()> {
        if buf.len() < NLMSG_HDRLEN {
            return Err(KernelError::InvalidArgument);
        }
        if self.len < NLMSG_HDRLEN as u32 {
            return Err(KernelError::InvalidArgument);
        }
        buf[0..4].copy_from_slice(&self.len.to_le_bytes());
        buf[4..6].copy_from_slice(&self.msg_type.to_le_bytes());
        buf[6..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..12].copy_from_slice(&self.seq.to_le_bytes());
        buf[12..16].copy_from_slice(&self.pid.to_le_bytes());
        Ok(())
    }
}

/// `nlmsg_flags`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NlMsgFlags(pub u16);

impl NlMsgFlags {
    pub const REQUEST: Self = Self(0x01);
    pub const MULTI: Self = Self(0x02);
    pub const ACK: Self = Self(0x04);
    pub const ECHO: Self = Self(0x08);
    pub const DUMP_INTR: Self = Self(0x10);
    pub const DUMP_FILTERED: Self = Self(0x20);
    pub const ROOT: Self = Self(0x100);
    pub const MATCH: Self = Self(0x200);

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn bits(self) -> u16 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl core::ops::BitOr for NlMsgFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

/// A validated netlink message view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetlinkMessage<'a> {
    pub header: NlMsgHeader,
    pub payload: &'a [u8],
}

impl<'a> NetlinkMessage<'a> {
    pub fn parse(buf: &'a [u8]) -> KernelResult<Self> {
        if buf.len() < NLMSG_HDRLEN {
            return Err(KernelError::InvalidArgument);
        }
        let header = NlMsgHeader {
            len: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            msg_type: u16::from_le_bytes([buf[4], buf[5]]),
            flags: u16::from_le_bytes([buf[6], buf[7]]),
            seq: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            pid: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
        };
        let total = header.len as usize;
        if total < NLMSG_HDRLEN || total > buf.len() {
            return Err(KernelError::InvalidArgument);
        }
        Ok(Self {
            header,
            payload: &buf[NLMSG_HDRLEN..total],
        })
    }
}

/// `nlattr` header.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NlAttrHeader {
    pub len: u16,
    pub attr_type: u16,
}

impl NlAttrHeader {
    pub const LEN: usize = NLA_HDRLEN;

    /// Parse an attribute header and its payload.
    pub fn parse(buf: &[u8]) -> KernelResult<(Self, &[u8])> {
        if buf.len() < NLA_HDRLEN {
            return Err(KernelError::InvalidArgument);
        }
        let header = Self {
            len: u16::from_le_bytes([buf[0], buf[1]]),
            attr_type: u16::from_le_bytes([buf[2], buf[3]]),
        };
        let total = usize::from(header.len);
        if total < NLA_HDRLEN || total > buf.len() {
            return Err(KernelError::InvalidArgument);
        }
        Ok((header, &buf[NLA_HDRLEN..total]))
    }

    /// Length of this attribute including alignment padding.
    pub fn aligned_len(&self) -> usize {
        align(usize::from(self.len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
