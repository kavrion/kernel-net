//! UDP datagram header.

use kernel_core::{KernelError, KernelResult};

pub const UDP_HEADER_LEN: usize = 8;

/// UDP header.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub len: u16,
    pub checksum: u16,
}

impl UdpHeader {
    pub const LEN: usize = UDP_HEADER_LEN;

    pub fn new(src_port: u16, dst_port: u16, payload_len: usize) -> KernelResult<Self> {
        let total = UDP_HEADER_LEN
            .checked_add(payload_len)
            .filter(|len| *len <= u16::MAX as usize)
            .ok_or(KernelError::InvalidArgument)?;
        Ok(Self {
            src_port,
            dst_port,
            len: total as u16,
            checksum: 0,
        })
    }

    /// Parse a datagram, validating both the header and length fields.
    pub fn parse(buf: &[u8]) -> KernelResult<(Self, &[u8])> {
        if buf.len() < UDP_HEADER_LEN {
            return Err(KernelError::InvalidArgument);
        }
        let header = Self {
            src_port: u16::from_be_bytes([buf[0], buf[1]]),
            dst_port: u16::from_be_bytes([buf[2], buf[3]]),
            len: u16::from_be_bytes([buf[4], buf[5]]),
            checksum: u16::from_be_bytes([buf[6], buf[7]]),
        };
        let total = usize::from(header.len);
        if total < UDP_HEADER_LEN || total > buf.len() {
            return Err(KernelError::InvalidArgument);
        }
        Ok((header, &buf[UDP_HEADER_LEN..total]))
    }

    pub fn write_to(&self, buf: &mut [u8]) -> KernelResult<()> {
        if buf.len() < UDP_HEADER_LEN {
            return Err(KernelError::InvalidArgument);
        }
        buf[0..2].copy_from_slice(&self.src_port.to_be_bytes());
        buf[2..4].copy_from_slice(&self.dst_port.to_be_bytes());
        buf[4..6].copy_from_slice(&self.len.to_be_bytes());
        buf[6..8].copy_from_slice(&self.checksum.to_be_bytes());
        Ok(())
    }

    pub fn payload_len(&self) -> usize {
        usize::from(self.len).saturating_sub(UDP_HEADER_LEN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_write_roundtrip() {
        let header = UdpHeader::new(5353, 53, 4).unwrap();
        let mut buf = [0u8; UDP_HEADER_LEN + 4];
        header.write_to(&mut buf).unwrap();
        buf[UDP_HEADER_LEN..].copy_from_slice(b"ping");

        let (parsed, payload) = UdpHeader::parse(&buf).unwrap();
        assert_eq!(parsed, header);
        assert_eq!(payload, b"ping");
        assert_eq!(parsed.payload_len(), 4);
    }

    #[test]
    fn rejects_invalid_lengths() {
        let header = UdpHeader::new(1, 2, 4).unwrap();
        let mut buf = [0u8; UDP_HEADER_LEN + 4];
        header.write_to(&mut buf).unwrap();

        assert_eq!(
            UdpHeader::parse(&buf[..7]).err().unwrap(),
            KernelError::InvalidArgument
        );

        let mut short = buf;
        short[4..6].copy_from_slice(&4u16.to_be_bytes());
        assert_eq!(
            UdpHeader::parse(&short).err().unwrap(),
            KernelError::InvalidArgument
        );

        let mut oversized = buf;
        oversized[4..6].copy_from_slice(&100u16.to_be_bytes());
        assert_eq!(
            UdpHeader::parse(&oversized).err().unwrap(),
            KernelError::InvalidArgument
        );

        assert_eq!(
            UdpHeader::new(1, 2, usize::from(u16::MAX)).err().unwrap(),
            KernelError::InvalidArgument
        );
    }

    #[test]
    fn abi_layout() {
        assert_eq!(core::mem::size_of::<UdpHeader>(), UDP_HEADER_LEN);
        assert_eq!(core::mem::offset_of!(UdpHeader, len), 4);
        assert_eq!(core::mem::offset_of!(UdpHeader, checksum), 6);
    }
}
