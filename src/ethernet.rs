//! Ethernet II framing.

use kernel_core::{KernelError, KernelResult};

use crate::addr::MacAddr;

/// Header length without FCS.
pub const ETH_HEADER_LEN: usize = 14;
/// Minimum frame length on the wire, excluding FCS.
pub const ETH_MIN_FRAME_LEN: usize = 60;
/// Maximum standard payload (MTU) for Ethernet.
pub const ETH_MAX_PAYLOAD: usize = 1500;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_VLAN: u16 = 0x8100;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;

/// Ethernet II header.
///
/// The wire layout is 14 bytes; `repr(C)` with 6-byte MAC newtypes and a
/// big-endian `u16` keeps the size and offsets identical.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EthernetHeader {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub ethertype: u16,
}

impl EthernetHeader {
    pub const LEN: usize = ETH_HEADER_LEN;

    pub const fn new(dst: MacAddr, src: MacAddr, ethertype: u16) -> Self {
        Self {
            dst,
            src,
            ethertype,
        }
    }

    /// Parse a frame, returning the header and the payload without padding.
    pub fn parse(frame: &[u8]) -> KernelResult<(Self, &[u8])> {
        if frame.len() < ETH_HEADER_LEN {
            return Err(KernelError::InvalidArgument);
        }
        let mut dst = [0u8; 6];
        dst.copy_from_slice(&frame[0..6]);
        let mut src = [0u8; 6];
        src.copy_from_slice(&frame[6..12]);
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        Ok((
            Self {
                dst: MacAddr::new(dst),
                src: MacAddr::new(src),
                ethertype,
            },
            &frame[ETH_HEADER_LEN..],
        ))
    }

    /// Write the 14-byte header into `buf`.
    pub fn write_to(&self, buf: &mut [u8]) -> KernelResult<()> {
        if buf.len() < ETH_HEADER_LEN {
            return Err(KernelError::InvalidArgument);
        }
        buf[0..6].copy_from_slice(&self.dst.octets());
        buf[6..12].copy_from_slice(&self.src.octets());
        buf[12..14].copy_from_slice(&self.ethertype.to_be_bytes());
        Ok(())
    }

    /// Build a complete header + payload frame, returning its length.
    ///
    /// Padding to [`ETH_MIN_FRAME_LEN`] is left to the driver.
    pub fn build(&self, payload: &[u8], out: &mut [u8]) -> KernelResult<usize> {
        let total = ETH_HEADER_LEN
            .checked_add(payload.len())
            .ok_or(KernelError::InvalidArgument)?;
        if out.len() < total {
            return Err(KernelError::InvalidArgument);
        }
        self.write_to(out)?;
        out[ETH_HEADER_LEN..total].copy_from_slice(payload);
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_build_roundtrip() {
        let header = EthernetHeader::new(
            MacAddr::parse("ff:ff:ff:ff:ff:ff").unwrap(),
            MacAddr::parse("02:00:5e:10:00:01").unwrap(),
            ETHERTYPE_IPV4,
        );
        let payload = [0x45, 0x00, 0x00, 0x14];
        let mut frame = [0u8; ETH_HEADER_LEN + 4];
        assert_eq!(header.build(&payload, &mut frame).unwrap(), 18);

        let (parsed, rest) = EthernetHeader::parse(&frame).unwrap();
        assert_eq!(parsed, header);
        assert_eq!(rest, &payload);
        assert_eq!(parsed.ethertype, ETHERTYPE_IPV4);
    }

    #[test]
    fn rejects_short_frames_and_buffers() {
        assert_eq!(
            EthernetHeader::parse(&[0u8; 13]).err().unwrap(),
            KernelError::InvalidArgument
        );
        let header = EthernetHeader::default();
        assert_eq!(
            header.write_to(&mut [0u8; 13]).err().unwrap(),
            KernelError::InvalidArgument
        );
        assert_eq!(
            header
                .build(&[0u8; 4], &mut [0u8; ETH_HEADER_LEN + 3])
                .err()
                .unwrap(),
            KernelError::InvalidArgument
        );
    }

    #[test]
    fn abi_layout() {
        assert_eq!(core::mem::size_of::<EthernetHeader>(), ETH_HEADER_LEN);
        assert_eq!(core::mem::offset_of!(EthernetHeader, ethertype), 12);
    }
}
