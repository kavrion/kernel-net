//! IPv4 header parsing and construction.

use kernel_core::{KernelError, KernelResult};

use crate::addr::Ipv4Addr;
use crate::checksum;

pub const IPV4_MIN_HEADER_LEN: usize = 20;
pub const IPV4_MAX_HEADER_LEN: usize = 60;
pub const IPV4_VERSION: u8 = 4;

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

const FLAG_MORE_FRAGMENTS: u16 = 0x2000;
const FRAGMENT_OFFSET_MASK: u16 = 0x1fff;

/// IPv4 header (fixed 20-byte part plus room for options).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ipv4Header {
    pub version_ihl: u8,
    pub tos: u8,
    pub total_len: u16,
    pub id: u16,
    pub frag_off: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

impl Ipv4Header {
    pub const LEN: usize = IPV4_MIN_HEADER_LEN;

    pub fn new(
        protocol: u8,
        ttl: u8,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        payload_len: usize,
    ) -> KernelResult<Self> {
        let total_len = IPV4_MIN_HEADER_LEN
            .checked_add(payload_len)
            .filter(|len| *len <= u16::MAX as usize)
            .ok_or(KernelError::InvalidArgument)?;
        Ok(Self {
            version_ihl: (IPV4_VERSION << 4) | 5,
            tos: 0,
            total_len: total_len as u16,
            id: 0,
            frag_off: 0,
            ttl,
            protocol,
            checksum: 0,
            src,
            dst,
        })
    }

    pub const fn version(&self) -> u8 {
        self.version_ihl >> 4
    }

    pub const fn ihl(&self) -> u8 {
        self.version_ihl & 0x0f
    }

    pub fn header_len(&self) -> usize {
        usize::from(self.ihl()) * 4
    }

    pub fn payload_len(&self) -> usize {
        usize::from(self.total_len).saturating_sub(self.header_len())
    }

    pub fn is_fragment(&self) -> bool {
        self.frag_off & (FLAG_MORE_FRAGMENTS | FRAGMENT_OFFSET_MASK) != 0
    }

    /// Parse a datagram, validating version, IHL and both length fields.
    ///
    /// The returned payload is limited to `total_len`; any trailing padding is
    /// ignored. Header checksums are checked separately by
    /// [`verify_header_checksum`] so hardware-offloaded captures still parse.
    pub fn parse(buf: &[u8]) -> KernelResult<(Self, &[u8])> {
        if buf.len() < IPV4_MIN_HEADER_LEN {
            return Err(KernelError::InvalidArgument);
        }
        let version_ihl = buf[0];
        if version_ihl >> 4 != IPV4_VERSION {
            return Err(KernelError::Corrupted);
        }
        let header_len = usize::from(version_ihl & 0x0f) * 4;
        if !(IPV4_MIN_HEADER_LEN..=IPV4_MAX_HEADER_LEN).contains(&header_len)
            || header_len > buf.len()
        {
            return Err(KernelError::Corrupted);
        }
        let total_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        if total_len < header_len || total_len > buf.len() {
            return Err(KernelError::InvalidArgument);
        }

        let header = Self {
            version_ihl,
            tos: buf[1],
            total_len: total_len as u16,
            id: u16::from_be_bytes([buf[4], buf[5]]),
            frag_off: u16::from_be_bytes([buf[6], buf[7]]),
            ttl: buf[8],
            protocol: buf[9],
            checksum: u16::from_be_bytes([buf[10], buf[11]]),
            src: Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]),
            dst: Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]),
        };
        Ok((header, &buf[header_len..total_len]))
    }

    /// Serialize the header. Option bytes (if `ihl > 5`) are zeroed.
    pub fn write_to(&self, buf: &mut [u8]) -> KernelResult<()> {
        let header_len = self.header_len();
        if !(IPV4_MIN_HEADER_LEN..=IPV4_MAX_HEADER_LEN).contains(&header_len) {
            return Err(KernelError::InvalidArgument);
        }
        if buf.len() < header_len {
            return Err(KernelError::InvalidArgument);
        }
        buf[..header_len].fill(0);
        buf[0] = self.version_ihl;
        buf[1] = self.tos;
        buf[2..4].copy_from_slice(&self.total_len.to_be_bytes());
        buf[4..6].copy_from_slice(&self.id.to_be_bytes());
        buf[6..8].copy_from_slice(&self.frag_off.to_be_bytes());
        buf[8] = self.ttl;
        buf[9] = self.protocol;
        buf[10..12].copy_from_slice(&self.checksum.to_be_bytes());
        buf[12..16].copy_from_slice(&self.src.octets());
        buf[16..20].copy_from_slice(&self.dst.octets());
        Ok(())
    }

    /// Compute the header checksum with the checksum field zeroed.
    pub fn compute_checksum(&self) -> KernelResult<u16> {
        let mut bytes = [0u8; IPV4_MAX_HEADER_LEN];
        let header_len = self.header_len();
        if !(IPV4_MIN_HEADER_LEN..=IPV4_MAX_HEADER_LEN).contains(&header_len) {
            return Err(KernelError::InvalidArgument);
        }
        self.write_to(&mut bytes[..header_len])?;
        bytes[10] = 0;
        bytes[11] = 0;
        Ok(checksum::internet_checksum(&bytes[..header_len]))
    }
}

/// Validate the header checksum of a raw IPv4 header.
pub fn verify_header_checksum(buf: &[u8]) -> bool {
    if buf.len() < IPV4_MIN_HEADER_LEN {
        return false;
    }
    let header_len = usize::from(buf[0] & 0x0f) * 4;
    if !(IPV4_MIN_HEADER_LEN..=IPV4_MAX_HEADER_LEN).contains(&header_len) || header_len > buf.len()
    {
        return false;
    }
    checksum::verify_checksum(&buf[..header_len])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(payload: &[u8]) -> (Ipv4Header, [u8; 64]) {
        let mut header = Ipv4Header::new(
            IPPROTO_UDP,
            64,
            Ipv4Addr::new(192, 168, 0, 1),
            Ipv4Addr::new(192, 168, 0, 199),
            payload.len(),
        )
        .unwrap();
        let mut buf = [0u8; 64];
        header.write_to(&mut buf).unwrap();
        header.checksum = header.compute_checksum().unwrap();
        header.write_to(&mut buf).unwrap();
        buf[IPV4_MIN_HEADER_LEN..IPV4_MIN_HEADER_LEN + payload.len()].copy_from_slice(payload);
        (header, buf)
    }

    #[test]
    fn parse_valid_header_and_payload() {
        let payload = [0xde, 0xad, 0xbe, 0xef];
        let (header, buf) = sample(&payload);
        let (parsed, rest) =
            Ipv4Header::parse(&buf[..IPV4_MIN_HEADER_LEN + payload.len()]).unwrap();
        assert_eq!(parsed, header);
        assert_eq!(rest, &payload);
        assert_eq!(parsed.version(), 4);
        assert_eq!(parsed.ihl(), 5);
        assert_eq!(parsed.header_len(), 20);
        assert_eq!(parsed.payload_len(), payload.len());
        assert!(!parsed.is_fragment());
        assert!(verify_header_checksum(&buf));
    }

    #[test]
    fn rejects_bad_version_and_ihl() {
        let mut buf = [0u8; 20];
        buf[0] = 0x65;
        assert_eq!(
            Ipv4Header::parse(&buf).err().unwrap(),
            KernelError::Corrupted
        );
        buf[0] = 0x44;
        assert_eq!(
            Ipv4Header::parse(&buf).err().unwrap(),
            KernelError::Corrupted
        );
    }

    #[test]
    fn rejects_bad_lengths() {
        let (header, buf) = sample(&[]);
        assert_eq!(
            Ipv4Header::parse(&buf[..19]).err().unwrap(),
            KernelError::InvalidArgument
        );

        let mut short_total = buf;
        short_total[2..4].copy_from_slice(&10u16.to_be_bytes());
        assert_eq!(
            Ipv4Header::parse(&short_total).err().unwrap(),
            KernelError::InvalidArgument
        );

        let mut oversized = buf;
        oversized[2..4].copy_from_slice(&100u16.to_be_bytes());
        assert_eq!(
            Ipv4Header::parse(&oversized).err().unwrap(),
            KernelError::InvalidArgument
        );
        assert_eq!(header.total_len, 20);
    }

    #[test]
    fn checksum_detects_corruption() {
        let (_, mut buf) = sample(&[]);
        assert!(verify_header_checksum(&buf));
        buf[8] ^= 0x80;
        assert!(!verify_header_checksum(&buf));
        assert!(!verify_header_checksum(&buf[..10]));
    }

    #[test]
    fn fragments_are_flagged() {
        let (mut header, _) = sample(&[]);
        header.frag_off = 0x2000;
        assert!(header.is_fragment());
        header.frag_off = 0x0010;
        assert!(header.is_fragment());
        header.frag_off = 0x4000; // DF only
        assert!(!header.is_fragment());
    }

    #[test]
    fn abi_layout() {
        assert_eq!(core::mem::size_of::<Ipv4Header>(), IPV4_MIN_HEADER_LEN);
        assert_eq!(core::mem::offset_of!(Ipv4Header, checksum), 10);
        assert_eq!(core::mem::offset_of!(Ipv4Header, src), 12);
        assert_eq!(core::mem::offset_of!(Ipv4Header, dst), 16);
    }
}
