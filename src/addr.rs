//! IPv4 and MAC address types.

use core::fmt;
use core::str::FromStr;

use kernel_core::{KernelError, KernelResult};

/// An IPv4 address in network byte order.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Addr([u8; 4]);

impl Ipv4Addr {
    pub const ANY: Self = Self([0, 0, 0, 0]);
    pub const LOOPBACK: Self = Self([127, 0, 0, 1]);
    pub const BROADCAST: Self = Self([255, 255, 255, 255]);

    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self([a, b, c, d])
    }

    pub const fn octets(self) -> [u8; 4] {
        self.0
    }

    pub const fn to_u32(self) -> u32 {
        u32::from_be_bytes(self.0)
    }

    pub const fn from_u32(value: u32) -> Self {
        Self(value.to_be_bytes())
    }

    pub const fn is_unspecified(self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    pub const fn is_loopback(self) -> bool {
        self.0[0] == 127
    }

    pub const fn is_broadcast(self) -> bool {
        self.0[0] == 255 && self.0[1] == 255 && self.0[2] == 255 && self.0[3] == 255
    }

    pub const fn is_multicast(self) -> bool {
        self.0[0] & 0xf0 == 0xe0
    }

    /// Parse strict dotted-quad notation.
    pub fn parse(text: &str) -> KernelResult<Self> {
        let mut octets = [0u8; 4];
        let mut count = 0usize;

        for part in text.split('.') {
            if count == 4 || part.is_empty() || part.len() > 3 {
                return Err(KernelError::InvalidArgument);
            }
            let mut value: u16 = 0;
            for byte in part.bytes() {
                if !byte.is_ascii_digit() {
                    return Err(KernelError::InvalidArgument);
                }
                value = value * 10 + u16::from(byte - b'0');
            }
            if value > 255 {
                return Err(KernelError::InvalidArgument);
            }
            octets[count] = value as u8;
            count += 1;
        }

        if count == 4 {
            Ok(Self(octets))
        } else {
            Err(KernelError::InvalidArgument)
        }
    }
}

impl fmt::Display for Ipv4Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0[0], self.0[1], self.0[2], self.0[3])
    }
}

impl FromStr for Ipv4Addr {
    type Err = KernelError;

    fn from_str(text: &str) -> core::result::Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// A 48-bit Ethernet MAC address.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddr([u8; 6]);

impl MacAddr {
    pub const ZERO: Self = Self([0; 6]);
    pub const BROADCAST: Self = Self([0xff; 6]);

    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    pub const fn octets(self) -> [u8; 6] {
        self.0
    }

    pub const fn is_broadcast(self) -> bool {
        self.0[0] == 0xff
            && self.0[1] == 0xff
            && self.0[2] == 0xff
            && self.0[3] == 0xff
            && self.0[4] == 0xff
            && self.0[5] == 0xff
    }

    pub const fn is_unicast(self) -> bool {
        self.0[0] & 0x01 == 0
    }

    pub const fn is_local(self) -> bool {
        self.0[0] & 0x02 != 0
    }

    /// Parse `aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff`.
    pub fn parse(text: &str) -> KernelResult<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 17 {
            return Err(KernelError::InvalidArgument);
        }
        let separator = bytes[2];
        if separator != b':' && separator != b'-' {
            return Err(KernelError::InvalidArgument);
        }

        let mut octets = [0u8; 6];
        for (index, octet) in octets.iter_mut().enumerate() {
            let base = index * 3;
            let high = hex_nibble(bytes[base]).ok_or(KernelError::InvalidArgument)?;
            let low = hex_nibble(bytes[base + 1]).ok_or(KernelError::InvalidArgument)?;
            if index < 5 && bytes[base + 2] != separator {
                return Err(KernelError::InvalidArgument);
            }
            *octet = (high << 4) | low;
        }
        Ok(Self(octets))
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl FromStr for MacAddr {
    type Err = KernelError;

    fn from_str(text: &str) -> core::result::Result<Self, Self::Err> {
        Self::parse(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_parse_and_display() {
        let address: Ipv4Addr = "192.168.1.10".parse().unwrap();
        assert_eq!(address, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(address.to_string(), "192.168.1.10");
        assert_eq!(address.to_u32(), 0xc0a8_010a);
        assert_eq!(Ipv4Addr::from_u32(0xc0a8_010a), address);
        assert_eq!(address.octets(), [192, 168, 1, 10]);
    }

    #[test]
    fn ipv4_classification() {
        assert!(Ipv4Addr::LOOPBACK.is_loopback());
        assert!(Ipv4Addr::ANY.is_unspecified());
        assert!(Ipv4Addr::BROADCAST.is_broadcast());
        assert!(Ipv4Addr::new(224, 0, 0, 1).is_multicast());
        assert!(!Ipv4Addr::new(192, 168, 1, 1).is_multicast());
    }

    #[test]
    fn ipv4_rejects_invalid_input() {
        for text in [
            "",
            "1.2.3",
            "1.2.3.4.5",
            "256.1.1.1",
            "1.2.3.a",
            "1..2.3",
            " 1.2.3.4",
        ] {
            assert!(Ipv4Addr::parse(text).is_err(), "accepted {text:?}");
        }
    }

    #[test]
    fn mac_parse_and_display() {
        let mac = MacAddr::parse("02:00:5e:10:00:01").unwrap();
        assert_eq!(mac.octets(), [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01]);
        assert_eq!(mac.to_string(), "02:00:5e:10:00:01");
        assert_eq!(MacAddr::parse("02-00-5E-10-00-01").unwrap(), mac);
        assert!(!mac.is_broadcast());
        assert!(mac.is_unicast());
        assert!(mac.is_local());
        assert!(MacAddr::BROADCAST.is_broadcast());
    }

    #[test]
    fn mac_rejects_invalid_input() {
        for text in [
            "",
            "02:00:5e:10:00",
            "02:00:5e:10:00:01:02",
            "02:00:5e:10:00:zz",
            "02.00.5e.10.00.01",
            "02:00-5e:10:00:01",
        ] {
            assert!(MacAddr::parse(text).is_err(), "accepted {text:?}");
        }
    }
}
