//! Internet checksum (RFC 1071).

/// Compute the one's-complement Internet checksum of `data`.
///
/// Odd-length tails are padded with a zero byte. The returned value is already
/// complemented, i.e. ready to be stored in the checksum field.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if let [last] = remainder {
        sum += u32::from(*last) << 8;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !carry_fold(sum)
}

/// Verify that `data` already contains a valid checksum field.
pub fn verify_checksum(data: &[u8]) -> bool {
    internet_checksum(data) == 0
}

/// Fold 16-bit carries into the low half of a 32-bit sum.
pub fn carry_fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    const IPV4_HEADER_NO_CSUM: [u8; 20] = [
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x00,
        0x01, 0xc0, 0xa8, 0x00, 0xc7,
    ];

    #[test]
    fn known_ipv4_header_vector() {
        assert_eq!(internet_checksum(&IPV4_HEADER_NO_CSUM), 0xb861);

        let mut header = IPV4_HEADER_NO_CSUM;
        header[10..12].copy_from_slice(&0xb861u16.to_be_bytes());
        assert!(verify_checksum(&header));
        assert_eq!(internet_checksum(&header), 0);
    }

    #[test]
    fn detects_corruption() {
        let mut header = IPV4_HEADER_NO_CSUM;
        header[10..12].copy_from_slice(&0xb861u16.to_be_bytes());
        header[8] ^= 0x01;
        assert!(!verify_checksum(&header));
    }

    #[test]
    fn degenerate_inputs() {
        assert_eq!(internet_checksum(&[]), 0xffff);
        assert_eq!(internet_checksum(&[0x00]), 0xffff);
        assert_eq!(internet_checksum(&[0xff, 0xff]), 0x0000);
        assert_eq!(carry_fold(0x1_0000), 0x0001);
        assert_eq!(carry_fold(0x2_0001), 0x0003);
    }

    #[test]
    fn odd_length_matches_padded_input() {
        let data = [0x12, 0x34, 0x56];
        let mut padded = [0x12, 0x34, 0x56, 0x00];
        assert_eq!(internet_checksum(&data), internet_checksum(&padded));
        padded[3] = 0xff;
        assert_ne!(internet_checksum(&data), internet_checksum(&padded));
    }
}
