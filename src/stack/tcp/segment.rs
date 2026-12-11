//! TCP segment construction, checksums and sequence-number helpers.
//!
//! Kept separate from the connection state so both the active and passive
//! paths build identical segments with the mandatory IPv4 pseudo-header
//! checksum.

use alloc::vec;
use alloc::vec::Vec;

use crate::addr::Ipv4Addr;
use crate::checksum;
use crate::ipv4::IPPROTO_TCP;
use crate::tcp::{TCP_MAX_HEADER_LEN, TCP_MIN_HEADER_LEN, TcpHeader};

const TCP_IPV4_PSEUDO_HEADER_LEN: usize = 12;
const TCP_MSS_OPTION: u8 = 2;
const TCP_OPTION_END: u8 = 0;
const TCP_OPTION_NOP: u8 = 1;

pub(super) fn seq_before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

pub(super) fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// Extract the `MSS` option from a TCP segment, if present and well formed.
pub(super) fn tcp_mss_option(segment: &[u8], header: &TcpHeader) -> Option<u16> {
    let header_len = header.data_offset();
    let mut offset = TCP_MIN_HEADER_LEN;
    while offset < header_len && offset < segment.len() {
        let kind = segment[offset];
        if kind == TCP_OPTION_END {
            break;
        }
        if kind == TCP_OPTION_NOP {
            offset += 1;
            continue;
        }
        if offset + 1 >= header_len || offset + 1 >= segment.len() {
            break;
        }
        let len = usize::from(segment[offset + 1]);
        if len < 2 || offset + len > header_len || offset + len > segment.len() {
            break;
        }
        if kind == TCP_MSS_OPTION && len == 4 {
            return Some(u16::from_be_bytes([
                segment[offset + 2],
                segment[offset + 3],
            ]));
        }
        offset += len;
    }
    None
}

/// Compute the TCP checksum over the IPv4 pseudo-header plus `segment`.
///
/// `segment` must be assembled with its checksum field at zero.
pub fn tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(TCP_IPV4_PSEUDO_HEADER_LEN + segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(IPPROTO_TCP);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    checksum::internet_checksum(&pseudo)
}

pub(super) fn tcp_checksum_valid(src: Ipv4Addr, dst: Ipv4Addr, segment: &[u8]) -> bool {
    if segment.len() > usize::from(u16::MAX) {
        return false;
    }
    let mut pseudo = Vec::with_capacity(TCP_IPV4_PSEUDO_HEADER_LEN + segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(IPPROTO_TCP);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    checksum::verify_checksum(&pseudo)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_tcp_segment(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    build_tcp_segment_with_options(
        src,
        dst,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        window,
        &[],
        payload,
    )
}

/// Build a segment with a small set of TCP options.
///
/// `options` must be a multiple of 4 bytes and fit within the 40-byte option
/// space; callers pass the fixed 4-byte MSS option. An invalid option slice
/// falls back to a plain 20-byte header instead of emitting a malformed one.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_tcp_segment_with_options(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut header_len = TCP_MIN_HEADER_LEN + options.len();
    let options = if header_len <= TCP_MAX_HEADER_LEN && header_len.is_multiple_of(4) {
        options
    } else {
        header_len = TCP_MIN_HEADER_LEN;
        &[]
    };
    let mut segment = vec![0u8; header_len + payload.len()];
    let data_offset_flags = (((header_len / 4) as u16) << 12) | u16::from(flags);
    segment[0..2].copy_from_slice(&src_port.to_be_bytes());
    segment[2..4].copy_from_slice(&dst_port.to_be_bytes());
    segment[4..8].copy_from_slice(&seq.to_be_bytes());
    segment[8..12].copy_from_slice(&ack.to_be_bytes());
    segment[12..14].copy_from_slice(&data_offset_flags.to_be_bytes());
    segment[14..16].copy_from_slice(&window.to_be_bytes());
    segment[TCP_MIN_HEADER_LEN..header_len].copy_from_slice(options);
    segment[header_len..].copy_from_slice(payload);
    let checksum = tcp_checksum(src, dst, &segment);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    segment
}
