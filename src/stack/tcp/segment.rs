//! TCP segment construction, checksums, options and sequence-number helpers.
//!
//! Kept separate from the connection state so both the active and passive
//! paths build identical segments with the mandatory IPv4 pseudo-header
//! checksum. Options are limited to the MSS and window-scale options used by
//! this stack; other options are skipped safely when parsing.

use alloc::vec;
use alloc::vec::Vec;

use crate::addr::Ipv4Addr;
use crate::checksum;
use crate::ipv4::IPPROTO_TCP;
use crate::tcp::{TCP_MAX_HEADER_LEN, TCP_MIN_HEADER_LEN, TcpHeader};

const TCP_IPV4_PSEUDO_HEADER_LEN: usize = 12;
const TCP_OPTION_END: u8 = 0;
const TCP_OPTION_NOP: u8 = 1;
const TCP_OPTION_MSS: u8 = 2;
const TCP_OPTION_WINDOW_SCALE: u8 = 3;
const TCP_MSS_OPTION_LEN: usize = 4;
const TCP_WINDOW_SCALE_OPTION_LEN: usize = 3;
/// Largest window-scale shift accepted by RFC 7323.
const TCP_MAX_WINDOW_SCALE: u8 = 14;

pub(super) fn seq_before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

pub(super) fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

/// Parsed TCP options relevant to this stack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct TcpOptions {
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
}

/// Parse the option area of a segment.
///
/// Malformed option lengths stop parsing without failing the segment, which
/// mirrors the tolerant behaviour of common stacks. Unknown options are
/// skipped.
pub(super) fn tcp_options(segment: &[u8], header: &TcpHeader) -> TcpOptions {
    let header_len = header.data_offset();
    let mut options = TcpOptions::default();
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
        match (kind, len) {
            (TCP_OPTION_MSS, TCP_MSS_OPTION_LEN) => {
                options.mss = Some(u16::from_be_bytes([
                    segment[offset + 2],
                    segment[offset + 3],
                ]));
            }
            (TCP_OPTION_WINDOW_SCALE, TCP_WINDOW_SCALE_OPTION_LEN) => {
                options.window_scale = Some(segment[offset + 2].min(TCP_MAX_WINDOW_SCALE));
            }
            _ => {}
        }
        offset += len;
    }
    options
}

/// Build the MSS option payload (4 bytes, no padding needed).
pub(super) fn mss_option(mss: u16) -> [u8; TCP_MSS_OPTION_LEN] {
    let bytes = mss.to_be_bytes();
    [TCP_OPTION_MSS, TCP_MSS_OPTION_LEN as u8, bytes[0], bytes[1]]
}

/// Build the option area of a SYN or SYN-ACK segment.
///
/// The MSS option is always present. A window-scale option is appended as
/// `NOP + WS(shift)` when requested; the total length stays 4-byte aligned.
pub(super) fn syn_options(mss: u16, window_scale: Option<u8>) -> Vec<u8> {
    let mss = mss_option(mss);
    match window_scale {
        Some(shift) => {
            let mut options = Vec::with_capacity(8);
            options.extend_from_slice(&mss);
            options.push(TCP_OPTION_NOP);
            let mut scale = [0u8; TCP_WINDOW_SCALE_OPTION_LEN];
            scale[0] = TCP_OPTION_WINDOW_SCALE;
            scale[1] = TCP_WINDOW_SCALE_OPTION_LEN as u8;
            scale[2] = shift.min(TCP_MAX_WINDOW_SCALE);
            options.extend_from_slice(&scale);
            options
        }
        None => Vec::from(mss),
    }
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
/// space; callers pass the fixed MSS option or MSS plus window scale. An
/// invalid option slice falls back to a plain 20-byte header instead of
/// emitting a malformed one.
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
