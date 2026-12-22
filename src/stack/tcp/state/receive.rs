//! Bounded TCP receive buffer with out-of-order reassembly storage.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::cmp;

use super::super::segment::{seq_after, seq_before};
use super::super::{TCP_RX_QUEUE_BYTES, TCP_WINDOW};

/// One out-of-order segment waiting for a gap to be filled.
#[derive(Debug)]
struct OooSegment {
    seq: u32,
    data: Vec<u8>,
}

/// Bounded receive buffer with out-of-order reassembly storage.
#[derive(Debug)]
pub(in crate::stack::tcp) struct TcpReceiveQueue {
    data: VecDeque<u8>,
    ooo: Vec<OooSegment>,
    ooo_bytes: usize,
    capacity: usize,
}

impl Default for TcpReceiveQueue {
    fn default() -> Self {
        Self {
            data: VecDeque::new(),
            ooo: Vec::new(),
            ooo_bytes: 0,
            capacity: TCP_RX_QUEUE_BYTES,
        }
    }
}

impl TcpReceiveQueue {
    /// Enqueue as many in-order bytes as fit and return how many were
    /// accepted.
    pub(super) fn push(&mut self, bytes: &[u8]) -> usize {
        let free = self.free();
        let take = cmp::min(free, bytes.len());
        self.data.extend(bytes[..take].iter().copied());
        take
    }

    /// Free bytes available for in-order or out-of-order data.
    pub(in crate::stack::tcp) fn free(&self) -> usize {
        self.capacity
            .saturating_sub(self.data.len() + self.ooo_bytes)
    }

    /// Resize the receive buffer (socket `SO_RCVBUF`).
    pub(super) fn set_capacity(&mut self, bytes: usize) {
        self.capacity = bytes.clamp(256, TCP_RX_QUEUE_BYTES);
    }

    /// Current receive buffer capacity.
    pub(super) fn capacity(&self) -> usize {
        self.capacity
    }

    /// Receive window to advertise, bounded by the TCP window field.
    pub(in crate::stack::tcp) fn advertised_window(&self) -> u16 {
        cmp::min(self.free(), usize::from(TCP_WINDOW)) as u16
    }

    pub(in crate::stack::tcp) fn pop_into(&mut self, buf: &mut [u8]) -> Option<usize> {
        if self.data.is_empty() {
            return None;
        }
        let len = cmp::min(buf.len(), self.data.len());
        for (slot, byte) in buf[..len].iter_mut().zip(self.data.drain(..len)) {
            *slot = byte;
        }
        Some(len)
    }

    pub(in crate::stack::tcp) fn peek_into(&self, buf: &mut [u8]) -> Option<usize> {
        if self.data.is_empty() {
            return None;
        }
        let len = cmp::min(buf.len(), self.data.len());
        for (slot, byte) in buf[..len].iter_mut().zip(self.data.iter().take(len)) {
            *slot = *byte;
        }
        Some(len)
    }

    pub(in crate::stack::tcp) fn is_readable(&self) -> bool {
        !self.data.is_empty()
    }

    /// Reserve space for an out-of-order segment, ignoring duplicates.
    pub(in crate::stack::tcp) fn store_ooo(&mut self, seq: u32, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if self
            .ooo
            .iter()
            .any(|existing| existing.seq == seq && existing.data.len() >= bytes.len())
        {
            return;
        }
        let free = self.free();
        if free == 0 {
            return;
        }
        let take = cmp::min(free, bytes.len());
        self.ooo.push(OooSegment {
            seq,
            data: bytes[..take].to_vec(),
        });
        self.ooo_bytes += take;
    }

    /// Index of the next out-of-order segment that touches `rcv_nxt`.
    fn next_ooo_index(&self, rcv_nxt: u32) -> Option<usize> {
        let mut best: Option<(usize, i32)> = None;
        for (index, segment) in self.ooo.iter().enumerate() {
            let end = segment.seq.wrapping_add(segment.data.len() as u32);
            let starts_now = segment.seq == rcv_nxt;
            let overlaps_now = seq_before(segment.seq, rcv_nxt) && seq_after(end, rcv_nxt);
            if !starts_now && !overlaps_now {
                continue;
            }
            let offset = if starts_now {
                0
            } else {
                segment.seq.wrapping_sub(rcv_nxt) as i32
            };
            if best.is_none_or(|(_, current)| offset < current) {
                best = Some((index, offset));
            }
        }
        best.map(|(index, _)| index)
    }

    /// Move contiguous out-of-order bytes into the in-order queue.
    pub(in crate::stack::tcp) fn merge_into(&mut self, rcv_nxt: &mut u32) -> usize {
        let mut moved = 0usize;
        while let Some(index) = self.next_ooo_index(*rcv_nxt) {
            let segment = self.ooo.remove(index);
            self.ooo_bytes = self.ooo_bytes.saturating_sub(segment.data.len());
            let offset = if segment.seq == *rcv_nxt {
                0
            } else {
                rcv_nxt.wrapping_sub(segment.seq) as usize
            };
            if offset >= segment.data.len() {
                continue;
            }
            let accepted = self.push(&segment.data[offset..]);
            *rcv_nxt = rcv_nxt.wrapping_add(accepted as u32);
            moved += accepted;
            if accepted < segment.data.len() - offset {
                let remainder = segment.data[offset + accepted..].to_vec();
                self.ooo_bytes += remainder.len();
                self.ooo.push(OooSegment {
                    seq: *rcv_nxt,
                    data: remainder,
                });
                break;
            }
        }
        moved
    }
}
