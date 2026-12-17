//! Bounded per-socket netlink datagram queue.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use kernel_abi::structs::Ucred;

use super::socket::{MAX_QUEUED_BYTES, MAX_QUEUED_MESSAGES, NetlinkReceived};

/// One queued netlink datagram with its delivery metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Datagram {
    pub(super) payload: Vec<u8>,
    /// Netlink port id of the sender (zero for kernel events).
    pub(super) source_pid: u32,
    /// Destination group mask reported as `nl_groups` to the receiver.
    pub(super) source_groups: u32,
    /// Process credentials attached as `SCM_CREDENTIALS`.
    pub(super) creds: Ucred,
}

/// Per-socket event queue shared by duplicated descriptors.
#[derive(Debug, Default)]
pub(super) struct Queue {
    pub(super) messages: VecDeque<Datagram>,
    pub(super) bytes: usize,
    pub(super) overflow: u64,
}

impl Queue {
    /// Append one datagram, dropping it when either bound would be exceeded.
    pub(super) fn push(&mut self, datagram: Datagram) -> bool {
        let length = datagram.payload.len();
        if length == 0 {
            return false;
        }
        if self.messages.len() >= MAX_QUEUED_MESSAGES
            || self.bytes.saturating_add(length) > MAX_QUEUED_BYTES
        {
            self.overflow = self.overflow.saturating_add(1);
            return false;
        }
        self.bytes += length;
        self.messages.push_back(datagram);
        true
    }

    /// Pop one datagram and copy up to `buf.len()` bytes (truncating it).
    pub(super) fn pop(&mut self, buf: &mut [u8]) -> Option<NetlinkReceived> {
        let datagram = self.messages.pop_front()?;
        let original_len = datagram.payload.len();
        self.bytes = self.bytes.saturating_sub(original_len);
        let copied = original_len.min(buf.len());
        buf[..copied].copy_from_slice(&datagram.payload[..copied]);
        Some(NetlinkReceived {
            len: copied,
            truncated: original_len > copied,
            source_pid: datagram.source_pid,
            source_groups: datagram.source_groups,
            creds: datagram.creds,
            datagram_len: original_len,
        })
    }

    /// Copy the oldest datagram up to `buf.len()` without removing it.
    pub(super) fn peek(&self, buf: &mut [u8]) -> Option<NetlinkReceived> {
        let datagram = self.messages.front()?;
        let original_len = datagram.payload.len();
        let copied = original_len.min(buf.len());
        buf[..copied].copy_from_slice(&datagram.payload[..copied]);
        Some(NetlinkReceived {
            len: copied,
            truncated: original_len > copied,
            source_pid: datagram.source_pid,
            source_groups: datagram.source_groups,
            creds: datagram.creds,
            datagram_len: original_len,
        })
    }

    /// Length of the oldest datagram without removing it.
    pub(super) fn peek_len(&self) -> Option<usize> {
        self.messages.front().map(|datagram| datagram.payload.len())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }
}
