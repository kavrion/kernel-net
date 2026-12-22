//! TCP send queue, congestion control, retransmission timers and keepalive.

use alloc::vec::Vec;
use core::cmp;

use crate::addr::Ipv4Addr;
use crate::tcp::{TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_SYN, TcpState};

use super::super::segment::{build_tcp_segment_with_options, seq_after, seq_before};
use super::TcpConnectionState;

/// Maximum queued send bytes per connection (backpressure cap).
pub(in crate::stack::tcp) const TCP_SEND_QUEUE_BYTES: usize = 128 * 1024;
/// Initial retransmission timeout before an RTT sample (RFC 6298).
const TCP_INITIAL_RTO_MS: u64 = 1_000;
/// Minimum retransmission timeout after an RTT sample.
const TCP_MIN_RTO_MS: u64 = 200;
/// Maximum retransmission timeout after exponential backoff.
const TCP_MAX_RTO_MS: u64 = 60_000;
/// Maximum SYN retransmissions before giving up.
const TCP_MAX_SYN_RETRIES: u16 = 6;
/// Maximum data retransmissions before reporting a timeout.
const TCP_MAX_DATA_RETRIES: u16 = 8;
/// Maximum FIN retransmissions before giving up.
const TCP_MAX_FIN_RETRIES: u16 = 5;
/// Initial congestion window in segments.
const INITIAL_CWND_SEGMENTS: usize = 4;

/// One queued segment kept until acknowledged for retransmission.
#[derive(Debug)]
pub(in crate::stack::tcp) struct SendSegment {
    pub seq: u32,
    pub flags: u8,
    pub options: Vec<u8>,
    pub data: Vec<u8>,
    /// Sequence-space length: data bytes plus SYN/FIN flags.
    pub len: u32,
    pub sent: bool,
    pub sent_at_ms: u64,
    pub retransmits: u16,
}

impl SendSegment {
    pub(in crate::stack::tcp) fn new(seq: u32, flags: u8, options: Vec<u8>, data: Vec<u8>) -> Self {
        let mut len = data.len() as u32;
        if flags & TCP_FLAG_SYN != 0 {
            len = len.wrapping_add(1);
        }
        if flags & TCP_FLAG_FIN != 0 {
            len = len.wrapping_add(1);
        }
        Self {
            seq,
            flags,
            options,
            data,
            len,
            sent: false,
            sent_at_ms: 0,
            retransmits: 0,
        }
    }

    fn end(&self) -> u32 {
        self.seq.wrapping_add(self.len)
    }

    pub(in crate::stack::tcp) fn is_syn(&self) -> bool {
        self.flags & TCP_FLAG_SYN != 0
    }

    pub(in crate::stack::tcp) fn is_fin(&self) -> bool {
        self.flags & TCP_FLAG_FIN != 0
    }
}

/// RTT estimator and retransmission timeout state.
#[derive(Clone, Copy, Debug)]
pub(in crate::stack::tcp) struct RttEstimator {
    srtt_ms: u32,
    rttvar_ms: u32,
    rto_ms: u64,
    has_sample: bool,
}

impl RttEstimator {
    pub(in crate::stack::tcp) fn new() -> Self {
        Self {
            srtt_ms: 0,
            rttvar_ms: 0,
            rto_ms: TCP_INITIAL_RTO_MS,
            has_sample: false,
        }
    }

    pub(in crate::stack::tcp) fn observe(&mut self, sample_ms: u32) {
        let r = sample_ms.max(1);
        if !self.has_sample {
            self.srtt_ms = r;
            self.rttvar_ms = r / 2;
            self.has_sample = true;
        } else {
            let diff = self.srtt_ms.abs_diff(r);
            self.rttvar_ms = (3 * self.rttvar_ms + diff) / 4;
            self.srtt_ms = (7 * self.srtt_ms + r) / 8;
        }
        let variance = u64::from(self.rttvar_ms).saturating_mul(4).max(1);
        self.rto_ms = u64::from(self.srtt_ms)
            .saturating_add(variance)
            .clamp(TCP_MIN_RTO_MS, TCP_MAX_RTO_MS);
    }

    pub(in crate::stack::tcp) fn backoff(&mut self) {
        self.rto_ms = self.rto_ms.saturating_mul(2).min(TCP_MAX_RTO_MS);
    }
}

/// Outcome of processing an ACK field.
#[derive(Clone, Copy, Debug, Default)]
pub(in crate::stack::tcp) struct AckOutcome {
    pub acked_bytes: usize,
    pub fast_retransmit: bool,
}

/// Outcome of the retransmission timer for one connection.
pub(in crate::stack::tcp) enum RetransmitOutcome {
    None,
    Retransmit(Vec<u8>),
    TimedOut,
}

/// Outcome of the keepalive timer for one connection.
pub(in crate::stack::tcp) enum KeepaliveOutcome {
    None,
    Probe(Vec<u8>),
    TimedOut,
}

impl TcpConnectionState {
    /// Queue a data segment for each MSS chunk of `data` (unsent).
    pub(in crate::stack::tcp) fn queue_data(&mut self, data: &[u8], mss: usize) -> usize {
        let free = self.send_buffer_limit.saturating_sub(self.send_queue_bytes);
        let accept = cmp::min(data.len(), free);
        let mss = mss.max(1);
        let mut offset = 0usize;
        while offset < accept {
            let take = cmp::min(accept - offset, mss);
            let seq = self.snd_nxt;
            let segment = SendSegment::new(
                seq,
                TCP_FLAG_PSH | TCP_FLAG_ACK,
                Vec::new(),
                data[offset..offset + take].to_vec(),
            );
            self.snd_nxt = self.snd_nxt.wrapping_add(take as u32);
            self.send_queue.push(segment);
            self.send_queue_bytes += take;
            offset += take;
        }
        accept
    }

    /// Queue a FIN after any already queued data.
    pub(in crate::stack::tcp) fn queue_fin(&mut self) {
        if self.fin_seq.is_some() {
            return;
        }
        let seq = self.snd_nxt;
        self.fin_seq = Some(seq);
        let segment = SendSegment::new(seq, TCP_FLAG_FIN | TCP_FLAG_ACK, Vec::new(), Vec::new());
        self.snd_nxt = seq.wrapping_add(1);
        self.send_queue.push(segment);
    }

    /// Whether an unsent segment is waiting for window/congestion/ARP.
    pub(in crate::stack::tcp) fn has_unsent(&self) -> bool {
        self.send_queue.iter().any(|segment| !segment.sent)
    }

    /// Whether the oldest sent segment has exceeded its RTO.
    pub(in crate::stack::tcp) fn retransmission_due(&self, now_ms: u64) -> bool {
        self.send_queue
            .iter()
            .find(|segment| segment.sent)
            .is_some_and(|segment| now_ms.saturating_sub(segment.sent_at_ms) >= self.rtt.rto_ms)
    }

    /// Whether the oldest sent segment exhausted its retry budget.
    pub(in crate::stack::tcp) fn retransmission_expired(&self, now_ms: u64) -> bool {
        let Some(segment) = self.send_queue.iter().find(|segment| segment.sent) else {
            return false;
        };
        let limit = if segment.is_syn() {
            TCP_MAX_SYN_RETRIES
        } else if segment.is_fin() {
            TCP_MAX_FIN_RETRIES
        } else {
            TCP_MAX_DATA_RETRIES
        };
        segment.retransmits >= limit && now_ms.saturating_sub(segment.sent_at_ms) >= self.rtt.rto_ms
    }

    /// Cheap pre-check so `NetStack::poll` only resolves ARP when needed.
    pub(in crate::stack::tcp) fn timer_maybe_due(&self, now_ms: u64) -> bool {
        if self.has_unsent() || self.retransmission_due(now_ms) {
            return true;
        }
        if let Some(config) = self.keepalive
            && self.state.state() == TcpState::Established
            && !self.eof
        {
            if self.keepalive_probes == 0 {
                return now_ms >= self.last_activity_ms.saturating_add(config.idle_ms);
            }
            return now_ms >= self.keepalive_next_ms || self.keepalive_probes >= config.count;
        }
        false
    }

    /// Whether an unacknowledged segment is in flight.
    pub(in crate::stack::tcp) fn has_in_flight(&self) -> bool {
        self.send_queue.iter().any(|segment| segment.sent)
    }

    fn build_segment_from(
        &self,
        src_ip: Ipv4Addr,
        remote_ip: Ipv4Addr,
        seq: u32,
        flags: u8,
        options: &[u8],
        data: &[u8],
    ) -> Vec<u8> {
        let remote_port = self.remote.map_or(0, |remote| remote.1);
        let ack = if flags & TCP_FLAG_ACK != 0 {
            self.rcv_nxt
        } else {
            0
        };
        build_tcp_segment_with_options(
            src_ip,
            remote_ip,
            self.local_port,
            remote_port,
            seq,
            ack,
            flags,
            self.available_window(),
            options,
            data,
        )
    }

    fn build_send_segment(&self, src_ip: Ipv4Addr, segment: &SendSegment) -> Option<Vec<u8>> {
        let remote_ip = self.remote?.0;
        Some(self.build_segment_from(
            src_ip,
            remote_ip,
            segment.seq,
            segment.flags,
            &segment.options,
            &segment.data,
        ))
    }

    /// Build the first queued SYN/SYN-ACK frame and mark it sent.
    pub(in crate::stack::tcp) fn build_initial_syn(
        &mut self,
        src_ip: Ipv4Addr,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        let index = self.send_queue.iter().position(|segment| !segment.sent)?;
        let frame = self.build_send_segment(src_ip, &self.send_queue[index])?;
        let segment = &mut self.send_queue[index];
        segment.sent = true;
        segment.sent_at_ms = now_ms;
        self.note_activity(now_ms);
        Some(frame)
    }

    /// Rebuild the SYN/SYN-ACK frame without counting a retransmission
    /// (used when the peer retransmits its SYN).
    pub(in crate::stack::tcp) fn rebuild_syn(
        &mut self,
        src_ip: Ipv4Addr,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        let index = self
            .send_queue
            .iter()
            .position(|segment| segment.is_syn())?;
        let frame = self.build_send_segment(src_ip, &self.send_queue[index])?;
        self.send_queue[index].sent = true;
        self.send_queue[index].sent_at_ms = now_ms;
        Some(frame)
    }

    /// Build every transmittable unsent segment respecting peer window and
    /// congestion window. Segments are marked sent.
    pub(in crate::stack::tcp) fn flush_segments(
        &mut self,
        src_ip: Ipv4Addr,
        now_ms: u64,
    ) -> Vec<Vec<u8>> {
        if self.remote.is_none() {
            return Vec::new();
        }
        let handshake = matches!(self.state.state(), TcpState::SynSent | TcpState::SynRecv);
        let in_flight: usize = self
            .send_queue
            .iter()
            .filter(|segment| segment.sent)
            .map(|segment| segment.len as usize)
            .sum();
        let effective = if handshake {
            usize::MAX
        } else {
            cmp::min(self.peer_window as usize, self.cwnd)
        };
        let mut room = effective.saturating_sub(in_flight);
        let mut frames = Vec::new();
        let mut index = 0usize;
        let window = self.available_window();
        while index < self.send_queue.len() && room > 0 {
            if self.send_queue[index].sent {
                index += 1;
                continue;
            }
            let is_control = self.send_queue[index].flags & (TCP_FLAG_SYN | TCP_FLAG_FIN) != 0;
            if is_control {
                if room < 1 {
                    break;
                }
                let frame = match self.build_send_segment(src_ip, &self.send_queue[index]) {
                    Some(frame) => frame,
                    None => break,
                };
                let segment = &mut self.send_queue[index];
                segment.sent = true;
                segment.sent_at_ms = now_ms;
                let len = segment.len as usize;
                frames.push(frame);
                room = room.saturating_sub(len);
                index += 1;
                continue;
            }
            let data_len = self.send_queue[index].data.len();
            if data_len == 0 {
                index += 1;
                continue;
            }
            let take = cmp::min(data_len, room);
            if take == data_len {
                let frame = match self.build_send_segment(src_ip, &self.send_queue[index]) {
                    Some(frame) => frame,
                    None => break,
                };
                let segment = &mut self.send_queue[index];
                segment.sent = true;
                segment.sent_at_ms = now_ms;
                frames.push(frame);
                room = room.saturating_sub(data_len);
                index += 1;
            } else {
                let seq = self.send_queue[index].seq;
                let flags = self.send_queue[index].flags;
                let data = self.send_queue[index].data.clone();
                let mut prefix = SendSegment::new(seq, flags, Vec::new(), data[..take].to_vec());
                let Some(frame) = self.build_send_segment(src_ip, &prefix) else {
                    break;
                };
                prefix.sent = true;
                prefix.sent_at_ms = now_ms;
                self.send_queue[index].seq = seq.wrapping_add(take as u32);
                self.send_queue[index].data = data[take..].to_vec();
                self.send_queue[index].len = (data_len - take) as u32;
                self.send_queue.insert(index, prefix);
                frames.push(frame);
                room = room.saturating_sub(take);
                index += 2;
            }
        }
        if !frames.is_empty() {
            self.advertised_window = window;
            self.window_update = false;
            self.last_activity_ms = now_ms;
        }
        frames
    }

    /// Process an ACK number and peer window, acknowledging queued segments.
    pub(in crate::stack::tcp) fn process_ack(
        &mut self,
        ack: u32,
        window_raw: u16,
        now_ms: u64,
    ) -> AckOutcome {
        let scaled_window = (u32::from(window_raw) << self.peer_scale).min(1 << 30);
        self.peer_window = scaled_window;
        self.note_activity(now_ms);
        let mut outcome = AckOutcome::default();
        if !seq_after(ack, self.snd_una) {
            if ack == self.snd_una && self.has_in_flight() {
                self.dup_acks = self.dup_acks.saturating_add(1);
                if self.dup_acks == 3 {
                    let mss = usize::from(self.send_mss().max(1));
                    self.ssthresh = cmp::max(self.cwnd / 2, 2 * mss);
                    self.cwnd = self.ssthresh.saturating_add(3 * mss);
                    self.dup_acks = 0;
                    outcome.fast_retransmit = true;
                }
            }
            return outcome;
        }
        if seq_after(ack, self.snd_nxt) {
            return outcome;
        }
        let acked_bytes = ack.wrapping_sub(self.snd_una) as usize;
        self.snd_una = ack;
        self.dup_acks = 0;
        let mut rtt_sample: Option<u32> = None;
        let mut data_acked = 0usize;
        while let Some(front) = self.send_queue.first() {
            let end = front.end();
            let seq = front.seq;
            if !seq_after(end, ack) {
                let segment = self.send_queue.remove(0);
                data_acked += segment.data.len();
                if segment.sent && segment.retransmits == 0 {
                    let sample = now_ms.saturating_sub(segment.sent_at_ms);
                    rtt_sample = Some(sample.min(u32::MAX as u64) as u32);
                }
                continue;
            }
            if seq_before(seq, ack) {
                let front = &mut self.send_queue[0];
                let mut skip = ack.wrapping_sub(front.seq) as usize;
                front.seq = ack;
                if front.flags & TCP_FLAG_SYN != 0 {
                    front.flags &= !TCP_FLAG_SYN;
                    front.len = front.len.saturating_sub(1);
                    skip = skip.saturating_sub(1);
                }
                let data_skip = cmp::min(skip, front.data.len());
                if data_skip > 0 {
                    front.data.drain(..data_skip);
                    front.len = front.len.saturating_sub(data_skip as u32);
                    data_acked += data_skip;
                    skip -= data_skip;
                }
                if skip > 0 && front.flags & TCP_FLAG_FIN != 0 {
                    front.flags &= !TCP_FLAG_FIN;
                    front.len = front.len.saturating_sub(1);
                    self.fin_acked = true;
                }
            }
            break;
        }
        self.send_queue_bytes = self.send_queue_bytes.saturating_sub(data_acked);
        if let Some(fin) = self.fin_seq
            && !seq_before(ack, fin.wrapping_add(1))
        {
            self.fin_acked = true;
        }
        if let Some(sample) = rtt_sample {
            self.rtt.observe(sample);
        }
        if acked_bytes > 0 {
            let mss = usize::from(self.send_mss().max(1));
            if self.cwnd < self.ssthresh {
                self.cwnd = self.cwnd.saturating_add(cmp::min(acked_bytes, mss));
            } else if self.cwnd > 0 {
                self.cwnd = self
                    .cwnd
                    .saturating_add(cmp::max(1, (mss * mss) / self.cwnd));
            }
        }
        outcome.acked_bytes = acked_bytes;
        outcome
    }

    /// Remove the queued SYN after the handshake ACK and seed the peer window.
    pub(in crate::stack::tcp) fn complete_handshake(
        &mut self,
        ack: u32,
        window_raw: u16,
        now_ms: u64,
    ) {
        self.peer_window = (u32::from(window_raw) << self.peer_scale).min(1 << 30);
        if let Some(index) = self.send_queue.iter().position(|segment| segment.is_syn()) {
            let segment = self.send_queue.remove(index);
            if segment.sent && segment.retransmits == 0 {
                let sample = now_ms.saturating_sub(segment.sent_at_ms);
                self.rtt.observe(sample.min(u32::MAX as u64) as u32);
            }
        }
        self.snd_una = ack;
        self.dup_acks = 0;
        let mss = usize::from(self.send_mss().max(1));
        self.cwnd = INITIAL_CWND_SEGMENTS * mss;
        self.ssthresh = usize::MAX;
        self.note_activity(now_ms);
    }

    /// Retransmit the oldest unacknowledged segment when its RTO expired.
    pub(in crate::stack::tcp) fn retransmit_if_due(
        &mut self,
        src_ip: Ipv4Addr,
        now_ms: u64,
    ) -> RetransmitOutcome {
        let Some(index) = self.send_queue.iter().position(|segment| segment.sent) else {
            return RetransmitOutcome::None;
        };
        let (sent_at, retransmits, is_syn, is_fin) = {
            let segment = &self.send_queue[index];
            (
                segment.sent_at_ms,
                segment.retransmits,
                segment.is_syn(),
                segment.is_fin(),
            )
        };
        if now_ms.saturating_sub(sent_at) < self.rtt.rto_ms {
            return RetransmitOutcome::None;
        }
        let limit = if is_syn {
            TCP_MAX_SYN_RETRIES
        } else if is_fin {
            TCP_MAX_FIN_RETRIES
        } else {
            TCP_MAX_DATA_RETRIES
        };
        if retransmits >= limit {
            return RetransmitOutcome::TimedOut;
        }
        let mss = usize::from(self.send_mss().max(1));
        self.ssthresh = cmp::max(self.cwnd / 2, 2 * mss);
        self.cwnd = mss;
        self.dup_acks = 0;
        self.rtt.backoff();
        let frame = {
            let segment = &self.send_queue[index];
            self.build_send_segment(src_ip, segment)
        };
        let Some(frame) = frame else {
            return RetransmitOutcome::None;
        };
        let segment = &mut self.send_queue[index];
        segment.sent = true;
        segment.sent_at_ms = now_ms;
        segment.retransmits = segment.retransmits.saturating_add(1);
        RetransmitOutcome::Retransmit(frame)
    }

    /// Retransmit the oldest segment immediately (fast retransmit), if any.
    pub(in crate::stack::tcp) fn fast_retransmit(
        &mut self,
        src_ip: Ipv4Addr,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        let index = self.send_queue.iter().position(|segment| segment.sent)?;
        let frame = self.build_send_segment(src_ip, &self.send_queue[index])?;
        let segment = &mut self.send_queue[index];
        segment.sent_at_ms = now_ms;
        segment.retransmits = segment.retransmits.saturating_add(1);
        Some(frame)
    }

    /// Keepalive timer/probe handling.
    pub(in crate::stack::tcp) fn keepalive_tick(
        &mut self,
        src_ip: Ipv4Addr,
        now_ms: u64,
    ) -> KeepaliveOutcome {
        let Some(config) = self.keepalive else {
            return KeepaliveOutcome::None;
        };
        if self.state.state() != TcpState::Established || self.eof {
            return KeepaliveOutcome::None;
        }
        if self.keepalive_probes == 0 {
            if now_ms < self.last_activity_ms.saturating_add(config.idle_ms) {
                return KeepaliveOutcome::None;
            }
        } else if now_ms < self.keepalive_next_ms {
            return KeepaliveOutcome::None;
        }
        if self.keepalive_probes >= config.count {
            return KeepaliveOutcome::TimedOut;
        }
        self.keepalive_probes = self.keepalive_probes.saturating_add(1);
        self.keepalive_next_ms = now_ms.saturating_add(config.interval_ms);
        let Some(remote) = self.remote else {
            return KeepaliveOutcome::None;
        };
        let probe = build_tcp_segment_with_options(
            src_ip,
            remote.0,
            self.local_port,
            remote.1,
            self.snd_una.wrapping_sub(1),
            self.rcv_nxt,
            TCP_FLAG_ACK,
            self.available_window(),
            &[],
            &[],
        );
        KeepaliveOutcome::Probe(probe)
    }
}
