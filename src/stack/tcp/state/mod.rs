//! Per-connection TCP state: send/receive queues, timers and socket errors.
//!
//! The stack is timer-driven: `NetStack::poll` advances the stack clock and
//! calls the connection timer helpers. Sequence numbers are compared with
//! wrap-safe helpers from `segment.rs`.

mod receive;
mod send;

use alloc::vec::Vec;
use core::cmp;

use kernel_abi::Errno;

use crate::addr::Ipv4Addr;
use crate::tcp::{TCP_FLAG_ACK, TCP_FLAG_SYN, TcpConnection, TcpEvent, TcpState};

use super::segment::{seq_after, seq_before};
use super::{TCP_DEFAULT_MSS, TCP_WINDOW};

pub(super) use receive::TcpReceiveQueue;
pub(in crate::stack::tcp) use send::{
    KeepaliveOutcome, RetransmitOutcome, SendSegment, TCP_SEND_QUEUE_BYTES,
};

/// Duration a closed active connection stays in `TIME_WAIT`.
const TCP_TIME_WAIT_MS: u64 = 60_000;
/// Default `TCP_KEEPIDLE` in milliseconds (2 hours).
pub(super) const TCP_KEEPIDLE_DEFAULT_MS: u64 = 7_200_000;
/// Default `TCP_KEEPINTVL` in milliseconds (75 seconds).
pub(super) const TCP_KEEPINTVL_DEFAULT_MS: u64 = 75_000;
/// Default `TCP_KEEPCNT`.
pub(super) const TCP_KEEPCNT_DEFAULT: u32 = 9;

/// Keepalive configuration per connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct KeepaliveConfig {
    pub idle_ms: u64,
    pub interval_ms: u64,
    pub count: u32,
}

impl Default for KeepaliveConfig {
    fn default() -> Self {
        Self {
            idle_ms: TCP_KEEPIDLE_DEFAULT_MS,
            interval_ms: TCP_KEEPINTVL_DEFAULT_MS,
            count: TCP_KEEPCNT_DEFAULT,
        }
    }
}

/// Per-local-port TCP connection state.
#[derive(Debug)]
pub(in crate::stack) struct TcpConnectionState {
    /// Wire-side local port (the listener port for accepted connections).
    pub(super) local_port: u16,
    pub(super) remote: Option<(Ipv4Addr, u16)>,
    pub(super) state: TcpConnection,
    pub(super) iss: u32,
    /// Oldest unacknowledged send sequence number.
    pub(super) snd_una: u32,
    /// Next sequence number to assign.
    pub(super) snd_nxt: u32,
    pub(super) peer_mss: u16,
    /// Path MSS cap from the device MTU.
    pub(super) path_mss: u16,
    /// Peer advertised receive window in bytes (scaled).
    pub(super) peer_window: u32,
    /// Window-scale shift requested by the peer for its advertised window.
    pub(super) peer_scale: u8,
    pub(super) rx: TcpReceiveQueue,
    pub(super) rcv_nxt: u32,
    pub(super) eof: bool,
    /// Last receive window advertised to the peer.
    pub(super) advertised_window: u16,
    /// The application drained bytes and a window-update ACK is pending.
    pub(super) window_update: bool,
    pub(super) send_queue: Vec<SendSegment>,
    pub(super) send_queue_bytes: usize,
    pub(super) send_buffer_limit: usize,
    rtt: send::RttEstimator,
    cwnd: usize,
    ssthresh: usize,
    dup_acks: u32,
    pub(super) fin_seq: Option<u32>,
    pub(super) fin_acked: bool,
    pub(super) time_wait_deadline: Option<u64>,
    /// Asynchronous socket error consumed by `SO_ERROR` or I/O calls.
    pub(super) error: Option<Errno>,
    keepalive: Option<KeepaliveConfig>,
    keepalive_next_ms: u64,
    keepalive_probes: u32,
    last_activity_ms: u64,
    /// Monotonic receive-side generation for edge-triggered poll/epoll.
    pub(super) poll_activity: u64,
    ooo_fin: Option<u32>,
    pub(super) tos: u8,
}

impl TcpConnectionState {
    pub(super) fn new(local_port: u16) -> Self {
        Self {
            local_port,
            remote: None,
            state: TcpConnection::new(),
            iss: 0,
            snd_una: 0,
            snd_nxt: 0,
            peer_mss: TCP_DEFAULT_MSS,
            path_mss: super::TCP_MAX_MSS,
            peer_window: 0,
            peer_scale: 0,
            rx: TcpReceiveQueue::default(),
            rcv_nxt: 0,
            eof: false,
            advertised_window: TCP_WINDOW,
            window_update: false,
            send_queue: Vec::new(),
            send_queue_bytes: 0,
            send_buffer_limit: TCP_SEND_QUEUE_BYTES,
            rtt: send::RttEstimator::new(),
            cwnd: 4 * usize::from(TCP_DEFAULT_MSS),
            ssthresh: usize::MAX,
            dup_acks: 0,
            fin_seq: None,
            fin_acked: false,
            time_wait_deadline: None,
            error: None,
            keepalive: None,
            keepalive_next_ms: 0,
            keepalive_probes: 0,
            last_activity_ms: 0,
            poll_activity: 0,
            ooo_fin: None,
            tos: 0,
        }
    }

    /// Receive window that reflects the current free queue space.
    pub(super) fn available_window(&self) -> u16 {
        self.rx.advertised_window()
    }

    /// MSS to use for new data segments.
    pub(super) fn send_mss(&self) -> u16 {
        cmp::min(self.peer_mss.max(1), self.path_mss.max(1))
    }

    /// Reset the state for an active open (SYN queued, built by caller).
    pub(super) fn prepare_active(
        &mut self,
        remote: (Ipv4Addr, u16),
        iss: u32,
        syn_options: Vec<u8>,
        path_mss: u16,
        now_ms: u64,
    ) {
        let tos = self.tos;
        let send_buffer_limit = self.send_buffer_limit;
        let keepalive = self.keepalive;
        let rx_capacity = self.rx.capacity();
        *self = Self::new(self.local_port);
        self.tos = tos;
        self.send_buffer_limit = send_buffer_limit;
        self.keepalive = keepalive;
        self.rx.set_capacity(rx_capacity);
        self.remote = Some(remote);
        self.iss = iss;
        self.snd_una = iss;
        self.snd_nxt = iss;
        self.path_mss = path_mss;
        self.last_activity_ms = now_ms;
        self.keepalive_probes = 0;
        self.keepalive_next_ms = 0;
        let _ = self.state.on_event(TcpEvent::ActiveOpen);
        let segment = SendSegment::new(iss, TCP_FLAG_SYN, syn_options, Vec::new());
        self.snd_nxt = iss.wrapping_add(1);
        self.send_queue.push(segment);
    }

    /// Reset the state for a passive open in `SYN_RECV`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare_passive(
        &mut self,
        remote: (Ipv4Addr, u16),
        iss: u32,
        peer_seq: u32,
        peer_mss: u16,
        peer_scale: u8,
        peer_window_raw: u16,
        syn_options: Vec<u8>,
        path_mss: u16,
        now_ms: u64,
    ) {
        *self = Self::new(self.local_port);
        self.remote = Some(remote);
        self.iss = iss;
        self.snd_una = iss;
        self.snd_nxt = iss;
        self.rcv_nxt = peer_seq.wrapping_add(1);
        self.peer_mss = peer_mss;
        self.peer_scale = peer_scale;
        self.peer_window = u32::from(peer_window_raw) << peer_scale;
        self.path_mss = path_mss;
        self.last_activity_ms = now_ms;
        let _ = self.state.on_event(TcpEvent::PassiveOpen);
        let _ = self.state.on_event(TcpEvent::Syn);
        let segment = SendSegment::new(iss, TCP_FLAG_SYN | TCP_FLAG_ACK, syn_options, Vec::new());
        self.snd_nxt = iss.wrapping_add(1);
        self.send_queue.push(segment);
    }

    /// Account for activity from/to the peer (resets keepalive probes).
    pub(super) fn note_activity(&mut self, now_ms: u64) {
        self.last_activity_ms = now_ms;
        self.keepalive_probes = 0;
    }

    pub(super) fn set_keepalive(&mut self, config: Option<KeepaliveConfig>, now_ms: u64) {
        self.keepalive = config;
        self.keepalive_probes = 0;
        self.keepalive_next_ms = 0;
        if config.is_some() {
            self.last_activity_ms = now_ms;
        }
    }

    pub(super) fn set_send_buffer(&mut self, bytes: usize) {
        self.send_buffer_limit = bytes.clamp(usize::from(TCP_DEFAULT_MSS), TCP_SEND_QUEUE_BYTES);
    }

    pub(super) fn set_recv_buffer(&mut self, bytes: usize) {
        self.rx.set_capacity(bytes);
    }

    /// Ingest payload/FIN, doing out-of-order reassembly. Returns whether an
    /// ACK should be emitted.
    pub(super) fn ingest_segment(
        &mut self,
        seq: u32,
        payload: &[u8],
        has_fin: bool,
        now_ms: u64,
    ) -> bool {
        self.note_activity(now_ms);
        let mut ack_needed = false;
        if !payload.is_empty() {
            ack_needed = true;
            let mut start = seq;
            let mut data = payload;
            if seq_before(start, self.rcv_nxt) {
                let overlap = self.rcv_nxt.wrapping_sub(start) as usize;
                if overlap >= data.len() {
                    data = &[];
                } else {
                    data = &data[overlap..];
                }
                start = self.rcv_nxt;
            }
            if !data.is_empty() {
                let window = usize::from(self.available_window());
                let window_end = self.rcv_nxt.wrapping_add(window as u32);
                if !seq_after(start, window_end) {
                    let end = start.wrapping_add(data.len() as u32);
                    let mut take = data.len();
                    if seq_after(end, window_end) {
                        take = window_end.wrapping_sub(start) as usize;
                        if take > data.len() {
                            take = 0;
                        }
                    }
                    if take > 0 {
                        if start == self.rcv_nxt {
                            let accepted = self.rx.push(&data[..take]);
                            if accepted > 0 {
                                self.poll_activity = self.poll_activity.wrapping_add(1);
                            }
                            self.rcv_nxt = self.rcv_nxt.wrapping_add(accepted as u32);
                            let merged = self.rx.merge_into(&mut self.rcv_nxt);
                            if merged > 0 {
                                self.poll_activity = self.poll_activity.wrapping_add(1);
                            }
                        } else {
                            self.rx.store_ooo(start, &data[..take]);
                            if take > 0 {
                                self.poll_activity = self.poll_activity.wrapping_add(1);
                            }
                        }
                    }
                }
            }
        }
        if has_fin {
            ack_needed = true;
            let fin_seq = seq.wrapping_add(payload.len() as u32);
            let window_end = self
                .rcv_nxt
                .wrapping_add(usize::from(self.available_window()) as u32);
            if fin_seq == self.rcv_nxt {
                self.consume_fin(now_ms);
            } else if seq_before(self.rcv_nxt, fin_seq) && !seq_after(fin_seq, window_end) {
                self.ooo_fin = Some(fin_seq);
            }
        }
        if let Some(fin_seq) = self.ooo_fin
            && fin_seq == self.rcv_nxt
        {
            self.ooo_fin = None;
            self.consume_fin(now_ms);
        }
        ack_needed
    }

    fn consume_fin(&mut self, now_ms: u64) {
        if self.eof {
            return;
        }
        self.eof = true;
        self.poll_activity = self.poll_activity.wrapping_add(1);
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        let current = self.state.state();
        let _ = self.state.on_event(TcpEvent::Fin);
        if current == TcpState::FinWait2 || self.state.state() == TcpState::TimeWait {
            self.time_wait_deadline = Some(now_ms.saturating_add(TCP_TIME_WAIT_MS));
        }
    }

    /// Force-close the connection with a socket error.
    pub(super) fn fail(&mut self, error: Errno) {
        if self.error.is_none() {
            self.error = Some(error);
        }
        self.eof = true;
        self.poll_activity = self.poll_activity.wrapping_add(1);
        let _ = self.state.on_event(TcpEvent::Rst);
        self.send_queue.clear();
        self.send_queue_bytes = 0;
        self.time_wait_deadline = None;
    }

    pub(super) fn take_error(&mut self) -> Option<Errno> {
        self.error.take()
    }

    /// Expire `TIME_WAIT` after its timer elapses.
    pub(super) fn expire_time_wait(&mut self, now_ms: u64) -> bool {
        if self.state.state() != TcpState::TimeWait {
            return false;
        }
        let Some(deadline) = self.time_wait_deadline else {
            return false;
        };
        if now_ms < deadline {
            return false;
        }
        let _ = self.state.on_event(TcpEvent::Timeout);
        self.time_wait_deadline = None;
        self.send_queue.clear();
        self.send_queue_bytes = 0;
        true
    }
}
