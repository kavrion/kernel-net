//! Passive TCP open: listeners, `SYN_RECEIVED` handshakes and accept queues.
//!
//! Accepted connections get a fresh ephemeral *handle* that never collides
//! with a bound client port or a listener. The wire-side local port stays the
//! listening port; the handle only selects the state in `NetStack`.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::cmp;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use crate::addr::{Ipv4Addr, MacAddr};
use crate::ipv4::IPV4_MIN_HEADER_LEN;
use crate::netdev::NetDevice;
use crate::tcp::{
    TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN, TCP_MIN_HEADER_LEN, TcpEvent,
    TcpHeader, TcpState,
};

use super::super::{
    EPHEMERAL_PORT_END, EPHEMERAL_PORT_START, NetStack, TCP_DEFAULT_MSS, TCP_MAX_MSS,
};
use super::segment::{syn_options, tcp_options};
use super::state::{RetransmitOutcome, TcpConnectionState};

/// Backlog used by [`NetStack::tcp_listen`](super::super::NetStack::tcp_listen).
pub const TCP_DEFAULT_BACKLOG: usize = 8;
/// Hard cap for the per-listener pending and accept queues.
pub const TCP_MAX_BACKLOG: usize = 64;

/// One connection popped from a listener's accept queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpAccepted {
    /// Opaque connection handle used with `tcp_send`, `tcp_recv`, ...
    pub handle: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
}

struct PendingOpen {
    remote_ip: Ipv4Addr,
    remote_port: u16,
    connection: TcpConnectionState,
}

/// Per-port passive-open state.
pub(crate) struct TcpListener {
    port: u16,
    backlog: usize,
    pending: Vec<PendingOpen>,
    accept: VecDeque<(u16, Ipv4Addr, u16)>,
    children: Vec<(Ipv4Addr, u16, u16)>,
}

impl TcpListener {
    fn new(port: u16, backlog: usize) -> Self {
        Self {
            port,
            backlog,
            pending: Vec::new(),
            accept: VecDeque::new(),
            children: Vec::new(),
        }
    }

    fn child(&self, remote_ip: Ipv4Addr, remote_port: u16) -> Option<u16> {
        self.children
            .iter()
            .find(|(ip, port, _)| *ip == remote_ip && *port == remote_port)
            .map(|(_, _, handle)| *handle)
    }

    fn pending_index(&self, remote_ip: Ipv4Addr, remote_port: u16) -> Option<usize> {
        self.pending.iter().position(|pending| {
            pending.remote_ip == remote_ip && pending.remote_port == remote_port
        })
    }

    fn has_room_for_syn(&self) -> bool {
        self.pending.len() < self.backlog && self.accept.len() < self.backlog
    }

    fn add_child(&mut self, handle: u16, remote_ip: Ipv4Addr, remote_port: u16) {
        self.children.push((remote_ip, remote_port, handle));
    }

    pub(super) fn remove_child(&mut self, handle: u16) {
        self.children.retain(|(_, _, child)| *child != handle);
        self.accept.retain(|(child, _, _)| *child != handle);
    }

    pub(super) fn child_handles(&self) -> Vec<u16> {
        self.children.iter().map(|(_, _, handle)| *handle).collect()
    }

    fn pop_accept(&mut self) -> Option<TcpAccepted> {
        self.accept
            .pop_front()
            .map(|(handle, remote_ip, remote_port)| TcpAccepted {
                handle,
                remote_ip,
                remote_port,
            })
    }
}

impl<D: NetDevice> NetStack<D> {
    /// Reserve `port` as a passive-open listener with the default backlog.
    pub fn tcp_listen(&mut self, port: u16) -> KernelResult<()> {
        self.tcp_listen_with_backlog(port, TCP_DEFAULT_BACKLOG)
    }

    /// Reserve `port` as a listener with an explicit backlog.
    ///
    /// `backlog` bounds both the half-open (`SYN_RECEIVED`) queue and the
    /// established accept queue; values above [`TCP_MAX_BACKLOG`] are clamped.
    pub fn tcp_listen_with_backlog(&mut self, port: u16, backlog: usize) -> KernelResult<()> {
        if port == 0 || backlog == 0 {
            return Err(KernelError::InvalidArgument);
        }
        if self.tcp_sockets.contains_key(&port) || self.tcp_listeners.contains_key(&port) {
            return Err(KernelError::Abi(Errno::EADDRINUSE));
        }
        let backlog = cmp::min(backlog, TCP_MAX_BACKLOG);
        self.tcp_listeners
            .insert(port, TcpListener::new(port, backlog));
        Ok(())
    }

    /// Stop listening and release every connection owned by the listener.
    pub fn tcp_unlisten(&mut self, port: u16) -> KernelResult<()> {
        let Some(listener) = self.tcp_listeners.remove(&port) else {
            return Err(KernelError::InvalidArgument);
        };
        for handle in listener.child_handles() {
            self.tcp_sockets.remove(&handle);
        }
        Ok(())
    }

    /// Pop one fully established connection from the accept queue.
    ///
    /// `Ok(None)` means no completed handshake is waiting; half-open
    /// connections are not returned. A port that is not a listener yields
    /// [`KernelError::InvalidArgument`].
    pub fn tcp_accept(&mut self, port: u16) -> KernelResult<Option<TcpAccepted>> {
        let Some(listener) = self.tcp_listeners.get_mut(&port) else {
            return Err(KernelError::InvalidArgument);
        };
        Ok(listener.pop_accept())
    }

    fn allocate_handle(&mut self) -> KernelResult<u16> {
        let count = usize::from(EPHEMERAL_PORT_END - EPHEMERAL_PORT_START) + 1;
        for _ in 0..count {
            let handle = self.next_port();
            if self.tcp_sockets.contains_key(&handle) || self.tcp_listeners.contains_key(&handle) {
                continue;
            }
            return Ok(handle);
        }
        Err(KernelError::Abi(Errno::ENOBUFS))
    }

    pub(super) fn receive_mss(&self) -> u16 {
        self.device
            .mtu()
            .saturating_sub(IPV4_MIN_HEADER_LEN + TCP_MIN_HEADER_LEN)
            .min(usize::from(TCP_MAX_MSS))
            .max(1) as u16
    }

    fn listener_reset(
        &self,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        header: &TcpHeader,
        payload: &[u8],
    ) -> Vec<u8> {
        if header.has_flag(TCP_FLAG_ACK) {
            super::segment::build_tcp_segment(
                self.config.ip,
                remote_ip,
                local_port,
                remote_port,
                header.ack,
                0,
                TCP_FLAG_RST,
                0,
                &[],
            )
        } else {
            let mut consumed = payload.len() as u32;
            if header.has_flag(TCP_FLAG_SYN) {
                consumed = consumed.wrapping_add(1);
            }
            if header.has_flag(TCP_FLAG_FIN) {
                consumed = consumed.wrapping_add(1);
            }
            super::segment::build_tcp_segment(
                self.config.ip,
                remote_ip,
                local_port,
                remote_port,
                0,
                header.seq.wrapping_add(consumed),
                TCP_FLAG_RST | TCP_FLAG_ACK,
                0,
                &[],
            )
        }
    }

    /// Demultiplex one segment that arrived on a listening port.
    pub(super) fn handle_listener_segment(
        &mut self,
        listener: &mut TcpListener,
        src: Ipv4Addr,
        segment: &[u8],
        header: &TcpHeader,
        payload: &[u8],
    ) -> Vec<Vec<u8>> {
        let remote_port = header.src_port;
        let local_ip = self.config.ip;
        let now = self.now_ms;

        if let Some(handle) = listener.child(src, remote_port) {
            let replies = self.process_connection(handle, src, segment, header, payload);
            let closed = self
                .tcp_sockets
                .get(&handle)
                .is_none_or(|connection| connection.state.state() == TcpState::Closed);
            if closed {
                listener.remove_child(handle);
            }
            return replies;
        }

        if let Some(index) = listener.pending_index(src, remote_port) {
            if header.has_flag(TCP_FLAG_RST) {
                listener.pending.remove(index);
                return Vec::new();
            }
            if header.has_flag(TCP_FLAG_SYN) && !header.has_flag(TCP_FLAG_ACK) {
                if let Some(frame) = listener.pending[index]
                    .connection
                    .rebuild_syn(local_ip, now)
                {
                    return alloc::vec![frame];
                }
                return Vec::new();
            }
            if header.has_flag(TCP_FLAG_ACK) && !header.has_flag(TCP_FLAG_SYN) {
                let connection = &listener.pending[index].connection;
                if header.ack != connection.snd_nxt || header.seq != connection.rcv_nxt {
                    return Vec::new();
                }
                if listener.accept.len() >= listener.backlog {
                    listener.pending.remove(index);
                    return alloc::vec![self.listener_reset(
                        listener.port,
                        src,
                        remote_port,
                        header,
                        payload,
                    )];
                }
                let Ok(handle) = self.allocate_handle() else {
                    listener.pending.remove(index);
                    return alloc::vec![self.listener_reset(
                        listener.port,
                        src,
                        remote_port,
                        header,
                        payload,
                    )];
                };
                let mut pending = listener.pending.remove(index);
                pending
                    .connection
                    .complete_handshake(header.ack, header.window, now);
                if pending.connection.state.on_event(TcpEvent::Ack).is_err() {
                    return Vec::new();
                }
                let remote = (pending.remote_ip, pending.remote_port);
                self.tcp_sockets.insert(handle, pending.connection);
                listener.add_child(handle, remote.0, remote.1);
                listener.accept.push_back((handle, remote.0, remote.1));
                if !payload.is_empty() || header.has_flag(TCP_FLAG_FIN) {
                    return self.process_connection(handle, src, segment, header, payload);
                }
                return Vec::new();
            }
            return alloc::vec![self.listener_reset(
                listener.port,
                src,
                remote_port,
                header,
                payload,
            )];
        }

        if header.has_flag(TCP_FLAG_RST) {
            return Vec::new();
        }
        if header.has_flag(TCP_FLAG_SYN) && !header.has_flag(TCP_FLAG_ACK) {
            if !listener.has_room_for_syn() {
                return alloc::vec![self.listener_reset(
                    listener.port,
                    src,
                    remote_port,
                    header,
                    payload,
                )];
            }
            let options = tcp_options(segment, header);
            let peer_mss = options.mss.unwrap_or(TCP_DEFAULT_MSS);
            let peer_scale = options.window_scale.unwrap_or(0);
            let server_scale = options.window_scale.map(|_| 0u8);
            let iss = self.allocate_iss();
            let mut connection = TcpConnectionState::new(listener.port);
            connection.prepare_passive(
                (src, remote_port),
                iss,
                header.seq,
                peer_mss,
                peer_scale,
                header.window,
                syn_options(self.receive_mss(), server_scale),
                self.receive_mss(),
                now,
            );
            let Some(frame) = connection.build_initial_syn(local_ip, now) else {
                return Vec::new();
            };
            listener.pending.push(PendingOpen {
                remote_ip: src,
                remote_port,
                connection,
            });
            return alloc::vec![frame];
        }
        alloc::vec![self.listener_reset(listener.port, src, remote_port, header, payload,)]
    }

    /// Retransmit pending `SYN|ACK` handshakes and drop timed-out opens.
    ///
    /// Called from `NetStack::poll` with a real millisecond timestamp.
    pub(super) fn service_listener_timers(&mut self, now_ms: u64) -> bool {
        let ports: Vec<u16> = self.tcp_listeners.keys().copied().collect();
        let mut activity = false;
        for port in ports {
            let Some(mut listener) = self.tcp_listeners.remove(&port) else {
                continue;
            };
            let mut outbound: Vec<(MacAddr, Ipv4Addr, Vec<u8>)> = Vec::new();
            let mut kept = Vec::with_capacity(listener.pending.len());
            for mut pending in listener.pending.drain(..) {
                let remote = pending.remote_ip;
                let mut remove = false;
                if pending.connection.retransmission_due(now_ms) {
                    match self.next_hop_mac(remote) {
                        Ok(mac) => {
                            match pending.connection.retransmit_if_due(self.config.ip, now_ms) {
                                RetransmitOutcome::Retransmit(frame) => {
                                    outbound.push((mac, remote, frame));
                                    activity = true;
                                }
                                RetransmitOutcome::TimedOut => {
                                    remove = true;
                                    activity = true;
                                }
                                RetransmitOutcome::None => {}
                            }
                        }
                        Err(_) => {
                            if pending.connection.retransmission_expired(now_ms) {
                                remove = true;
                                activity = true;
                            }
                        }
                    }
                }
                if !remove {
                    kept.push(pending);
                }
            }
            listener.pending = kept;
            self.tcp_listeners.insert(port, listener);
            for (mac, remote, frame) in outbound {
                let _ = self.send_ipv4(mac, crate::ipv4::IPPROTO_TCP, remote, &frame);
            }
        }
        activity
    }
}
