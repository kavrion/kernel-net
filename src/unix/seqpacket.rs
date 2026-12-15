//! Message-oriented `AF_UNIX` `SOCK_SEQPACKET` channel.
//!
//! A seqpacket connection is connection-oriented like `SOCK_STREAM` but keeps
//! message boundaries like `SOCK_DGRAM`: every send enqueues one message into
//! the peer direction and every receive consumes exactly one message, freeing
//! its full queued size even when the caller buffer truncates it. The channel
//! is bounded both by message count and queued bytes; a full queue reports
//! `WouldBlock` and a message larger than [`UNIX_SEQPACKET_MAX_MESSAGE`] is
//! `EMSGSIZE`. The two directions keep independent shutdown and close flags so
//! an endpoint observes EOF only after draining its queue.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_abi::Errno;
use kernel_abi::structs::Ucred;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use super::{UnixRights, err};

/// Messages queued per direction on one seqpacket connection.
pub const UNIX_SEQPACKET_MAX_MESSAGES: usize = 128;
/// Bytes queued per direction on one seqpacket connection.
pub const UNIX_SEQPACKET_CAPACITY: usize = 64 * 1024;
/// Largest single seqpacket message accepted by `send`.
pub const UNIX_SEQPACKET_MAX_MESSAGE: usize = 64 * 1024;

/// One endpoint of a [`SeqpacketChannel`].
pub(super) struct SeqpacketEnd {
    pub(super) channel: Arc<SeqpacketChannel>,
    pub(super) side: usize,
}

/// One dequeued seqpacket message plus its metadata.
pub(super) struct SeqpacketDequeue {
    pub(super) len: usize,
    pub(super) rights: Vec<UnixRights>,
    pub(super) creds: Ucred,
    pub(super) truncated: bool,
}

impl SeqpacketDequeue {
    fn eof() -> Self {
        Self {
            len: 0,
            rights: Vec::new(),
            creds: Ucred::default(),
            truncated: false,
        }
    }
}

struct Message {
    data: Vec<u8>,
    rights: Vec<UnixRights>,
    creds: Ucred,
}

struct ChannelState {
    queues: [VecDeque<Message>; 2],
    queued_bytes: [usize; 2],
    write_shutdown: [bool; 2],
    read_shutdown: [bool; 2],
    closed: [bool; 2],
}

/// Bidirectional bounded message queue shared by both connection endpoints.
pub(super) struct SeqpacketChannel {
    state: SpinLock<ChannelState>,
}

impl SeqpacketChannel {
    pub(super) fn new() -> Self {
        Self {
            state: SpinLock::new(ChannelState {
                queues: [VecDeque::new(), VecDeque::new()],
                queued_bytes: [0; 2],
                write_shutdown: [false; 2],
                read_shutdown: [false; 2],
                closed: [false; 2],
            }),
        }
    }

    /// Enqueue one whole message for the peer of `side`.
    pub(super) fn send(
        &self,
        side: usize,
        data: &[u8],
        rights: Vec<UnixRights>,
        creds: Ucred,
    ) -> KernelResult<usize> {
        if data.len() > UNIX_SEQPACKET_MAX_MESSAGE {
            return Err(err(Errno::EMSGSIZE));
        }
        let other = 1 - side;
        let mut state = self.state.lock();
        if state.closed[other] || state.write_shutdown[side] || state.read_shutdown[other] {
            return Err(err(Errno::EPIPE));
        }
        let fits_bytes = state.queued_bytes[other]
            .checked_add(data.len())
            .is_some_and(|total| total <= UNIX_SEQPACKET_CAPACITY);
        let full = state.queues[other].len() >= UNIX_SEQPACKET_MAX_MESSAGES || !fits_bytes;
        if full {
            return Err(KernelError::WouldBlock);
        }
        state.queued_bytes[other] += data.len();
        state.queues[other].push_back(Message {
            data: data.to_vec(),
            rights,
            creds,
        });
        Ok(data.len())
    }

    /// Consume one message destined to `side`, truncating to `buf`.
    ///
    /// `Ok(None)` means the queue is empty and the peer is still open;
    /// `Ok(Some(len == 0))` is either an empty message or EOF after a peer
    /// close/write shutdown, matching the stream queue contract.
    pub(super) fn recv_metadata(
        &self,
        side: usize,
        buf: &mut [u8],
    ) -> KernelResult<Option<SeqpacketDequeue>> {
        let message = {
            let mut state = self.state.lock();
            if state.read_shutdown[side] {
                return Ok(Some(SeqpacketDequeue::eof()));
            }
            if let Some(message) = state.queues[side].pop_front() {
                state.queued_bytes[side] -= message.data.len();
                message
            } else {
                let other = 1 - side;
                if state.closed[other] || state.write_shutdown[other] {
                    return Ok(Some(SeqpacketDequeue::eof()));
                }
                return Ok(None);
            }
        };
        let original = message.data.len();
        let len = buf.len().min(original);
        buf[..len].copy_from_slice(&message.data[..len]);
        Ok(Some(SeqpacketDequeue {
            len,
            rights: message.rights,
            creds: message.creds,
            truncated: original > len,
        }))
    }

    /// Copy the front message destined to `side` without consuming it.
    pub(super) fn peek(&self, side: usize, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        let state = self.state.lock();
        if state.read_shutdown[side] {
            return Ok(Some(0));
        }
        if let Some(message) = state.queues[side].front() {
            let len = buf.len().min(message.data.len());
            buf[..len].copy_from_slice(&message.data[..len]);
            return Ok(Some(len));
        }
        let other = 1 - side;
        if state.closed[other] || state.write_shutdown[other] {
            return Ok(Some(0));
        }
        Ok(None)
    }

    /// Consume one message destined to `side`, dropping its rights.
    pub(super) fn recv(&self, side: usize, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        let result = self.recv_metadata(side, buf)?;
        Ok(result.map(|dequeued| {
            drop(dequeued.rights);
            dequeued.len
        }))
    }

    /// Apply `shutdown(2)` semantics to one endpoint.
    pub(super) fn shutdown(&self, side: usize, how: u8) {
        let mut dropped: VecDeque<Message> = VecDeque::new();
        {
            let mut state = self.state.lock();
            if how == 0 || how == 2 {
                state.read_shutdown[side] = true;
                state.queued_bytes[side] = 0;
                dropped = core::mem::take(&mut state.queues[side]);
            }
            if how == 1 || how == 2 {
                state.write_shutdown[side] = true;
            }
        }
        drop(dropped);
    }

    /// Close one endpoint, discarding its unread incoming messages.
    pub(super) fn close(&self, side: usize) {
        let mut dropped: VecDeque<Message> = VecDeque::new();
        {
            let mut state = self.state.lock();
            if !state.closed[side] {
                state.closed[side] = true;
                state.queued_bytes[side] = 0;
                dropped = core::mem::take(&mut state.queues[side]);
            }
        }
        drop(dropped);
    }

    pub(super) fn readable(&self, side: usize) -> bool {
        let state = self.state.lock();
        state.read_shutdown[side]
            || !state.queues[side].is_empty()
            || state.closed[1 - side]
            || state.write_shutdown[1 - side]
    }

    pub(super) fn writable(&self, side: usize) -> bool {
        let state = self.state.lock();
        !state.write_shutdown[side]
            && !state.closed[1 - side]
            && !state.read_shutdown[1 - side]
            && state.queues[1 - side].len() < UNIX_SEQPACKET_MAX_MESSAGES
            && state.queued_bytes[1 - side] < UNIX_SEQPACKET_CAPACITY
    }

    pub(super) fn peer_closed(&self, side: usize) -> bool {
        let state = self.state.lock();
        state.closed[1 - side] || state.write_shutdown[1 - side]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unix::{UnixAddr, UnixSocket, UnixSocketType};
    use alloc::format;

    fn arc_right(value: u32) -> UnixRights {
        Arc::new(value)
    }

    fn path(name: &str) -> UnixAddr {
        UnixAddr::Path(format!("/run/kernel-net-seqpacket-{name}.sock"))
    }

    fn abstract_name(name: &str) -> UnixAddr {
        UnixAddr::Abstract(name.as_bytes().to_vec())
    }

    #[test]
    fn channel_preserves_boundaries_and_message_metadata() {
        let channel = SeqpacketChannel::new();
        let creds = Ucred {
            pid: 77,
            uid: 1000,
            gid: 1000,
        };
        let rights = alloc::vec![arc_right(9)];
        assert_eq!(channel.send(0, b"first", alloc::vec![], creds).unwrap(), 5);
        assert_eq!(channel.send(0, b"second", rights, creds).unwrap(), 6);

        let mut small = [0u8; 3];
        let first = channel.recv_metadata(1, &mut small).unwrap().unwrap();
        assert_eq!(first.len, 3);
        assert!(first.truncated);
        assert_eq!(&small, b"fir");

        let mut full = [0u8; 16];
        let second = channel.recv_metadata(1, &mut full).unwrap().unwrap();
        assert_eq!(second.len, 6);
        assert!(!second.truncated);
        assert_eq!(&full[..6], b"second");
        assert_eq!(second.creds, creds);
        assert_eq!(second.rights.len(), 1);
        assert!(channel.recv_metadata(1, &mut full).unwrap().is_none());
    }

    #[test]
    fn channel_backpressure_and_size_limit() {
        let channel = SeqpacketChannel::new();
        let creds = Ucred::default();
        for _ in 0..UNIX_SEQPACKET_MAX_MESSAGES {
            channel.send(0, b"x", Vec::new(), creds).unwrap();
        }
        assert!(!channel.writable(0));
        assert_eq!(
            channel.send(0, b"x", Vec::new(), creds).unwrap_err(),
            KernelError::WouldBlock
        );
        let mut byte = [0u8; 1];
        assert_eq!(channel.recv(1, &mut byte).unwrap(), Some(1));
        assert!(channel.writable(0));
        channel.send(0, b"y", Vec::new(), creds).unwrap();

        let big = alloc::vec![0u8; UNIX_SEQPACKET_MAX_MESSAGE + 1];
        assert_eq!(
            channel.send(0, &big, Vec::new(), creds).unwrap_err(),
            err(Errno::EMSGSIZE)
        );
    }

    #[test]
    fn channel_shutdown_and_close_semantics() {
        let channel = SeqpacketChannel::new();
        let creds = Ucred::default();
        channel.send(0, b"queued", Vec::new(), creds).unwrap();
        channel.shutdown(1, 0);
        let mut buf = [0u8; 8];
        assert_eq!(channel.recv(1, &mut buf).unwrap(), Some(0));
        assert_eq!(
            channel.send(0, b"late", Vec::new(), creds).unwrap_err(),
            err(Errno::EPIPE)
        );

        let channel = SeqpacketChannel::new();
        channel.send(0, b"queued", Vec::new(), creds).unwrap();
        channel.shutdown(0, 1);
        assert_eq!(channel.recv(1, &mut buf).unwrap(), Some(6));
        assert_eq!(channel.recv(1, &mut buf).unwrap(), Some(0));
        assert!(channel.peer_closed(1));
        assert_eq!(channel.recv(1, &mut buf).unwrap(), Some(0));

        let channel = SeqpacketChannel::new();
        channel.send(0, b"lost", Vec::new(), creds).unwrap();
        channel.close(1);
        assert_eq!(channel.recv(0, &mut buf).unwrap(), Some(0));
        assert_eq!(
            channel.send(0, b"x", Vec::new(), creds).unwrap_err(),
            err(Errno::EPIPE)
        );
    }

    #[test]
    fn socket_pair_preserves_message_boundaries_and_eof() {
        let (left, right) = UnixSocket::pair(UnixSocketType::Seqpacket);
        assert_eq!(left.kind(), UnixSocketType::Seqpacket);
        assert!(left.is_connected());
        assert!(right.is_connected());

        assert_eq!(left.send(b"one").unwrap(), 3);
        assert_eq!(left.send(b"two").unwrap(), 3);
        let mut buf = [0u8; 2];
        assert_eq!(right.recv(&mut buf).unwrap(), Some(2));
        assert_eq!(&buf, b"on");
        let mut buf = [0u8; 8];
        assert_eq!(right.recv(&mut buf).unwrap(), Some(3));
        assert_eq!(&buf[..3], b"two");
        assert_eq!(right.recv(&mut buf).unwrap(), None);

        right.set_nonblock(true);
        assert!(right.nonblock());
        assert_eq!(right.recv(&mut buf).unwrap(), None);

        let received = {
            let first = left.send_with_creds(b"meta", Ucred::default()).unwrap();
            assert_eq!(first, 4);
            right.recv_with_metadata(&mut buf).unwrap().unwrap()
        };
        assert_eq!(received.len, 4);
        assert_eq!(received.source, None);
        assert!(received.rights.is_empty());

        drop(left);
        assert!(right.readable());
        assert!(right.hangup());
        assert!(!right.writable());
        assert_eq!(right.recv(&mut buf).unwrap(), Some(0));
    }

    #[test]
    fn socket_pair_carries_rights_per_message() {
        let (left, right) = UnixSocket::pair(UnixSocketType::Seqpacket);
        let rights = alloc::vec![arc_right(11), arc_right(22)];
        left.send_with_creds_rights(b"r", Ucred::default(), rights)
            .unwrap();
        left.send(b"plain").unwrap();
        let mut buf = [0u8; 16];
        let first = right.recv_with_metadata(&mut buf).unwrap().unwrap();
        assert_eq!(first.len, 1);
        assert_eq!(first.rights.len(), 2);
        let second = right.recv_with_metadata(&mut buf).unwrap().unwrap();
        assert_eq!(second.len, 5);
        assert!(second.rights.is_empty());
    }

    #[test]
    fn pathname_seqpacket_listen_connect_accept_roundtrip() {
        let server = UnixSocket::new(UnixSocketType::Seqpacket);
        let name = path("path");
        assert_eq!(server.listen(4), Err(err(Errno::EINVAL)));
        server.bind(name.clone()).unwrap();
        server.listen(4).unwrap();
        assert!(server.is_listening());
        assert_eq!(server.local_addr(), Some(name.clone()));

        let client = UnixSocket::new(UnixSocketType::Seqpacket);
        assert_eq!(client.send(b"before").unwrap_err(), err(Errno::ENOTCONN));
        client.connect(&name).unwrap();
        assert!(client.is_connected());
        assert_eq!(client.peer_addr(), Some(name.clone()));

        let accepted = server.accept().unwrap().expect("queued connection");
        assert_eq!(accepted.local_addr(), Some(name));
        assert!(accepted.is_connected());

        client.send(b"hello").unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(accepted.recv(&mut buf).unwrap(), Some(5));
        assert_eq!(&buf[..5], b"hello");
        accepted.send(b"world").unwrap();
        assert_eq!(client.recv(&mut buf).unwrap(), Some(5));
        assert_eq!(&buf[..5], b"world");

        drop(client);
        assert_eq!(accepted.recv(&mut buf).unwrap(), Some(0));
        drop(accepted);
        assert!(server.accept().unwrap().is_none());
    }

    #[test]
    fn abstract_seqpacket_and_backlog_errors() {
        let server = UnixSocket::new(UnixSocketType::Seqpacket);
        let name = abstract_name("seqpacket-abstract");
        server.bind(name.clone()).unwrap();
        server.listen(1).unwrap();

        let first = UnixSocket::new(UnixSocketType::Seqpacket);
        first.connect(&name).unwrap();
        let second = UnixSocket::new(UnixSocketType::Seqpacket);
        assert_eq!(second.connect(&name).unwrap_err(), err(Errno::EAGAIN));

        let accepted = server.accept().unwrap().expect("first connection");
        accepted.send(b"abs").unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(first.recv(&mut buf).unwrap(), Some(3));
        assert_eq!(&buf[..3], b"abs");

        drop(accepted);
        second.connect(&name).unwrap();
        assert!(server.accept().unwrap().is_some());
    }

    #[test]
    fn seqpacket_type_and_state_errors() {
        let stream = UnixSocket::new(UnixSocketType::Stream);
        let name = path("type-stream");
        stream.bind(name.clone()).unwrap();
        stream.listen(2).unwrap();
        let seqpacket = UnixSocket::new(UnixSocketType::Seqpacket);
        assert_eq!(
            seqpacket.connect(&name).unwrap_err(),
            err(Errno::EPROTOTYPE)
        );

        let datagram = UnixSocket::new(UnixSocketType::Datagram);
        let dgram_name = path("type-dgram");
        datagram.bind(dgram_name.clone()).unwrap();
        assert_eq!(datagram.listen(2), Err(err(Errno::EOPNOTSUPP)));
        assert_eq!(
            seqpacket.connect(&dgram_name).unwrap_err(),
            err(Errno::EPROTOTYPE)
        );
        assert_eq!(
            seqpacket.send_to(&dgram_name, b"x").unwrap_err(),
            err(Errno::EOPNOTSUPP)
        );

        let missing = UnixSocket::new(UnixSocketType::Seqpacket);
        assert_eq!(
            missing.connect(&path("missing")).unwrap_err(),
            err(Errno::ECONNREFUSED)
        );
        assert_eq!(missing.accept().err(), Some(err(Errno::EINVAL)));
        assert_eq!(missing.shutdown(0).unwrap_err(), err(Errno::ENOTCONN));
        assert_eq!(missing.send(b"x").unwrap_err(), err(Errno::ENOTCONN));

        let unbound = UnixSocket::new(UnixSocketType::Seqpacket);
        assert_eq!(unbound.listen(2), Err(err(Errno::EINVAL)));
        let bound = UnixSocket::new(UnixSocketType::Seqpacket);
        let rebound = path("rebind");
        assert_eq!(bound.bind(rebound.clone()), Ok(()));
        assert_eq!(bound.bind(rebound), Err(err(Errno::EINVAL)));
    }

    #[test]
    fn seqpacket_shutdown_wakes_peer_readiness() {
        let (left, right) = UnixSocket::pair(UnixSocketType::Seqpacket);
        assert!(!right.readable());
        assert!(right.writable());
        left.send(b"x").unwrap();
        assert!(right.readable());
        left.shutdown(1).unwrap();
        assert!(right.hangup());
        let mut buf = [0u8; 1];
        assert_eq!(right.recv(&mut buf).unwrap(), Some(1));
        assert_eq!(right.recv(&mut buf).unwrap(), Some(0));

        right.shutdown(0).unwrap();
        assert_eq!(left.send(b"y").unwrap_err(), err(Errno::EPIPE));
    }
}
