//! `AF_UNIX` sockets: connected pairs, pathname and abstract namespaces.
//!
//! The module implements the local-socket state that the IPv4 stack does not
//! model. `SOCK_STREAM` sockets carry a bounded bidirectional byte channel;
//! `SOCK_DGRAM` sockets deliver whole datagrams into a bounded per-socket
//! queue. Pathname (`/run/systemd/private`) and abstract (leading NUL) names
//! share one registry: binding publishes a weak reference, stale entries are
//! pruned on lookup/bind and the last `Drop` unregisters the name.
//!
//! Pathname sockets do not create a filesystem node; the registry is the
//! kernel-side namespace. A later phase can materialize the inode when the VFS
//! grows `S_IFSOCK` nodes. Datagrams keep message boundaries and carry the
//! explicit sender `Ucred` passed through `send_with_creds`/
//! `send_to_with_creds` (the plain `send`/`send_to` methods store the default
//! zero credentials) plus opaque [`UnixRights`] handles through the `*_rights`
//! variants; `recv_with_metadata` returns the source address, credentials,
//! rights, byte count and datagram truncation. Streams expose a bounded byte
//! channel and attach rights and sender credentials to the first byte of the
//! first segment consumed by a read; later segments carrying rights are
//! deferred so their metadata is not lost. `SO_PASSCRED` gating and shared descriptor install
//! live in the `kernel` wrapper; `SO_PEERCRED` reads the owner/peer `Ucred`
//! tracked here (zero when unknown).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;

use kernel_abi::Errno;
use kernel_abi::structs::Ucred;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

#[cfg(test)]
mod addr_tests;
#[cfg(test)]
mod groups_tests;
mod seqpacket;

use seqpacket::{SeqpacketChannel, SeqpacketEnd};
pub use seqpacket::{
    UNIX_SEQPACKET_CAPACITY, UNIX_SEQPACKET_MAX_MESSAGE, UNIX_SEQPACKET_MAX_MESSAGES,
};

/// `AF_UNIX`.
pub const AF_UNIX: u16 = 1;
/// `sizeof(sun_path)` in Linux's `struct sockaddr_un`.
pub const UNIX_PATH_MAX: usize = 108;
/// `sizeof(struct sockaddr_un)`: two-byte family plus `sun_path`.
pub const SOCKADDR_UN_LEN: usize = 2 + UNIX_PATH_MAX;
/// Bytes a stream channel buffers per direction.
pub const UNIX_STREAM_CAPACITY: usize = 64 * 1024;
/// Datagrams queued per receiving socket.
pub const UNIX_DATAGRAM_MAX: usize = 128;
/// Largest single datagram.
pub const UNIX_DATAGRAM_SIZE: usize = 64 * 1024;
/// Upper bound for `listen(2)` backlogs.
pub const UNIX_MAX_BACKLOG: usize = 128;

/// Local socket address.
///
/// `Path` is a regular NUL-terminated filesystem path without the terminator;
/// `Abstract` is the byte string that follows the leading NUL of the abstract
/// namespace and may contain embedded NULs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnixAddr {
    /// Filesystem pathname address (without the trailing NUL).
    Path(String),
    /// Abstract namespace address (without the leading NUL).
    Abstract(Vec<u8>),
}

/// Socket semantics selected by `socket(2)`/`socketpair(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixSocketType {
    /// `SOCK_STREAM`.
    Stream,
    /// `SOCK_DGRAM`.
    Datagram,
    /// `SOCK_SEQPACKET`.
    Seqpacket,
}

/// Opaque per-message ancillary handles carried by the `AF_UNIX` queues.
///
/// The kernel layer stores an `Arc` to a payload whose `Drop` releases any
/// shared descriptor references; this crate only moves the handle with the
/// data so dropped/truncated messages never leak it.
pub type UnixRights = Arc<dyn Any + Send + Sync>;

/// One received `AF_UNIX` message with its ancillary metadata.
pub struct UnixReceived {
    /// Sender address for datagrams, `None` for streams.
    pub source: Option<UnixAddr>,
    /// Sender credentials of the first byte (stream) or datagram sender.
    pub creds: Ucred,
    /// `SCM_RIGHTS` payload handles attached by the sender.
    pub rights: Vec<UnixRights>,
    /// Bytes copied into the caller buffer.
    pub len: usize,
    /// Whether the datagram payload was longer than the caller buffer.
    pub truncated: bool,
}

fn err(errno: Errno) -> KernelError {
    KernelError::Abi(errno)
}

/// Decode `struct sockaddr_un` bytes into an address.
///
/// `bytes` must be exactly the `addrlen` supplied by userspace, starting with
/// `sun_family`. `len <= offsetof(sun_path)` and lengths above
/// [`SOCKADDR_UN_LEN`] are `EINVAL`; a different family is `EAFNOSUPPORT`.
/// Pathname addresses stop at the first NUL inside the supplied length, or use
/// every supplied `sun_path` byte when the caller omits the terminator (Linux
/// accepts both forms); they must be non-empty and valid UTF-8 (the rest of
/// the kernel works with `String` paths). Abstract names use every byte after
/// the leading NUL.
pub fn decode_addr(bytes: &[u8]) -> KernelResult<UnixAddr> {
    if bytes.len() < 3 || bytes.len() > SOCKADDR_UN_LEN {
        return Err(err(Errno::EINVAL));
    }
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    if family != AF_UNIX {
        return Err(err(Errno::EAFNOSUPPORT));
    }
    if bytes[2] == 0 {
        return Ok(UnixAddr::Abstract(bytes[3..].to_vec()));
    }
    let path = &bytes[2..];
    let length = path
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(path.len());
    if length == 0 {
        return Err(err(Errno::EINVAL));
    }
    let path = core::str::from_utf8(&path[..length]).map_err(|_| err(Errno::EINVAL))?;
    Ok(UnixAddr::Path(String::from(path)))
}

/// Encode an address as `struct sockaddr_un` bytes plus the address length.
///
/// `None` is the unnamed address (`AF_UNIX` only, length 2), which is what
/// `getsockname` reports before `bind` and what `recvfrom` reports for an
/// unbound sender. Over-long names are truncated to the ABI limit; callers
/// validate user-supplied addresses before storing them.
pub fn encode_addr(addr: Option<&UnixAddr>) -> ([u8; SOCKADDR_UN_LEN], usize) {
    let mut bytes = [0u8; SOCKADDR_UN_LEN];
    bytes[0..2].copy_from_slice(&AF_UNIX.to_ne_bytes());
    match addr {
        None => (bytes, 2),
        Some(UnixAddr::Path(path)) => {
            let length = path.len().min(UNIX_PATH_MAX - 1);
            bytes[2..2 + length].copy_from_slice(&path.as_bytes()[..length]);
            (bytes, 2 + length + 1)
        }
        Some(UnixAddr::Abstract(name)) => {
            let length = name.len().min(UNIX_PATH_MAX - 1);
            bytes[3..3 + length].copy_from_slice(&name[..length]);
            (bytes, 3 + length)
        }
    }
}

/// One bound name -> socket mapping.
///
/// Weak entries keep a closed socket from squatting on its name; a stale
/// entry is pruned lazily by `lookup` and `bind`.
static REGISTRY: SpinLock<BTreeMap<UnixAddr, Weak<Inner>>> = SpinLock::new(BTreeMap::new());

fn lookup(addr: &UnixAddr) -> Option<Arc<Inner>> {
    let mut registry = REGISTRY.lock();
    let weak = registry.get(addr)?.clone();
    match weak.upgrade() {
        Some(inner) => Some(inner),
        None => {
            registry.remove(addr);
            None
        }
    }
}

fn unregister(addr: &UnixAddr) {
    let mut registry = REGISTRY.lock();
    if registry
        .get(addr)
        .is_some_and(|weak| weak.upgrade().is_none())
    {
        registry.remove(addr);
    }
}

/// Drop the pathname registry entry for a filesystem path that was unlinked.
///
/// Linux keeps a live socket bound to an unlinked pathname unreachable by name
/// while the inode is gone; removing the registry entry here lets a later
/// `bind(2)` recreate the node and register a fresh socket immediately, even
/// if the old socket has not been closed yet.
pub fn remove_registered_path(path: &str) {
    let mut registry = REGISTRY.lock();
    registry.remove(&UnixAddr::Path(String::from(path)));
}

/// Move a bound pathname socket's registry entry when its VFS inode is
/// renamed (for example Qt's `QLocalServer` binds a temporary node and
/// renames it into place).
pub fn rename_registered_path(old_path: &str, new_path: &str) {
    let old = UnixAddr::Path(String::from(old_path));
    let new = UnixAddr::Path(String::from(new_path));
    if old == new {
        return;
    }
    let mut registry = REGISTRY.lock();
    let Some(weak) = registry.remove(&old) else {
        return;
    };
    // The destination inode is replaced if it was a live socket; its name is
    // no longer reachable, so drop any stale entry under the new path.
    registry.remove(&new);
    if let Some(inner) = weak.upgrade() {
        {
            let mut state = inner.state.lock();
            if matches!(state.local, Some(UnixAddr::Path(_))) {
                state.local = Some(new.clone());
            }
        }
        registry.insert(new, weak);
    }
}

struct Inner {
    kind: UnixSocketType,
    state: SpinLock<State>,
}

impl Inner {
    fn new(kind: UnixSocketType) -> Self {
        Self {
            kind,
            state: SpinLock::new(State::new(kind)),
        }
    }

    fn stream(
        local: Option<UnixAddr>,
        peer: Option<UnixAddr>,
        channel: Arc<StreamChannel>,
        side: usize,
    ) -> Self {
        let mut state = State::new(UnixSocketType::Stream);
        state.local = local;
        state.peer = peer;
        state.stream = Some(StreamEnd { channel, side });
        Self {
            kind: UnixSocketType::Stream,
            state: SpinLock::new(state),
        }
    }

    fn seqpacket(
        local: Option<UnixAddr>,
        peer: Option<UnixAddr>,
        channel: Arc<SeqpacketChannel>,
        side: usize,
    ) -> Self {
        let mut state = State::new(UnixSocketType::Seqpacket);
        state.local = local;
        state.peer = peer;
        state.seqpacket = Some(SeqpacketEnd { channel, side });
        Self {
            kind: UnixSocketType::Seqpacket,
            state: SpinLock::new(state),
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        let state = self.state.lock();
        if state.registered
            && let Some(local) = &state.local
        {
            unregister(local);
        }
        if let Some(end) = &state.stream {
            end.channel.close(end.side);
        }
        if let Some(end) = &state.seqpacket {
            end.channel.close(end.side);
        }
    }
}

struct State {
    local: Option<UnixAddr>,
    peer: Option<UnixAddr>,
    registered: bool,
    nonblock: bool,
    owner_creds: Ucred,
    peer_creds: Ucred,
    owner_groups: Vec<u32>,
    peer_groups: Vec<u32>,
    peer_known: bool,
    listener: Option<Listener>,
    stream: Option<StreamEnd>,
    seqpacket: Option<SeqpacketEnd>,
    datagram: Option<Datagram>,
}

impl State {
    fn new(kind: UnixSocketType) -> Self {
        Self {
            local: None,
            peer: None,
            registered: false,
            nonblock: false,
            owner_creds: Ucred::default(),
            peer_creds: Ucred::default(),
            owner_groups: Vec::new(),
            peer_groups: Vec::new(),
            peer_known: false,
            listener: None,
            stream: None,
            seqpacket: None,
            datagram: (kind == UnixSocketType::Datagram).then(Datagram::new),
        }
    }
}

struct Listener {
    backlog: usize,
    pending: VecDeque<Arc<Inner>>,
}

struct StreamEnd {
    channel: Arc<StreamChannel>,
    side: usize,
}

struct Datagram {
    rx: VecDeque<Envelope>,
    peer: Option<Weak<Inner>>,
    connected: bool,
}

impl Datagram {
    fn new() -> Self {
        Self {
            rx: VecDeque::new(),
            peer: None,
            connected: false,
        }
    }
}

struct Envelope {
    source: Option<UnixAddr>,
    creds: Ucred,
    rights: Vec<UnixRights>,
    data: Vec<u8>,
}

struct StreamSegment {
    data: Vec<u8>,
    rights: Vec<UnixRights>,
    creds: Ucred,
}

struct StreamChannel {
    state: SpinLock<ChannelState>,
}

struct ChannelState {
    queues: [VecDeque<StreamSegment>; 2],
    queued: [usize; 2],
    write_shutdown: [bool; 2],
    read_shutdown: [bool; 2],
    closed: [bool; 2],
}

impl StreamChannel {
    fn new() -> Self {
        Self {
            state: SpinLock::new(ChannelState {
                queues: [VecDeque::new(), VecDeque::new()],
                queued: [0; 2],
                write_shutdown: [false; 2],
                read_shutdown: [false; 2],
                closed: [false; 2],
            }),
        }
    }

    /// Queue `data` for the peer of `side`, returning the accepted prefix.
    fn send(
        &self,
        side: usize,
        data: &[u8],
        rights: Vec<UnixRights>,
        creds: Ucred,
    ) -> KernelResult<usize> {
        let other = 1 - side;
        let mut state = self.state.lock();
        if state.closed[other] || state.write_shutdown[side] || state.read_shutdown[other] {
            drop(state);
            return Err(err(Errno::EPIPE));
        }
        if data.is_empty() {
            drop(state);
            return Ok(0);
        }
        let space = UNIX_STREAM_CAPACITY.saturating_sub(state.queued[other]);
        if space == 0 {
            drop(state);
            return Err(KernelError::WouldBlock);
        }
        let take = data.len().min(space);
        state.queues[other].push_back(StreamSegment {
            data: data[..take].to_vec(),
            rights,
            creds,
        });
        state.queued[other] += take;
        Ok(take)
    }

    /// Pop up to `buf.len()` bytes destined to `side` together with the
    /// rights and sender credentials attached to the first byte of this read.
    ///
    /// `Ok(None)` means the queue is empty and the peer is still open;
    /// `Ok(Some((0, ...)))` is EOF after a peer close or write shutdown.
    fn recv_with_rights(
        &self,
        side: usize,
        buf: &mut [u8],
    ) -> KernelResult<Option<(usize, Vec<UnixRights>, Ucred)>> {
        let mut state = self.state.lock();
        if state.read_shutdown[side] {
            return Ok(Some((0, Vec::new(), Ucred::default())));
        }
        if state.queued[side] == 0 {
            if state.closed[1 - side] || state.write_shutdown[1 - side] {
                return Ok(Some((0, Vec::new(), Ucred::default())));
            }
            return Ok(None);
        }
        let mut rights = Vec::new();
        let mut creds = None;
        let mut copied = 0;
        while copied < buf.len() {
            let finished;
            let take;
            {
                let Some(front) = state.queues[side].front_mut() else {
                    break;
                };
                if !front.rights.is_empty() {
                    // Ancillary data belongs to the first byte. If an earlier
                    // segment already supplied bytes, defer this segment so its
                    // rights reach the next read instead of being lost.
                    if copied > 0 {
                        break;
                    }
                    rights.append(&mut front.rights);
                }
                if front.data.is_empty() {
                    state.queues[side].pop_front();
                    continue;
                }
                if creds.is_none() {
                    creds = Some(front.creds);
                }
                take = (buf.len() - copied).min(front.data.len());
                buf[copied..copied + take].copy_from_slice(&front.data[..take]);
                finished = take == front.data.len();
                if !finished {
                    front.data.drain(..take);
                }
            }
            copied += take;
            state.queued[side] -= take;
            if finished {
                state.queues[side].pop_front();
            }
        }
        Ok(Some((copied, rights, creds.unwrap_or_default())))
    }

    /// Copy up to `buf.len()` queued bytes without consuming them.
    fn peek(&self, side: usize, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        let state = self.state.lock();
        if state.read_shutdown[side] {
            return Ok(Some(0));
        }
        if state.queued[side] == 0 {
            if state.closed[1 - side] || state.write_shutdown[1 - side] {
                return Ok(Some(0));
            }
            return Ok(None);
        }
        let mut copied = 0;
        for segment in state.queues[side].iter() {
            if copied >= buf.len() {
                break;
            }
            let take = (buf.len() - copied).min(segment.data.len());
            buf[copied..copied + take].copy_from_slice(&segment.data[..take]);
            copied += take;
        }
        Ok(Some(copied))
    }

    /// Pop up to `buf.len()` bytes destined to `side`, dropping any rights.
    fn recv(&self, side: usize, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        let result = self.recv_with_rights(side, buf)?;
        Ok(result.map(|(copied, rights, _creds)| {
            drop(rights);
            copied
        }))
    }

    fn shutdown(&self, side: usize, how: u8) {
        let mut dropped: VecDeque<StreamSegment> = VecDeque::new();
        {
            let mut state = self.state.lock();
            if how == 0 || how == 2 {
                state.read_shutdown[side] = true;
                state.queued[side] = 0;
                dropped = core::mem::take(&mut state.queues[side]);
            }
            if how == 1 || how == 2 {
                state.write_shutdown[side] = true;
            }
        }
        drop(dropped);
    }

    fn close(&self, side: usize) {
        let mut dropped: VecDeque<StreamSegment> = VecDeque::new();
        {
            let mut state = self.state.lock();
            if !state.closed[side] {
                state.closed[side] = true;
                state.queued[side] = 0;
                dropped = core::mem::take(&mut state.queues[side]);
            }
        }
        drop(dropped);
    }

    fn readable(&self, side: usize) -> bool {
        let state = self.state.lock();
        state.read_shutdown[side]
            || state.queued[side] > 0
            || state.closed[1 - side]
            || state.write_shutdown[1 - side]
    }

    fn writable(&self, side: usize) -> bool {
        let state = self.state.lock();
        !state.write_shutdown[side]
            && !state.closed[1 - side]
            && !state.read_shutdown[1 - side]
            && state.queued[1 - side] < UNIX_STREAM_CAPACITY
    }

    fn peer_closed(&self, side: usize) -> bool {
        let state = self.state.lock();
        state.closed[1 - side] || state.write_shutdown[1 - side]
    }
}

fn deliver(
    target: &Arc<Inner>,
    source: Option<UnixAddr>,
    creds: Ucred,
    data: &[u8],
    rights: Vec<UnixRights>,
) -> KernelResult<usize> {
    if data.len() > UNIX_DATAGRAM_SIZE {
        return Err(err(Errno::EMSGSIZE));
    }
    let mut state = target.state.lock();
    let Some(datagram) = state.datagram.as_mut() else {
        drop(state);
        return Err(err(Errno::ECONNREFUSED));
    };
    if datagram.rx.len() >= UNIX_DATAGRAM_MAX {
        drop(state);
        return Err(KernelError::WouldBlock);
    }
    datagram.rx.push_back(Envelope {
        source,
        creds,
        rights,
        data: data.to_vec(),
    });
    Ok(data.len())
}

fn copy_datagram(buf: &mut [u8], data: &[u8]) -> usize {
    let length = buf.len().min(data.len());
    buf[..length].copy_from_slice(&data[..length]);
    length
}

/// One endpoint of an `AF_UNIX` socket.
///
/// The handle is cheap to clone for descriptor duplication; both clones refer
/// to the same local address, queues and peer. `Drop` closes the endpoint and
/// unregisters its bound name.
pub struct UnixSocket {
    inner: Arc<Inner>,
}

impl UnixSocket {
    /// Create an unbound, unconnected socket.
    pub fn new(kind: UnixSocketType) -> Self {
        Self {
            inner: Arc::new(Inner::new(kind)),
        }
    }

    /// Create a connected pair, the object behind `socketpair(2)`.
    pub fn pair(kind: UnixSocketType) -> (Self, Self) {
        let (first, second) = match kind {
            UnixSocketType::Stream => {
                let channel = Arc::new(StreamChannel::new());
                let first = Self {
                    inner: Arc::new(Inner::stream(None, None, Arc::clone(&channel), 0)),
                };
                let second = Self {
                    inner: Arc::new(Inner::stream(None, None, channel, 1)),
                };
                (first, second)
            }
            UnixSocketType::Seqpacket => {
                let channel = Arc::new(SeqpacketChannel::new());
                let first = Self {
                    inner: Arc::new(Inner::seqpacket(None, None, Arc::clone(&channel), 0)),
                };
                let second = Self {
                    inner: Arc::new(Inner::seqpacket(None, None, channel, 1)),
                };
                (first, second)
            }
            UnixSocketType::Datagram => {
                let first = Self::new(kind);
                let second = Self::new(kind);
                if let Some(datagram) = first.inner.state.lock().datagram.as_mut() {
                    datagram.peer = Some(Arc::downgrade(&second.inner));
                    datagram.connected = true;
                }
                if let Some(datagram) = second.inner.state.lock().datagram.as_mut() {
                    datagram.peer = Some(Arc::downgrade(&first.inner));
                    datagram.connected = true;
                }
                (first, second)
            }
        };
        first.inner.state.lock().peer_known = true;
        second.inner.state.lock().peer_known = true;
        (first, second)
    }

    /// Socket type selected at creation.
    pub fn kind(&self) -> UnixSocketType {
        self.inner.kind
    }

    /// Whether blocking operations should report `EAGAIN` instead of waiting.
    pub fn nonblock(&self) -> bool {
        self.inner.state.lock().nonblock
    }

    /// Store the descriptor's `O_NONBLOCK`/`SOCK_NONBLOCK` state.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.inner.state.lock().nonblock = nonblock;
    }

    /// Bound local address, or `None` for an unnamed socket.
    pub fn local_addr(&self) -> Option<UnixAddr> {
        self.inner.state.lock().local.clone()
    }

    /// Peer address recorded by `connect`/`accept`, or `None` when unnamed.
    pub fn peer_addr(&self) -> Option<UnixAddr> {
        self.inner.state.lock().peer.clone()
    }

    /// Whether the socket completed `connect` (stream) or has a datagram peer.
    pub fn is_connected(&self) -> bool {
        let state = self.inner.state.lock();
        match self.inner.kind {
            UnixSocketType::Stream => state.stream.is_some(),
            UnixSocketType::Seqpacket => state.seqpacket.is_some(),
            UnixSocketType::Datagram => state
                .datagram
                .as_ref()
                .is_some_and(|datagram| datagram.connected),
        }
    }

    /// Whether `listen(2)` put the stream in passive mode.
    pub fn is_listening(&self) -> bool {
        self.inner.state.lock().listener.is_some()
    }

    /// Bind a pathname or abstract name.
    ///
    /// A second live socket on the same name is `EADDRINUSE`; stale registry
    /// entries left by a closed socket are pruned first. Binding an already
    /// bound or connected socket is `EINVAL`.
    pub fn bind(&self, addr: UnixAddr) -> KernelResult<()> {
        {
            let state = self.inner.state.lock();
            if state.local.is_some()
                || state.stream.is_some()
                || state.seqpacket.is_some()
                || state.listener.is_some()
            {
                return Err(err(Errno::EINVAL));
            }
        }
        let mut registry = REGISTRY.lock();
        if let Some(existing) = registry.get(&addr) {
            if existing.upgrade().is_some() {
                return Err(err(Errno::EADDRINUSE));
            }
            registry.remove(&addr);
        }
        registry.insert(addr.clone(), Arc::downgrade(&self.inner));
        drop(registry);
        let mut state = self.inner.state.lock();
        state.local = Some(addr);
        state.registered = true;
        Ok(())
    }

    /// Put a bound connection-oriented socket (`SOCK_STREAM` or
    /// `SOCK_SEQPACKET`) in passive mode.
    ///
    /// Datagram sockets are `EOPNOTSUPP`; an unbound socket is `EINVAL`, as in
    /// this phase the attacker-controlled abstract autobind is not modelled.
    pub fn listen(&self, backlog: usize) -> KernelResult<()> {
        if !matches!(
            self.kind(),
            UnixSocketType::Stream | UnixSocketType::Seqpacket
        ) {
            return Err(err(Errno::EOPNOTSUPP));
        }
        let mut state = self.inner.state.lock();
        if state.listener.is_some() {
            return Ok(());
        }
        if state.stream.is_some() || state.seqpacket.is_some() {
            return Err(err(Errno::EINVAL));
        }
        if state.local.is_none() {
            return Err(err(Errno::EINVAL));
        }
        state.listener = Some(Listener {
            backlog: backlog.clamp(1, UNIX_MAX_BACKLOG),
            pending: VecDeque::new(),
        });
        Ok(())
    }

    /// Connect to a bound name using default credentials.
    pub fn connect(&self, addr: &UnixAddr) -> KernelResult<()> {
        self.connect_with_creds(addr, Ucred::default())
    }

    /// Connect to a bound name reporting `creds` to the accepting peer.
    ///
    /// Stream sockets need a live listener and succeed immediately, queueing
    /// the server endpoint for `accept`; a missing listener is
    /// `ECONNREFUSED` and a full backlog is `EAGAIN` (the syscall is
    /// synchronous in this phase). Datagram sockets only record the peer.
    pub fn connect_with_creds(&self, addr: &UnixAddr, creds: Ucred) -> KernelResult<()> {
        self.connect_with_creds_and_groups(addr, creds, &[])
    }

    /// Connect to a bound name reporting `creds` and supplementary `groups`.
    pub fn connect_with_creds_and_groups(
        &self,
        addr: &UnixAddr,
        creds: Ucred,
        groups: &[u32],
    ) -> KernelResult<()> {
        match self.kind() {
            UnixSocketType::Stream => self.connect_stream(addr, creds, groups),
            UnixSocketType::Seqpacket => self.connect_seqpacket(addr, creds, groups),
            UnixSocketType::Datagram => self.connect_datagram(addr),
        }
    }

    /// Store the credentials of the process that created/bound this socket.
    pub fn set_owner_creds(&self, creds: Ucred) {
        self.inner.state.lock().owner_creds = creds;
    }

    /// Store the supplementary groups of the process that created this socket.
    pub fn set_owner_groups(&self, groups: &[u32]) {
        self.inner.state.lock().owner_groups = groups.to_vec();
    }

    /// Store the credentials reported by `SO_PEERCRED` for this endpoint.
    pub fn set_peer_creds(&self, creds: Ucred) {
        self.inner.state.lock().peer_creds = creds;
    }

    /// Store the peer credentials and supplementary groups and mark the peer
    /// identity as known for `SO_PEERGROUPS`.
    pub fn set_peer_identity(&self, creds: Ucred, groups: &[u32]) {
        let mut state = self.inner.state.lock();
        state.peer_creds = creds;
        state.peer_groups = groups.to_vec();
        state.peer_known = true;
    }

    /// Credentials of the known peer for `SO_PEERCRED` (zero when unknown).
    pub fn peer_creds(&self) -> Ucred {
        self.inner.state.lock().peer_creds
    }

    /// Supplementary groups of the known peer, or `None` when no peer
    /// identity was recorded for this endpoint (`SO_PEERGROUPS` reports
    /// `ENOTCONN` in that case).
    pub fn peer_groups(&self) -> Option<Vec<u32>> {
        let state = self.inner.state.lock();
        state.peer_known.then(|| state.peer_groups.clone())
    }

    fn connect_stream(&self, addr: &UnixAddr, creds: Ucred, groups: &[u32]) -> KernelResult<()> {
        let client_local = {
            let state = self.inner.state.lock();
            if state.stream.is_some() {
                return Err(err(Errno::EISCONN));
            }
            if state.listener.is_some() {
                return Err(err(Errno::EINVAL));
            }
            state.local.clone()
        };
        let target = lookup(addr).ok_or(err(Errno::ECONNREFUSED))?;
        if target.kind != UnixSocketType::Stream {
            return Err(err(Errno::EPROTOTYPE));
        }
        let channel = Arc::new(StreamChannel::new());
        let server_creds;
        let server_groups;
        {
            let mut target_state = target.state.lock();
            let server_local = target_state.local.clone();
            server_creds = target_state.owner_creds;
            server_groups = target_state.owner_groups.clone();
            let Some(listener) = target_state.listener.as_mut() else {
                return Err(err(Errno::ECONNREFUSED));
            };
            if listener.pending.len() >= listener.backlog {
                return Err(err(Errno::EAGAIN));
            }
            let server = Arc::new(Inner::stream(
                server_local,
                client_local,
                Arc::clone(&channel),
                1,
            ));
            {
                let mut server_state = server.state.lock();
                server_state.peer_creds = creds;
                server_state.peer_groups = groups.to_vec();
                server_state.peer_known = true;
            }
            listener.pending.push_back(server);
        }
        let mut state = self.inner.state.lock();
        if state.stream.is_some() {
            return Err(err(Errno::EISCONN));
        }
        state.stream = Some(StreamEnd { channel, side: 0 });
        state.peer = Some(addr.clone());
        state.peer_creds = server_creds;
        state.peer_groups = server_groups;
        state.peer_known = true;
        Ok(())
    }

    fn connect_seqpacket(&self, addr: &UnixAddr, creds: Ucred, groups: &[u32]) -> KernelResult<()> {
        let client_local = {
            let state = self.inner.state.lock();
            if state.seqpacket.is_some() {
                return Err(err(Errno::EISCONN));
            }
            if state.listener.is_some() {
                return Err(err(Errno::EINVAL));
            }
            state.local.clone()
        };
        let target = lookup(addr).ok_or(err(Errno::ECONNREFUSED))?;
        if target.kind != UnixSocketType::Seqpacket {
            return Err(err(Errno::EPROTOTYPE));
        }
        let channel = Arc::new(SeqpacketChannel::new());
        let server_creds;
        let server_groups;
        {
            let mut target_state = target.state.lock();
            let server_local = target_state.local.clone();
            server_creds = target_state.owner_creds;
            server_groups = target_state.owner_groups.clone();
            let Some(listener) = target_state.listener.as_mut() else {
                return Err(err(Errno::ECONNREFUSED));
            };
            if listener.pending.len() >= listener.backlog {
                return Err(err(Errno::EAGAIN));
            }
            let server = Arc::new(Inner::seqpacket(
                server_local,
                client_local,
                Arc::clone(&channel),
                1,
            ));
            {
                let mut server_state = server.state.lock();
                server_state.peer_creds = creds;
                server_state.peer_groups = groups.to_vec();
                server_state.peer_known = true;
            }
            listener.pending.push_back(server);
        }
        let mut state = self.inner.state.lock();
        if state.seqpacket.is_some() {
            return Err(err(Errno::EISCONN));
        }
        state.seqpacket = Some(SeqpacketEnd { channel, side: 0 });
        state.peer = Some(addr.clone());
        state.peer_creds = server_creds;
        state.peer_groups = server_groups;
        state.peer_known = true;
        Ok(())
    }

    fn connect_datagram(&self, addr: &UnixAddr) -> KernelResult<()> {
        let target = lookup(addr).ok_or(err(Errno::ECONNREFUSED))?;
        if target.kind != UnixSocketType::Datagram {
            return Err(err(Errno::EPROTOTYPE));
        }
        let peer_creds = target.state.lock().owner_creds;
        let mut state = self.inner.state.lock();
        let Some(datagram) = state.datagram.as_mut() else {
            return Err(err(Errno::EINVAL));
        };
        datagram.peer = Some(Arc::downgrade(&target));
        datagram.connected = true;
        state.peer = Some(addr.clone());
        state.peer_creds = peer_creds;
        Ok(())
    }

    /// Pop a completed connection from a listener; `Ok(None)` means empty.
    pub fn accept(&self) -> KernelResult<Option<UnixSocket>> {
        let mut state = self.inner.state.lock();
        let Some(listener) = state.listener.as_mut() else {
            return Err(err(Errno::EINVAL));
        };
        Ok(listener
            .pending
            .pop_front()
            .map(|inner| UnixSocket { inner }))
    }

    fn stream_end(&self) -> KernelResult<(Arc<StreamChannel>, usize)> {
        let state = self.inner.state.lock();
        let Some(end) = state.stream.as_ref() else {
            return Err(err(Errno::ENOTCONN));
        };
        Ok((Arc::clone(&end.channel), end.side))
    }

    fn seqpacket_end(&self) -> KernelResult<(Arc<SeqpacketChannel>, usize)> {
        let state = self.inner.state.lock();
        let Some(end) = state.seqpacket.as_ref() else {
            return Err(err(Errno::ENOTCONN));
        };
        Ok((Arc::clone(&end.channel), end.side))
    }

    /// Send bytes on a connected stream or one datagram to the connected peer.
    pub fn send(&self, data: &[u8]) -> KernelResult<usize> {
        self.send_with_creds_rights(data, Ucred::default(), Vec::new())
    }

    /// Send bytes/datagram carrying explicit sender credentials.
    pub fn send_with_creds(&self, data: &[u8], creds: Ucred) -> KernelResult<usize> {
        self.send_with_creds_rights(data, creds, Vec::new())
    }

    /// Send bytes/datagram carrying explicit credentials and right handles.
    ///
    /// On streams the rights are attached to the first byte of the chunk; an
    /// empty stream write returns zero and drops the handles, matching the
    /// absence of a first byte.
    pub fn send_with_creds_rights(
        &self,
        data: &[u8],
        creds: Ucred,
        rights: Vec<UnixRights>,
    ) -> KernelResult<usize> {
        match self.kind() {
            UnixSocketType::Stream => {
                let (channel, side) = self.stream_end()?;
                channel.send(side, data, rights, creds)
            }
            UnixSocketType::Seqpacket => {
                let (channel, side) = self.seqpacket_end()?;
                channel.send(side, data, rights, creds)
            }
            UnixSocketType::Datagram => {
                let (target, connected) = {
                    let state = self.inner.state.lock();
                    let Some(datagram) = state.datagram.as_ref() else {
                        return Err(err(Errno::EINVAL));
                    };
                    (
                        datagram.peer.as_ref().and_then(Weak::upgrade),
                        datagram.connected,
                    )
                };
                let Some(target) = target else {
                    return Err(err(if connected {
                        Errno::ECONNREFUSED
                    } else {
                        Errno::ENOTCONN
                    }));
                };
                deliver(&target, self.local_addr(), creds, data, rights)
            }
        }
    }

    /// Send one datagram to an explicit bound name.
    pub fn send_to(&self, addr: &UnixAddr, data: &[u8]) -> KernelResult<usize> {
        self.send_to_with_creds_rights(addr, data, Ucred::default(), Vec::new())
    }

    /// Send one datagram to an explicit bound name with sender credentials.
    pub fn send_to_with_creds(
        &self,
        addr: &UnixAddr,
        data: &[u8],
        creds: Ucred,
    ) -> KernelResult<usize> {
        self.send_to_with_creds_rights(addr, data, creds, Vec::new())
    }

    /// Send one datagram to an explicit bound name with credentials and
    /// ancillary handles.
    pub fn send_to_with_creds_rights(
        &self,
        addr: &UnixAddr,
        data: &[u8],
        creds: Ucred,
        rights: Vec<UnixRights>,
    ) -> KernelResult<usize> {
        if self.kind() != UnixSocketType::Datagram {
            return Err(err(Errno::EOPNOTSUPP));
        }
        let target = lookup(addr).ok_or(err(Errno::ECONNREFUSED))?;
        if target.kind != UnixSocketType::Datagram {
            return Err(err(Errno::EPROTOTYPE));
        }
        deliver(&target, self.local_addr(), creds, data, rights)
    }

    /// Receive bytes (stream) or one datagram (datagram).
    ///
    /// `Ok(None)` means the stream queue is empty with a live peer, or the
    /// datagram queue is empty; the descriptor layer maps it to `EAGAIN` or a
    /// blocking wait. Any attached rights are dropped because `read`/`recv`
    /// have no control buffer to deliver them through.
    pub fn recv(&self, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        match self.kind() {
            UnixSocketType::Stream => {
                let (channel, side) = self.stream_end()?;
                channel.recv(side, buf)
            }
            UnixSocketType::Seqpacket => {
                let (channel, side) = self.seqpacket_end()?;
                channel.recv(side, buf)
            }
            UnixSocketType::Datagram => {
                let envelope = {
                    let mut state = self.inner.state.lock();
                    let Some(datagram) = state.datagram.as_mut() else {
                        return Err(err(Errno::EINVAL));
                    };
                    let Some(envelope) = datagram.rx.pop_front() else {
                        return Ok(None);
                    };
                    envelope
                };
                Ok(Some(copy_datagram(buf, &envelope.data)))
            }
        }
    }

    /// Receive one message with source, credentials, rights and truncation
    /// metadata.
    ///
    /// Stream reads report no source and return the sender credentials and
    /// rights attached to the first byte; subsequent segments with rights stop
    /// the read so their metadata is not lost.
    pub fn recv_with_metadata(&self, buf: &mut [u8]) -> KernelResult<Option<UnixReceived>> {
        match self.kind() {
            UnixSocketType::Stream => {
                let (channel, side) = self.stream_end()?;
                let Some((len, rights, creds)) = channel.recv_with_rights(side, buf)? else {
                    return Ok(None);
                };
                Ok(Some(UnixReceived {
                    source: None,
                    creds,
                    rights,
                    len,
                    truncated: false,
                }))
            }
            UnixSocketType::Seqpacket => {
                let (channel, side) = self.seqpacket_end()?;
                let Some(dequeued) = channel.recv_metadata(side, buf)? else {
                    return Ok(None);
                };
                Ok(Some(UnixReceived {
                    source: None,
                    creds: dequeued.creds,
                    rights: dequeued.rights,
                    len: dequeued.len,
                    truncated: dequeued.truncated,
                }))
            }
            UnixSocketType::Datagram => {
                let envelope = {
                    let mut state = self.inner.state.lock();
                    let Some(datagram) = state.datagram.as_mut() else {
                        return Err(err(Errno::EINVAL));
                    };
                    let Some(envelope) = datagram.rx.pop_front() else {
                        return Ok(None);
                    };
                    envelope
                };
                let original = envelope.data.len();
                let len = copy_datagram(buf, &envelope.data);
                Ok(Some(UnixReceived {
                    source: envelope.source,
                    creds: envelope.creds,
                    rights: envelope.rights,
                    len,
                    truncated: original > len,
                }))
            }
        }
    }

    /// Receive one datagram or stream read together with its source address.
    ///
    /// Stream sockets do not expose a source (Linux leaves stream `msg_name`
    /// unnamed); datagram sockets report the sender's bound name, if any.
    pub fn recv_from(&self, buf: &mut [u8]) -> KernelResult<Option<(Option<UnixAddr>, usize)>> {
        Ok(self
            .recv_from_with_creds(buf)?
            .map(|(source, _, read)| (source, read)))
    }

    /// Receive one datagram or stream read with its source and sender
    /// credentials. Stream reads report the credentials attached to the first
    /// byte of the returned chunk.
    pub fn recv_from_with_creds(
        &self,
        buf: &mut [u8],
    ) -> KernelResult<Option<(Option<UnixAddr>, Ucred, usize)>> {
        Ok(self
            .recv_with_metadata(buf)?
            .map(|received| (received.source, received.creds, received.len)))
    }

    /// `shutdown(2)` for a stream; datagrams accept the call as a no-op.
    pub fn shutdown(&self, how: u8) -> KernelResult<()> {
        if how > 2 {
            return Err(err(Errno::EINVAL));
        }
        match self.kind() {
            UnixSocketType::Stream => {
                let (channel, side) = self.stream_end()?;
                channel.shutdown(side, how);
                Ok(())
            }
            UnixSocketType::Seqpacket => {
                let (channel, side) = self.seqpacket_end()?;
                channel.shutdown(side, how);
                Ok(())
            }
            UnixSocketType::Datagram => Ok(()),
        }
    }

    /// Copy queued data without consuming it (`MSG_PEEK`).
    pub fn peek(&self, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        match self.kind() {
            UnixSocketType::Stream => {
                let (channel, side) = self.stream_end()?;
                channel.peek(side, buf)
            }
            UnixSocketType::Seqpacket => {
                let (channel, side) = self.seqpacket_end()?;
                channel.peek(side, buf)
            }
            UnixSocketType::Datagram => {
                let state = self.inner.state.lock();
                let Some(datagram) = state.datagram.as_ref() else {
                    return Err(err(Errno::EINVAL));
                };
                let Some(envelope) = datagram.rx.front() else {
                    return Ok(None);
                };
                Ok(Some(copy_datagram(buf, &envelope.data)))
            }
        }
    }

    /// Read readiness, including EOF after a peer close.
    pub fn readable(&self) -> bool {
        match self.kind() {
            UnixSocketType::Stream => match self.stream_end() {
                Ok((channel, side)) => channel.readable(side),
                Err(_) => self
                    .inner
                    .state
                    .lock()
                    .listener
                    .as_ref()
                    .is_some_and(|listener| !listener.pending.is_empty()),
            },
            UnixSocketType::Seqpacket => match self.seqpacket_end() {
                Ok((channel, side)) => channel.readable(side),
                Err(_) => self
                    .inner
                    .state
                    .lock()
                    .listener
                    .as_ref()
                    .is_some_and(|listener| !listener.pending.is_empty()),
            },
            UnixSocketType::Datagram => self
                .inner
                .state
                .lock()
                .datagram
                .as_ref()
                .is_some_and(|datagram| !datagram.rx.is_empty()),
        }
    }

    /// Write readiness.
    pub fn writable(&self) -> bool {
        match self.kind() {
            UnixSocketType::Stream => self
                .stream_end()
                .is_ok_and(|(channel, side)| channel.writable(side)),
            UnixSocketType::Seqpacket => self
                .seqpacket_end()
                .is_ok_and(|(channel, side)| channel.writable(side)),
            UnixSocketType::Datagram => true,
        }
    }

    /// Whether the stream peer closed or shut down its write side.
    pub fn hangup(&self) -> bool {
        match self.kind() {
            UnixSocketType::Stream => self
                .stream_end()
                .is_ok_and(|(channel, side)| channel.peer_closed(side)),
            UnixSocketType::Seqpacket => self
                .seqpacket_end()
                .is_ok_and(|(channel, side)| channel.peer_closed(side)),
            UnixSocketType::Datagram => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(name: &str) -> UnixAddr {
        UnixAddr::Path(alloc::format!("/run/kernel-net-test-{name}.sock"))
    }

    fn abstract_name(name: &str) -> UnixAddr {
        UnixAddr::Abstract(name.as_bytes().to_vec())
    }

    fn socket_bytes(addr: Option<&UnixAddr>) -> Vec<u8> {
        let (bytes, len) = encode_addr(addr);
        bytes[..len].to_vec()
    }

    #[test]
    fn stream_pair_roundtrip_is_bidirectional() {
        let (left, right) = UnixSocket::pair(UnixSocketType::Stream);
        assert_eq!(left.send(b"hello").unwrap(), 5);
        let mut buffer = [0u8; 8];
        assert_eq!(right.recv(&mut buffer).unwrap(), Some(5));
        assert_eq!(&buffer[..5], b"hello");
        assert_eq!(right.send(b"world").unwrap(), 5);
        let mut reply = [0u8; 8];
        assert_eq!(left.recv(&mut reply).unwrap(), Some(5));
        assert_eq!(&reply[..5], b"world");
    }

    #[test]
    fn stream_pair_reports_eof_after_the_peer_closes() {
        let (left, right) = UnixSocket::pair(UnixSocketType::Stream);
        drop(right);
        assert!(left.readable());
        assert!(left.hangup());
        assert_eq!(left.recv(&mut [0u8; 4]).unwrap(), Some(0));
        assert_eq!(left.send(b"x").unwrap_err(), err(Errno::EPIPE));
    }

    #[test]
    fn stream_pair_shutdown_write_sends_eof_and_rejects_writes() {
        let (left, right) = UnixSocket::pair(UnixSocketType::Stream);
        right.shutdown(1).unwrap();
        assert!(left.readable());
        assert_eq!(left.recv(&mut [0u8; 4]).unwrap(), Some(0));
        assert_eq!(right.send(b"late").unwrap_err(), err(Errno::EPIPE));
    }

    #[test]
    fn stream_pair_nonblocking_returns_no_data() {
        let (left, right) = UnixSocket::pair(UnixSocketType::Stream);
        right.set_nonblock(true);
        assert!(right.nonblock());
        assert_eq!(right.recv(&mut [0u8; 4]).unwrap(), None);
        assert!(!right.readable());
        left.send(b"a").unwrap();
        assert!(right.readable());
        let mut buffer = [0u8; 1];
        assert_eq!(right.recv(&mut buffer).unwrap(), Some(1));
        assert_eq!(buffer[0], b'a');
    }

    #[test]
    fn stream_pair_poll_readiness_tracks_queue_and_close() {
        let (left, right) = UnixSocket::pair(UnixSocketType::Stream);
        assert!(!right.readable());
        assert!(right.writable());
        left.send(b"x").unwrap();
        assert!(right.readable());
        assert!(right.writable());
        right.recv(&mut [0u8; 1]).unwrap();
        assert!(!right.readable());
        drop(left);
        assert!(right.readable());
        assert!(!right.writable());
        assert!(right.hangup());
    }

    #[test]
    fn datagram_pair_preserves_message_boundaries() {
        let (left, right) = UnixSocket::pair(UnixSocketType::Datagram);
        left.send(b"one").unwrap();
        left.send(b"two").unwrap();
        let mut buffer = [0u8; 8];
        assert_eq!(right.recv(&mut buffer).unwrap(), Some(3));
        assert_eq!(&buffer[..3], b"one");
        assert_eq!(right.recv(&mut buffer).unwrap(), Some(3));
        assert_eq!(&buffer[..3], b"two");
        assert_eq!(right.recv(&mut buffer).unwrap(), None);
    }

    #[test]
    fn datagram_pair_send_after_peer_close_fails() {
        let (left, right) = UnixSocket::pair(UnixSocketType::Datagram);
        drop(right);
        assert_eq!(left.send(b"x").unwrap_err(), err(Errno::ECONNREFUSED));
    }

    #[test]
    fn pathname_bind_rejects_duplicates_and_reuses_closed_names() {
        let first = UnixSocket::new(UnixSocketType::Stream);
        let second = UnixSocket::new(UnixSocketType::Stream);
        let name = path("duplicate");
        first.bind(name.clone()).unwrap();
        assert_eq!(
            second.bind(name.clone()).unwrap_err(),
            err(Errno::EADDRINUSE)
        );
        drop(first);
        second.bind(name).unwrap();
    }

    #[test]
    fn abstract_bind_rejects_duplicates_and_reuses_closed_names() {
        let first = UnixSocket::new(UnixSocketType::Datagram);
        let second = UnixSocket::new(UnixSocketType::Datagram);
        let name = abstract_name("duplicate-abstract");
        first.bind(name.clone()).unwrap();
        assert_eq!(
            second.bind(name.clone()).unwrap_err(),
            err(Errno::EADDRINUSE)
        );
        drop(first);
        second.bind(name).unwrap();
    }

    #[test]
    fn sockaddr_un_decodes_pathname_and_abstract_names() {
        let pathname = path("decode");
        let bytes = socket_bytes(Some(&pathname));
        assert_eq!(decode_addr(&bytes).unwrap(), pathname);

        let abstract_name = abstract_name("decode-abstract");
        let bytes = socket_bytes(Some(&abstract_name));
        assert_eq!(decode_addr(&bytes).unwrap(), abstract_name);

        let unnamed = socket_bytes(None);
        assert_eq!(unnamed.len(), 2);
    }

    #[test]
    fn sockaddr_un_rejects_invalid_addresses() {
        assert_eq!(decode_addr(&[0u8; 2]), Err(err(Errno::EINVAL)));

        let mut wrong_family = socket_bytes(Some(&path("family")));
        wrong_family[0..2].copy_from_slice(&2u16.to_ne_bytes());
        assert_eq!(decode_addr(&wrong_family), Err(err(Errno::EAFNOSUPPORT)));

        let mut invalid_utf8 = Vec::from(AF_UNIX.to_ne_bytes());
        invalid_utf8.push(0xff);
        assert_eq!(decode_addr(&invalid_utf8), Err(err(Errno::EINVAL)));

        let empty = [AF_UNIX.to_ne_bytes()[0], 0, 0];
        assert_eq!(decode_addr(&empty).unwrap(), UnixAddr::Abstract(Vec::new()));

        let too_long = alloc::vec![0u8; SOCKADDR_UN_LEN + 1];
        assert_eq!(decode_addr(&too_long), Err(err(Errno::EINVAL)));
    }

    #[test]
    fn pathname_stream_connect_accept_roundtrip() {
        let server = UnixSocket::new(UnixSocketType::Stream);
        let name = path("stream");
        server.bind(name.clone()).unwrap();
        server.listen(4).unwrap();
        assert!(server.is_listening());

        let client = UnixSocket::new(UnixSocketType::Stream);
        client.connect(&name).unwrap();
        assert!(client.is_connected());
        assert_eq!(client.peer_addr(), Some(name.clone()));

        let accepted = server.accept().unwrap().expect("queued connection");
        assert!(accepted.is_connected());
        assert_eq!(accepted.local_addr(), Some(name));

        client.send(b"ping").unwrap();
        let mut buffer = [0u8; 4];
        assert_eq!(accepted.recv(&mut buffer).unwrap(), Some(4));
        assert_eq!(&buffer, b"ping");

        accepted.send(b"pong").unwrap();
        assert_eq!(client.recv(&mut buffer).unwrap(), Some(4));
        assert_eq!(&buffer, b"pong");
    }

    #[test]
    fn abstract_stream_connect_accept_roundtrip() {
        let server = UnixSocket::new(UnixSocketType::Stream);
        let name = abstract_name("stream-abstract");
        server.bind(name.clone()).unwrap();
        server.listen(2).unwrap();

        let client = UnixSocket::new(UnixSocketType::Stream);
        client.connect(&name).unwrap();
        let accepted = server.accept().unwrap().expect("queued connection");
        client.send(b"abstract").unwrap();
        let mut buffer = [0u8; 8];
        assert_eq!(accepted.recv(&mut buffer).unwrap(), Some(8));
        assert_eq!(&buffer, b"abstract");
    }

    #[test]
    fn connect_without_listener_is_refused() {
        let client = UnixSocket::new(UnixSocketType::Stream);
        assert_eq!(
            client.connect(&path("missing")).unwrap_err(),
            err(Errno::ECONNREFUSED)
        );

        let bound = UnixSocket::new(UnixSocketType::Stream);
        let name = path("not-listening");
        bound.bind(name.clone()).unwrap();
        assert_eq!(client.connect(&name).unwrap_err(), err(Errno::ECONNREFUSED));
    }

    #[test]
    fn listen_requires_a_bound_stream() {
        let unbound = UnixSocket::new(UnixSocketType::Stream);
        assert_eq!(unbound.listen(4), Err(err(Errno::EINVAL)));

        let datagram = UnixSocket::new(UnixSocketType::Datagram);
        let name = path("datagram-listen");
        datagram.bind(name).unwrap();
        assert_eq!(datagram.listen(4), Err(err(Errno::EOPNOTSUPP)));
    }

    #[test]
    fn full_backlog_rejects_new_connects_until_accept() {
        let server = UnixSocket::new(UnixSocketType::Stream);
        let name = path("backlog");
        server.bind(name.clone()).unwrap();
        server.listen(1).unwrap();

        let first = UnixSocket::new(UnixSocketType::Stream);
        first.connect(&name).unwrap();
        let second = UnixSocket::new(UnixSocketType::Stream);
        assert_eq!(second.connect(&name).unwrap_err(), err(Errno::EAGAIN));

        let accepted = server.accept().unwrap().expect("first connection");
        drop(accepted);
        second.connect(&name).unwrap();
    }

    #[test]
    fn datagram_send_to_reports_the_bound_source() {
        let server = UnixSocket::new(UnixSocketType::Datagram);
        let server_name = path("datagram-server");
        server.bind(server_name.clone()).unwrap();

        let client = UnixSocket::new(UnixSocketType::Datagram);
        let client_name = path("datagram-client");
        client.bind(client_name.clone()).unwrap();

        client.send_to(&server_name, b"notify").unwrap();
        let mut buffer = [0u8; 8];
        let (source, read) = server.recv_from(&mut buffer).unwrap().expect("datagram");
        assert_eq!(read, 6);
        assert_eq!(&buffer[..6], b"notify");
        assert_eq!(source, Some(client_name));
    }

    #[test]
    fn datagram_connect_sends_to_the_peer() {
        let server = UnixSocket::new(UnixSocketType::Datagram);
        let server_name = path("datagram-connected");
        server.bind(server_name.clone()).unwrap();

        let client = UnixSocket::new(UnixSocketType::Datagram);
        client.connect(&server_name).unwrap();
        assert!(client.is_connected());
        assert_eq!(client.peer_addr(), Some(server_name));

        client.send(b"hello").unwrap();
        let mut buffer = [0u8; 8];
        assert_eq!(server.recv(&mut buffer).unwrap(), Some(5));
        assert_eq!(&buffer[..5], b"hello");
    }

    #[test]
    fn socketpair_only_supports_stream_and_datagram() {
        let (left, right) = UnixSocket::pair(UnixSocketType::Datagram);
        assert_eq!(left.kind(), UnixSocketType::Datagram);
        assert_eq!(right.kind(), UnixSocketType::Datagram);
    }
    #[test]
    fn stream_carries_sender_credentials_of_the_first_byte() {
        let (left, right) = UnixSocket::pair(UnixSocketType::Stream);
        let first = Ucred {
            pid: 101,
            uid: 1000,
            gid: 1000,
        };
        let second = Ucred {
            pid: 202,
            uid: 0,
            gid: 5,
        };
        left.send_with_creds(b"a", first).unwrap();
        left.send_with_creds(b"bc", second).unwrap();

        let mut byte = [0u8; 1];
        let received = right.recv_with_metadata(&mut byte).unwrap().unwrap();
        assert_eq!(received.len, 1);
        assert_eq!(byte[0], b'a');
        assert_eq!(received.creds, first);

        let mut rest = [0u8; 4];
        let received = right.recv_with_metadata(&mut rest).unwrap().unwrap();
        assert_eq!(received.len, 2);
        assert_eq!(&rest[..2], b"bc");
        assert_eq!(received.creds, second);
    }
}

#[cfg(test)]
mod rename_registry_tests {
    use super::*;

    #[test]
    fn rename_registered_path_moves_lookup_to_new_name() {
        let old = UnixAddr::Path(String::from("/tmp/qtest-old.sock"));
        let new = UnixAddr::Path(String::from("/tmp/qtest-new.sock"));
        let server = UnixSocket::new(UnixSocketType::Stream);
        server.bind(old.clone()).unwrap();
        server.listen(4).unwrap();
        rename_registered_path("/tmp/qtest-old.sock", "/tmp/qtest-new.sock");
        assert!(lookup(&old).is_none());
        let client = UnixSocket::new(UnixSocketType::Stream);
        client.connect(&new).unwrap();
        assert!(server.accept().unwrap().is_some());
        assert_eq!(server.local_addr(), Some(new));
    }
}
