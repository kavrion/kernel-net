//! BSD-style socket objects and the per-process descriptor table.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use crate::addr::Ipv4Addr;

/// First descriptor handed out for sockets (after stdin/stdout/stderr).
pub const FIRST_DYNAMIC_FD: i32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressFamily {
    Inet,
    Unix,
    Netlink,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketType {
    Stream,
    Datagram,
    Raw,
}

/// Protocol-level socket address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocketAddr {
    Inet { ip: Ipv4Addr, port: u16 },
    Unix(String),
    Netlink(u32),
}

/// Object-safe socket interface.
///
/// Implementations own their queues and synchronize internally, so the trait
/// can be shared through an `Arc` in [`SocketTable`].
pub trait Socket: Send + Sync {
    fn family(&self) -> AddressFamily;
    fn socket_type(&self) -> SocketType;

    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        None
    }

    fn bind(&self, _addr: SocketAddr) -> KernelResult<()> {
        Err(KernelError::NotSupported)
    }

    fn connect(&self, _addr: SocketAddr) -> KernelResult<()> {
        Err(KernelError::NotSupported)
    }

    fn send(&self, _data: &[u8]) -> KernelResult<usize> {
        Err(KernelError::NotSupported)
    }

    fn recv(&self, _buf: &mut [u8]) -> KernelResult<usize> {
        Err(KernelError::NotSupported)
    }

    fn shutdown(&self) -> KernelResult<()> {
        Ok(())
    }

    fn close(&self) -> KernelResult<()> {
        Ok(())
    }

    fn poll_readable(&self) -> bool {
        false
    }

    fn poll_writable(&self) -> bool {
        false
    }
}

/// Descriptor-to-socket table.
///
/// Descriptors are allocated round-robin from [`FIRST_DYNAMIC_FD`] and never
/// collide with a live entry.
pub struct SocketTable {
    next_fd: i32,
    capacity: usize,
    sockets: BTreeMap<i32, Arc<dyn Socket>>,
}

impl SocketTable {
    pub fn new(capacity: usize) -> Self {
        Self {
            next_fd: FIRST_DYNAMIC_FD,
            capacity,
            sockets: BTreeMap::new(),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.sockets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sockets.is_empty()
    }

    /// Install a socket and return its new descriptor.
    pub fn insert(&mut self, socket: Arc<dyn Socket>) -> KernelResult<i32> {
        if self.sockets.len() >= self.capacity {
            return Err(KernelError::Abi(Errno::EMFILE));
        }
        for _ in 0..=self.capacity {
            let fd = self.next_fd;
            self.next_fd = if fd == i32::MAX {
                FIRST_DYNAMIC_FD
            } else {
                fd + 1
            };
            if let alloc::collections::btree_map::Entry::Vacant(entry) = self.sockets.entry(fd) {
                entry.insert(socket);
                return Ok(fd);
            }
        }
        Err(KernelError::Abi(Errno::EMFILE))
    }

    /// Borrow a socket by descriptor.
    pub fn get(&self, fd: i32) -> KernelResult<Arc<dyn Socket>> {
        self.sockets
            .get(&fd)
            .cloned()
            .ok_or(KernelError::Abi(Errno::EBADF))
    }

    /// Remove a descriptor, returning the socket that owned it.
    pub fn remove(&mut self, fd: i32) -> KernelResult<Arc<dyn Socket>> {
        self.sockets
            .remove(&fd)
            .ok_or(KernelError::Abi(Errno::EBADF))
    }

    pub fn contains(&self, fd: i32) -> bool {
        self.sockets.contains_key(&fd)
    }
}

impl Default for SocketTable {
    fn default() -> Self {
        Self::new(1024)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummySocket;

    impl Socket for DummySocket {
        fn family(&self) -> AddressFamily {
            AddressFamily::Inet
        }

        fn socket_type(&self) -> SocketType {
            SocketType::Datagram
        }

        fn send(&self, data: &[u8]) -> KernelResult<usize> {
            Ok(data.len())
        }
    }

    #[test]
    fn insert_get_remove() {
        let mut table = SocketTable::new(2);
        assert!(table.is_empty());

        let fd1 = table.insert(Arc::new(DummySocket)).unwrap();
        let fd2 = table.insert(Arc::new(DummySocket)).unwrap();
        assert_eq!(fd1, FIRST_DYNAMIC_FD);
        assert_eq!(fd2, FIRST_DYNAMIC_FD + 1);
        assert_eq!(table.len(), 2);
        assert!(table.contains(fd1));

        let socket = table.get(fd1).unwrap();
        assert_eq!(socket.family(), AddressFamily::Inet);
        assert_eq!(socket.send(b"abc").unwrap(), 3);

        assert_eq!(
            table.insert(Arc::new(DummySocket)).err().unwrap(),
            KernelError::Abi(Errno::EMFILE)
        );

        let removed = table.remove(fd1).unwrap();
        assert_eq!(removed.socket_type(), SocketType::Datagram);
        assert!(!table.contains(fd1));
        assert_eq!(
            table.get(fd1).err().unwrap(),
            KernelError::Abi(Errno::EBADF)
        );
        assert_eq!(
            table.remove(fd1).err().unwrap(),
            KernelError::Abi(Errno::EBADF)
        );

        let reused = table.insert(Arc::new(DummySocket)).unwrap();
        assert_eq!(reused, FIRST_DYNAMIC_FD + 2);
    }

    #[test]
    fn socket_addr_variants() {
        assert_eq!(
            SocketAddr::Inet {
                ip: Ipv4Addr::LOOPBACK,
                port: 80
            },
            SocketAddr::Inet {
                ip: Ipv4Addr::LOOPBACK,
                port: 80
            }
        );
        assert_ne!(
            SocketAddr::Unix(String::from("/run/x.sock")),
            SocketAddr::Netlink(1)
        );
    }

    #[test]
    fn default_family_methods_are_not_supported() {
        let socket = DummySocket;
        assert!(socket.bind(SocketAddr::Netlink(0)).is_err());
        assert!(socket.connect(SocketAddr::Netlink(0)).is_err());
        assert_eq!(socket.local_addr(), None);
        assert!(!socket.poll_readable());
    }
}
