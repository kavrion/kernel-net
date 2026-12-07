//! Loopback network device.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use kernel_abi::Errno;
use kernel_core::sync::SpinLock;
use kernel_core::{KernelError, KernelResult};

use crate::addr::MacAddr;
use crate::netdev::{NetDevice, NetdevFlags};

pub const LOOPBACK_NAME: &str = "lo";
/// Linux uses a 65536-byte MTU for loopback.
pub const LOOPBACK_MTU: usize = 65536;
/// Bound on queued frames to avoid unbounded memory use.
pub const LOOPBACK_MAX_QUEUE: usize = 256;

/// In-memory loopback interface.
pub struct LoopbackDevice {
    mtu: usize,
    up: AtomicBool,
    queue: SpinLock<VecDeque<Vec<u8>>>,
}

impl LoopbackDevice {
    pub fn new() -> Self {
        Self::with_mtu(LOOPBACK_MTU)
    }

    pub fn with_mtu(mtu: usize) -> Self {
        Self {
            mtu,
            up: AtomicBool::new(true),
            queue: SpinLock::new(VecDeque::new()),
        }
    }

    pub fn queue_len(&self) -> usize {
        self.queue.lock().len()
    }
}

impl Default for LoopbackDevice {
    fn default() -> Self {
        Self::new()
    }
}

impl NetDevice for LoopbackDevice {
    fn name(&self) -> &str {
        LOOPBACK_NAME
    }

    fn mac(&self) -> MacAddr {
        MacAddr::ZERO
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn flags(&self) -> NetdevFlags {
        if self.up.load(Ordering::Acquire) {
            NetdevFlags::LOOPBACK | NetdevFlags::UP | NetdevFlags::RUNNING
        } else {
            NetdevFlags::LOOPBACK
        }
    }

    fn set_up(&self, up: bool) -> KernelResult<()> {
        self.up.store(up, Ordering::Release);
        if !up {
            self.queue.lock().clear();
        }
        Ok(())
    }

    fn send(&self, frame: &[u8]) -> KernelResult<()> {
        if !self.up.load(Ordering::Acquire) {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        if frame.len() > self.mtu {
            return Err(KernelError::Abi(Errno::EMSGSIZE));
        }
        let mut queue = self.queue.lock();
        if queue.len() >= LOOPBACK_MAX_QUEUE {
            return Err(KernelError::Abi(Errno::ENOBUFS));
        }
        queue.push_back(frame.to_vec());
        Ok(())
    }

    fn recv(&self, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        if !self.up.load(Ordering::Acquire) {
            return Err(KernelError::Abi(Errno::ENETDOWN));
        }
        let mut queue = self.queue.lock();
        let Some(frame) = queue.front() else {
            return Ok(None);
        };
        if frame.len() > buf.len() {
            return Err(KernelError::Abi(Errno::EMSGSIZE));
        }
        let len = frame.len();
        buf[..len].copy_from_slice(frame);
        queue.pop_front();
        Ok(Some(len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let device = LoopbackDevice::new();
        assert_eq!(device.name(), LOOPBACK_NAME);
        assert_eq!(device.mtu(), LOOPBACK_MTU);
        assert_eq!(device.mac(), MacAddr::ZERO);
        assert!(device.is_up());
        assert!(device.flags().contains(NetdevFlags::LOOPBACK));
    }

    #[test]
    fn send_recv_roundtrip() {
        let device = LoopbackDevice::new();
        assert_eq!(device.recv(&mut [0u8; 64]).unwrap(), None);

        device.send(b"frame").unwrap();
        assert_eq!(device.queue_len(), 1);

        let mut buf = [0u8; 64];
        assert_eq!(device.recv(&mut buf).unwrap(), Some(5));
        assert_eq!(&buf[..5], b"frame");
        assert_eq!(device.recv(&mut buf).unwrap(), None);
    }

    #[test]
    fn mtu_and_buffer_limits() {
        let device = LoopbackDevice::with_mtu(4);
        assert_eq!(
            device.send(b"12345").err().unwrap(),
            KernelError::Abi(Errno::EMSGSIZE)
        );

        let device = LoopbackDevice::new();
        device.send(b"12345").unwrap();
        assert_eq!(
            device.recv(&mut [0u8; 4]).err().unwrap(),
            KernelError::Abi(Errno::EMSGSIZE)
        );
        assert_eq!(device.queue_len(), 1);
    }

    #[test]
    fn down_device_rejects_traffic() {
        let device = LoopbackDevice::new();
        device.set_up(false).unwrap();
        assert!(!device.is_up());
        assert_eq!(
            device.send(b"x").err().unwrap(),
            KernelError::Abi(Errno::ENETDOWN)
        );
        assert_eq!(
            device.recv(&mut [0u8; 4]).err().unwrap(),
            KernelError::Abi(Errno::ENETDOWN)
        );
        device.set_up(true).unwrap();
        assert!(device.is_up());
    }

    #[test]
    fn queue_is_bounded() {
        let device = LoopbackDevice::new();
        for _ in 0..LOOPBACK_MAX_QUEUE {
            device.send(b"x").unwrap();
        }
        assert_eq!(
            device.send(b"x").err().unwrap(),
            KernelError::Abi(Errno::ENOBUFS)
        );
    }
}
