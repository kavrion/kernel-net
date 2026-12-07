//! Network device abstraction.

use kernel_core::{KernelError, KernelResult};

use crate::addr::MacAddr;

/// Device flags, matching the Linux `IFF_*` values for the subset we use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetdevFlags(pub u32);

impl NetdevFlags {
    pub const UP: Self = Self(1 << 0);
    pub const BROADCAST: Self = Self(1 << 1);
    pub const LOOPBACK: Self = Self(1 << 3);
    pub const RUNNING: Self = Self(1 << 6);
    pub const NOARP: Self = Self(1 << 7);
    pub const MULTICAST: Self = Self(1 << 12);

    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl core::ops::BitOr for NetdevFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl core::ops::BitOrAssign for NetdevFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// A network interface.
pub trait NetDevice: Send + Sync {
    fn name(&self) -> &str;
    fn mac(&self) -> MacAddr;
    fn mtu(&self) -> usize;
    fn flags(&self) -> NetdevFlags;

    fn is_up(&self) -> bool {
        self.flags().contains(NetdevFlags::UP)
    }

    fn set_up(&self, _up: bool) -> KernelResult<()> {
        Err(KernelError::NotSupported)
    }

    /// Transmit a complete L2 frame.
    fn send(&self, _frame: &[u8]) -> KernelResult<()> {
        Err(KernelError::NotSupported)
    }

    /// Receive one frame; `Ok(None)` means the queue is empty.
    fn recv(&self, _buf: &mut [u8]) -> KernelResult<Option<usize>> {
        Err(KernelError::NotSupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_compose_and_match_linux_values() {
        let flags = NetdevFlags::UP | NetdevFlags::RUNNING;
        assert!(flags.contains(NetdevFlags::UP));
        assert!(flags.contains(NetdevFlags::RUNNING));
        assert!(!flags.contains(NetdevFlags::LOOPBACK));
        assert_eq!(NetdevFlags::LOOPBACK.bits(), 8);
        assert_eq!(NetdevFlags::UP.bits(), 1);
    }
}
