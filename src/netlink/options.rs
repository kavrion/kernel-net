//! Stored `SOL_NETLINK` boolean socket options.

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

use super::{
    NETLINK_BROADCAST_ERROR, NETLINK_CAP_ACK, NETLINK_EXT_ACK, NETLINK_GET_STRICT_CHK,
    NETLINK_LISTEN_ALL_NSID, NETLINK_NO_ENOBUFS, NETLINK_PKTINFO,
};

/// Stored `SOL_NETLINK` boolean options shared by duplicate descriptors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetlinkOptions {
    pub pktinfo: bool,
    pub broadcast_error: bool,
    pub no_enobufs: bool,
    pub listen_all_nsid: bool,
    pub cap_ack: bool,
    pub ext_ack: bool,
    pub strict_check: bool,
}

impl NetlinkOptions {
    pub(crate) fn set(&mut self, optname: u32, value: bool) -> KernelResult<()> {
        match optname {
            NETLINK_PKTINFO => self.pktinfo = value,
            NETLINK_BROADCAST_ERROR => self.broadcast_error = value,
            NETLINK_NO_ENOBUFS => self.no_enobufs = value,
            NETLINK_LISTEN_ALL_NSID => self.listen_all_nsid = value,
            NETLINK_CAP_ACK => self.cap_ack = value,
            NETLINK_EXT_ACK => self.ext_ack = value,
            NETLINK_GET_STRICT_CHK => self.strict_check = value,
            _ => return Err(KernelError::Abi(Errno::ENOPROTOOPT)),
        }
        Ok(())
    }

    pub(crate) fn get(&self, optname: u32) -> KernelResult<bool> {
        match optname {
            NETLINK_PKTINFO => Ok(self.pktinfo),
            NETLINK_BROADCAST_ERROR => Ok(self.broadcast_error),
            NETLINK_NO_ENOBUFS => Ok(self.no_enobufs),
            NETLINK_LISTEN_ALL_NSID => Ok(self.listen_all_nsid),
            NETLINK_CAP_ACK => Ok(self.cap_ack),
            NETLINK_EXT_ACK => Ok(self.ext_ack),
            NETLINK_GET_STRICT_CHK => Ok(self.strict_check),
            _ => Err(KernelError::Abi(Errno::ENOPROTOOPT)),
        }
    }
}
