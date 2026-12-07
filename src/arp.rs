//! ARP packets and the IPv4-to-MAC cache.

use alloc::vec::Vec;

use kernel_core::{KernelError, KernelResult};

use crate::addr::{Ipv4Addr, MacAddr};

pub const ARP_PACKET_LEN: usize = 28;
pub const ARP_HTYPE_ETHERNET: u16 = 1;
pub const ARP_PTYPE_IPV4: u16 = 0x0800;
pub const ARP_HLEN_ETHERNET: u8 = 6;
pub const ARP_PLEN_IPV4: u8 = 4;

#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArpOperation {
    Request = 1,
    Reply = 2,
}

impl ArpOperation {
    pub fn from_u16(raw: u16) -> KernelResult<Self> {
        match raw {
            1 => Ok(Self::Request),
            2 => Ok(Self::Reply),
            _ => Err(KernelError::NotSupported),
        }
    }

    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

/// An Ethernet/IPv4 ARP request or reply.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    pub htype: u16,
    pub ptype: u16,
    pub hlen: u8,
    pub plen: u8,
    pub operation: ArpOperation,
    pub sender_hw: MacAddr,
    pub sender_ip: Ipv4Addr,
    pub target_hw: MacAddr,
    pub target_ip: Ipv4Addr,
}

impl ArpPacket {
    pub const LEN: usize = ARP_PACKET_LEN;

    pub fn new(
        operation: ArpOperation,
        sender_hw: MacAddr,
        sender_ip: Ipv4Addr,
        target_hw: MacAddr,
        target_ip: Ipv4Addr,
    ) -> Self {
        Self {
            htype: ARP_HTYPE_ETHERNET,
            ptype: ARP_PTYPE_IPV4,
            hlen: ARP_HLEN_ETHERNET,
            plen: ARP_PLEN_IPV4,
            operation,
            sender_hw,
            sender_ip,
            target_hw,
            target_ip,
        }
    }

    pub fn parse(buf: &[u8]) -> KernelResult<Self> {
        if buf.len() < ARP_PACKET_LEN {
            return Err(KernelError::InvalidArgument);
        }
        let htype = u16::from_be_bytes([buf[0], buf[1]]);
        let ptype = u16::from_be_bytes([buf[2], buf[3]]);
        if htype != ARP_HTYPE_ETHERNET
            || ptype != ARP_PTYPE_IPV4
            || buf[4] != ARP_HLEN_ETHERNET
            || buf[5] != ARP_PLEN_IPV4
        {
            return Err(KernelError::Corrupted);
        }
        let operation = ArpOperation::from_u16(u16::from_be_bytes([buf[6], buf[7]]))?;

        let mut sender_hw = [0u8; 6];
        sender_hw.copy_from_slice(&buf[8..14]);
        let mut target_hw = [0u8; 6];
        target_hw.copy_from_slice(&buf[18..24]);

        Ok(Self {
            htype,
            ptype,
            hlen: ARP_HLEN_ETHERNET,
            plen: ARP_PLEN_IPV4,
            operation,
            sender_hw: MacAddr::new(sender_hw),
            sender_ip: Ipv4Addr::new(buf[14], buf[15], buf[16], buf[17]),
            target_hw: MacAddr::new(target_hw),
            target_ip: Ipv4Addr::new(buf[24], buf[25], buf[26], buf[27]),
        })
    }

    pub fn write_to(&self, buf: &mut [u8]) -> KernelResult<()> {
        if buf.len() < ARP_PACKET_LEN {
            return Err(KernelError::InvalidArgument);
        }
        buf[0..2].copy_from_slice(&self.htype.to_be_bytes());
        buf[2..4].copy_from_slice(&self.ptype.to_be_bytes());
        buf[4] = self.hlen;
        buf[5] = self.plen;
        buf[6..8].copy_from_slice(&self.operation.as_u16().to_be_bytes());
        buf[8..14].copy_from_slice(&self.sender_hw.octets());
        buf[14..18].copy_from_slice(&self.sender_ip.octets());
        buf[18..24].copy_from_slice(&self.target_hw.octets());
        buf[24..28].copy_from_slice(&self.target_ip.octets());
        Ok(())
    }
}

/// One resolved neighbor entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
    pub updated_at: u64,
}

/// Bounded ARP cache with age-based expiration.
#[derive(Clone, Debug)]
pub struct ArpCache {
    entries: Vec<ArpEntry>,
    capacity: usize,
    timeout_ticks: u64,
}

impl ArpCache {
    pub const DEFAULT_CAPACITY: usize = 64;
    pub const DEFAULT_TIMEOUT_TICKS: u64 = 300;

    pub fn new() -> Self {
        Self::with_capacity(Self::DEFAULT_CAPACITY)
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::new(),
            capacity: capacity.max(1),
            timeout_ticks: Self::DEFAULT_TIMEOUT_TICKS,
        }
    }

    /// Set the entry lifetime in caller-defined ticks (seconds by convention).
    pub fn with_timeout(mut self, timeout_ticks: u64) -> Self {
        self.timeout_ticks = timeout_ticks;
        self
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn timeout_ticks(&self) -> u64 {
        self.timeout_ticks
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[ArpEntry] {
        &self.entries
    }

    /// Insert or refresh a mapping, evicting the oldest entry if full.
    pub fn insert(&mut self, ip: Ipv4Addr, mac: MacAddr, now: u64) -> KernelResult<()> {
        self.expire(now);
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.ip == ip) {
            entry.mac = mac;
            entry.updated_at = now;
            return Ok(());
        }
        if self.entries.len() >= self.capacity {
            let oldest = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.updated_at)
                .map(|(index, _)| index);
            if let Some(index) = oldest {
                self.entries.swap_remove(index);
            } else {
                return Err(KernelError::NoMemory);
            }
        }
        self.entries.push(ArpEntry {
            ip,
            mac,
            updated_at: now,
        });
        Ok(())
    }

    /// Look up an unexpired mapping, purging stale entries first.
    pub fn lookup(&mut self, ip: Ipv4Addr, now: u64) -> Option<MacAddr> {
        self.expire(now);
        self.entries
            .iter()
            .find(|entry| entry.ip == ip)
            .map(|entry| entry.mac)
    }

    /// Remove an entry; returns whether it existed.
    pub fn remove(&mut self, ip: Ipv4Addr) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.ip != ip);
        before != self.entries.len()
    }

    /// Drop entries whose age is at least the configured timeout.
    pub fn expire(&mut self, now: u64) -> usize {
        let timeout = self.timeout_ticks;
        let before = self.entries.len();
        self.entries
            .retain(|entry| now.saturating_sub(entry.updated_at) < timeout);
        before - self.entries.len()
    }
}

impl Default for ArpCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, last)
    }

    fn mac(last: u8) -> MacAddr {
        MacAddr::new([0x02, 0, 0, 0, 0, last])
    }

    #[test]
    fn cache_insert_lookup_update_remove() {
        let mut cache = ArpCache::new();
        assert!(cache.lookup(ip(1), 0).is_none());

        cache.insert(ip(1), mac(1), 10).unwrap();
        assert_eq!(cache.lookup(ip(1), 10), Some(mac(1)));
        assert_eq!(cache.len(), 1);

        cache.insert(ip(1), mac(2), 20).unwrap();
        assert_eq!(cache.lookup(ip(1), 20), Some(mac(2)));
        assert_eq!(cache.len(), 1);

        assert!(cache.remove(ip(1)));
        assert!(!cache.remove(ip(1)));
        assert!(cache.lookup(ip(1), 20).is_none());
    }

    #[test]
    fn cache_expires_entries() {
        let mut cache = ArpCache::new().with_timeout(10);
        cache.insert(ip(1), mac(1), 100).unwrap();

        assert_eq!(cache.lookup(ip(1), 109), Some(mac(1)));
        assert!(cache.lookup(ip(1), 110).is_none());
        assert_eq!(cache.expire(110), 0);
        assert!(cache.is_empty());
    }

    #[test]
    fn cache_evicts_oldest_at_capacity() {
        let mut cache = ArpCache::with_capacity(2);
        cache.insert(ip(1), mac(1), 1).unwrap();
        cache.insert(ip(2), mac(2), 2).unwrap();
        cache.insert(ip(3), mac(3), 3).unwrap();

        assert_eq!(cache.len(), 2);
        assert!(cache.lookup(ip(1), 3).is_none());
        assert_eq!(cache.lookup(ip(2), 3), Some(mac(2)));
        assert_eq!(cache.lookup(ip(3), 3), Some(mac(3)));
    }

    #[test]
    fn packet_roundtrip() {
        let packet = ArpPacket::new(ArpOperation::Request, mac(1), ip(1), MacAddr::ZERO, ip(2));
        let mut buf = [0u8; ArpPacket::LEN];
        packet.write_to(&mut buf).unwrap();
        let parsed = ArpPacket::parse(&buf).unwrap();
        assert_eq!(parsed, packet);
        assert_eq!(parsed.operation, ArpOperation::Request);

        assert_eq!(
            ArpPacket::parse(&buf[..27]).err().unwrap(),
            KernelError::InvalidArgument
        );
        buf[1] = 0;
        assert_eq!(
            ArpPacket::parse(&buf).err().unwrap(),
            KernelError::Corrupted
        );
    }

    #[test]
    fn operation_encoding() {
        assert_eq!(ArpOperation::from_u16(1).unwrap(), ArpOperation::Request);
        assert_eq!(ArpOperation::from_u16(2).unwrap(), ArpOperation::Reply);
        assert_eq!(
            ArpOperation::from_u16(3).err().unwrap(),
            KernelError::NotSupported
        );
        assert_eq!(ArpOperation::Reply.as_u16(), 2);
    }

    #[test]
    fn abi_layout() {
        assert_eq!(core::mem::size_of::<ArpPacket>(), ARP_PACKET_LEN);
        assert_eq!(core::mem::offset_of!(ArpPacket, operation), 6);
        assert_eq!(core::mem::offset_of!(ArpPacket, target_ip), 24);
    }
}
