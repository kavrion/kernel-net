//! Shared mock device and frame builders for the stack integration tests.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};
use kernel_net::checksum::internet_checksum;
use kernel_net::ethernet::ETH_HEADER_LEN;
use kernel_net::ipv4::IPV4_MIN_HEADER_LEN;
use kernel_net::stack::{NetConfig, NetStack};
use kernel_net::udp::UDP_HEADER_LEN;
use kernel_net::{
    ArpOperation, ArpPacket, ETHERTYPE_ARP, ETHERTYPE_IPV4, EthernetHeader, IPPROTO_UDP, Ipv4Addr,
    Ipv4Header, MacAddr, NetDevice, NetdevFlags, UdpHeader,
};

pub const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
pub const PEER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);
pub const GW: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
pub const REMOTE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
pub const OTHER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 99);
pub const LOCAL_MAC: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 1]);
pub const PEER_MAC: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 2]);
pub const GW_MAC: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 3]);

pub struct MockDevice {
    mac: MacAddr,
    mtu: usize,
    sent: Mutex<Vec<Vec<u8>>>,
    received: Mutex<VecDeque<Vec<u8>>>,
}

impl MockDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mac: LOCAL_MAC,
            mtu,
            sent: Mutex::new(Vec::new()),
            received: Mutex::new(VecDeque::new()),
        }
    }

    pub fn inject(&self, frame: Vec<u8>) {
        self.received.lock().unwrap().push_back(frame);
    }

    pub fn sent(&self) -> Vec<Vec<u8>> {
        core::mem::take(&mut *self.sent.lock().unwrap())
    }
}

impl NetDevice for MockDevice {
    fn name(&self) -> &str {
        "mock0"
    }

    fn mac(&self) -> MacAddr {
        self.mac
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn flags(&self) -> NetdevFlags {
        NetdevFlags::UP | NetdevFlags::RUNNING | NetdevFlags::BROADCAST
    }

    fn send(&self, frame: &[u8]) -> KernelResult<()> {
        self.sent.lock().unwrap().push(frame.to_vec());
        Ok(())
    }

    fn recv(&self, buf: &mut [u8]) -> KernelResult<Option<usize>> {
        let mut received = self.received.lock().unwrap();
        let Some(frame) = received.front() else {
            return Ok(None);
        };
        if frame.len() > buf.len() {
            return Err(KernelError::Abi(Errno::EMSGSIZE));
        }
        let len = frame.len();
        buf[..len].copy_from_slice(frame);
        received.pop_front();
        Ok(Some(len))
    }
}

pub fn default_config() -> NetConfig {
    NetConfig {
        ip: LOCAL,
        prefix_len: 24,
        gateway: GW,
        dns: None,
    }
}

pub fn stack_with_mtu(config: NetConfig, mtu: usize) -> (NetStack<MockDevice>, Arc<MockDevice>) {
    let device = Arc::new(MockDevice::new(mtu));
    let stack = NetStack::new(device.clone(), config);
    (stack, device)
}

pub fn stack() -> (NetStack<MockDevice>, Arc<MockDevice>) {
    stack_with_mtu(default_config(), 1500)
}

pub fn ethernet(dst: MacAddr, src: MacAddr, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0u8; ETH_HEADER_LEN + payload.len()];
    EthernetHeader::new(dst, src, ethertype)
        .write_to(&mut frame)
        .unwrap();
    frame[ETH_HEADER_LEN..].copy_from_slice(payload);
    frame
}

pub fn ipv4_packet_frag(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    payload: &[u8],
    frag_off: u16,
) -> Vec<u8> {
    let mut header = Ipv4Header::new(protocol, 64, src, dst, payload.len()).unwrap();
    header.frag_off = frag_off;
    header.checksum = header.compute_checksum().unwrap();
    let mut packet = vec![0u8; IPV4_MIN_HEADER_LEN + payload.len()];
    header.write_to(&mut packet).unwrap();
    packet[IPV4_MIN_HEADER_LEN..].copy_from_slice(payload);
    packet
}

pub fn ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    ipv4_packet_frag(src, dst, protocol, payload, 0)
}

pub fn udp_datagram(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut header = UdpHeader::new(src_port, dst_port, payload.len()).unwrap();
    header.checksum = 0;
    let mut datagram = vec![0u8; UDP_HEADER_LEN + payload.len()];
    header.write_to(&mut datagram).unwrap();
    datagram[UDP_HEADER_LEN..].copy_from_slice(payload);
    datagram
}

pub fn udp_with_checksum(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut datagram = udp_datagram(src_port, 5000, payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(IPPROTO_UDP);
    pseudo.extend_from_slice(&(datagram.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&datagram);
    let checksum = internet_checksum(&pseudo);
    datagram[6..8].copy_from_slice(&checksum.to_be_bytes());
    datagram
}

pub fn udp_frame(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_mac: MacAddr,
    dst_mac: MacAddr,
    datagram: &[u8],
) -> Vec<u8> {
    let packet = ipv4_packet(src, dst, IPPROTO_UDP, datagram);
    ethernet(dst_mac, src_mac, ETHERTYPE_IPV4, &packet)
}

pub fn arp_frame(
    dst_mac: MacAddr,
    src_mac: MacAddr,
    operation: ArpOperation,
    sender_mac: MacAddr,
    sender_ip: Ipv4Addr,
    target_mac: MacAddr,
    target_ip: Ipv4Addr,
) -> Vec<u8> {
    let packet = ArpPacket::new(operation, sender_mac, sender_ip, target_mac, target_ip);
    let mut payload = [0u8; ArpPacket::LEN];
    packet.write_to(&mut payload).unwrap();
    ethernet(dst_mac, src_mac, ETHERTYPE_ARP, &payload)
}

pub fn arp_reply_for(sender_mac: MacAddr, sender_ip: Ipv4Addr) -> Vec<u8> {
    arp_frame(
        LOCAL_MAC,
        sender_mac,
        ArpOperation::Reply,
        sender_mac,
        sender_ip,
        LOCAL_MAC,
        LOCAL,
    )
}

pub fn arp_request_from(sender_mac: MacAddr, sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
    arp_frame(
        MacAddr::BROADCAST,
        sender_mac,
        ArpOperation::Request,
        sender_mac,
        sender_ip,
        MacAddr::ZERO,
        target_ip,
    )
}

pub fn icmp_echo(id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut message = vec![0u8; 8 + data.len()];
    message[0] = 8;
    message[4..6].copy_from_slice(&id.to_be_bytes());
    message[6..8].copy_from_slice(&seq.to_be_bytes());
    message[8..].copy_from_slice(data);
    let checksum = internet_checksum(&message);
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    message
}
