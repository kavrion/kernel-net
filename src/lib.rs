//! kernel-net: Ethernet, ARP, IPv4, UDP/TCP, sockets and netlink.
//!
//! Layering: `kernel` composes this crate; `kernel-net` depends only on
//! `kernel-abi` and `kernel-core`. No `unsafe` is allowed here.
//!
//! Implemented today:
//! - address parsing/formatting ([`addr`]);
//! - the RFC 1071 checksum ([`checksum`]);
//! - Ethernet/ARP/IPv4/UDP/TCP headers and parsers ([`ethernet`], [`arp`],
//!   [`ipv4`], [`udp`], [`tcp`]);
//! - an ARP cache with expiry, a TCP state machine and a socket descriptor
//!   table ([`arp`], [`tcp`], [`socket`]);
//! - the netdevice trait, a loopback device and netlink headers ([`netdev`],
//!   [`loopback`], [`netlink`]);
//! - a minimal IPv4 stack with ARP, ICMP echo, UDP and active/passive TCP
//!   over a [`NetDevice`] ([`stack`]);
//! - a pure DHCP client codec and state machine ([`dhcp`]);
//! - `AF_UNIX` socket pairs, pathname/abstract names, stream listeners and
//!   datagram delivery ([`unix`]);
//! - `AF_NETLINK` socket state for `NETLINK_ROUTE`/`NETLINK_KOBJECT_UEVENT`:
//!   bind bookkeeping, bounded per-socket queues, multicast delivery, route
//!   request handling (GETLINK/GETADDR/GETROUTE plus link/address mutations),
//!   a pluggable route inventory with default loopback and hotplug broadcasts
//!   ([`netlink`]).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod addr;
pub mod arp;
pub mod checksum;
pub mod dhcp;
pub mod ethernet;
pub mod ipv4;
pub mod loopback;
pub mod netdev;
pub mod netlink;
pub mod socket;
pub mod stack;
pub mod tcp;
pub mod udp;
pub mod unix;

pub use addr::{Ipv4Addr, MacAddr};
pub use arp::{ArpCache, ArpOperation, ArpPacket};
pub use dhcp::{
    DhcpClient, DhcpClientState, DhcpEvent, DhcpHeader, DhcpLease, DhcpMessage, DhcpMessageType,
    DhcpOptions,
};
pub use ethernet::{ETHERTYPE_ARP, ETHERTYPE_IPV4, EthernetHeader};
pub use ipv4::{IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP, Ipv4Header};
pub use loopback::LoopbackDevice;
pub use netdev::{NetDevice, NetdevFlags};
pub use netlink::{
    NetlinkProtocol, NetlinkSocketType, NlMsgFlags, NlMsgHeader, RouteAddr, RouteIp, RouteLink,
    RouteProvider, RouteSnapshot, broadcast_route_addr, broadcast_route_link, clear_route_provider,
    route_snapshot, set_route_provider,
};
pub use socket::{AddressFamily, Socket, SocketAddr, SocketTable, SocketType};
pub use stack::{NetConfig, NetStack, TcpAccepted};
pub use tcp::{TcpConnection, TcpEvent, TcpHeader, TcpState};
pub use udp::UdpHeader;
pub use unix::{UnixAddr, UnixSocketType};
