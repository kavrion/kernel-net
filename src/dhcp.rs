//! DHCP client message codec and state machine (RFC 2131/2132).
//!
//! Pure logic: no sockets or interface changes. The caller sends the encoded
//! DISCOVER/REQUEST/RENEW/REBIND datagrams over UDP (ports 68 -> 67), feeds
//! replies to [`DhcpClient::on_packet`] and applies the resulting
//! [`DhcpLease`] to its configuration. The codec keeps the first router and
//! DNS server; multiple addresses are ignored. Renewal/rebinding state and
//! T1/T2 timer helpers live here so `kernel` only drives deadlines.

use alloc::vec;
use alloc::vec::Vec;

use kernel_core::{KernelError, KernelResult};

use crate::addr::{Ipv4Addr, MacAddr};

/// BOOTP/DHCP server port.
pub const DHCP_SERVER_PORT: u16 = 67;
/// BOOTP/DHCP client port.
pub const DHCP_CLIENT_PORT: u16 = 68;
/// DHCP fixed BOOTP header length, without the magic cookie.
pub const DHCP_HEADER_LEN: usize = 236;
/// Smallest DHCP message: fixed header, magic cookie and no options.
pub const DHCP_MIN_MESSAGE_LEN: usize = 240;
/// BOOTP/DHCP minimum wire size; servers such as dnsmasq discard shorter
/// datagrams even when the options end earlier.
pub const DHCP_MIN_PACKET_LEN: usize = 300;
/// Magic cookie (`99.130.83.99`) that starts the options field.
pub const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

pub const DHCP_BOOTREQUEST: u8 = 1;
pub const DHCP_BOOTREPLY: u8 = 2;
pub const DHCP_HTYPE_ETHERNET: u8 = 1;
pub const DHCP_FLAG_BROADCAST: u16 = 0x8000;

pub const DHCP_OPTION_PAD: u8 = 0;
pub const DHCP_OPTION_END: u8 = 255;
pub const DHCP_OPTION_SUBNET_MASK: u8 = 1;
pub const DHCP_OPTION_ROUTER: u8 = 3;
pub const DHCP_OPTION_DNS: u8 = 6;
pub const DHCP_OPTION_REQUESTED_IP: u8 = 50;
pub const DHCP_OPTION_LEASE_TIME: u8 = 51;
pub const DHCP_OPTION_MESSAGE_TYPE: u8 = 53;
pub const DHCP_OPTION_SERVER_ID: u8 = 54;
pub const DHCP_OPTION_T1: u8 = 58;
pub const DHCP_OPTION_T2: u8 = 59;

const DHCP_CHADDR_OFFSET: usize = 28;
const DHCP_CHADDR_LEN: usize = 16;

/// DHCP message types carried in option 53.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DhcpMessageType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
    Inform = 8,
}

impl DhcpMessageType {
    pub const fn value(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Discover),
            2 => Some(Self::Offer),
            3 => Some(Self::Request),
            4 => Some(Self::Decline),
            5 => Some(Self::Ack),
            6 => Some(Self::Nak),
            7 => Some(Self::Release),
            8 => Some(Self::Inform),
            _ => None,
        }
    }
}

/// Fixed BOOTP header (236 bytes on the wire).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DhcpHeader {
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub hops: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 16],
}

impl DhcpHeader {
    pub const LEN: usize = DHCP_HEADER_LEN;

    pub fn parse(buf: &[u8]) -> KernelResult<Self> {
        if buf.len() < Self::LEN {
            return Err(KernelError::InvalidArgument);
        }
        let op = buf[0];
        if op != DHCP_BOOTREQUEST && op != DHCP_BOOTREPLY {
            return Err(KernelError::Corrupted);
        }
        let hlen = buf[2];
        if hlen as usize > DHCP_CHADDR_LEN {
            return Err(KernelError::Corrupted);
        }
        let mut chaddr = [0u8; DHCP_CHADDR_LEN];
        chaddr.copy_from_slice(&buf[DHCP_CHADDR_OFFSET..DHCP_CHADDR_OFFSET + DHCP_CHADDR_LEN]);
        Ok(Self {
            op,
            htype: buf[1],
            hlen,
            hops: buf[3],
            xid: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            secs: u16::from_be_bytes([buf[8], buf[9]]),
            flags: u16::from_be_bytes([buf[10], buf[11]]),
            ciaddr: ipv4_at(buf, 12),
            yiaddr: ipv4_at(buf, 16),
            siaddr: ipv4_at(buf, 20),
            giaddr: ipv4_at(buf, 24),
            chaddr,
        })
    }

    pub fn write_to(&self, buf: &mut [u8]) -> KernelResult<()> {
        if buf.len() < Self::LEN {
            return Err(KernelError::InvalidArgument);
        }
        buf[..Self::LEN].fill(0);
        buf[0] = self.op;
        buf[1] = self.htype;
        buf[2] = self.hlen;
        buf[3] = self.hops;
        buf[4..8].copy_from_slice(&self.xid.to_be_bytes());
        buf[8..10].copy_from_slice(&self.secs.to_be_bytes());
        buf[10..12].copy_from_slice(&self.flags.to_be_bytes());
        buf[12..16].copy_from_slice(&self.ciaddr.octets());
        buf[16..20].copy_from_slice(&self.yiaddr.octets());
        buf[20..24].copy_from_slice(&self.siaddr.octets());
        buf[24..28].copy_from_slice(&self.giaddr.octets());
        buf[DHCP_CHADDR_OFFSET..DHCP_CHADDR_OFFSET + DHCP_CHADDR_LEN].copy_from_slice(&self.chaddr);
        Ok(())
    }
}

/// DHCP options understood by this client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DhcpOptions {
    pub message_type: Option<DhcpMessageType>,
    pub server_id: Option<Ipv4Addr>,
    pub requested_ip: Option<Ipv4Addr>,
    pub subnet_mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub lease_time: Option<u32>,
    pub t1: Option<u32>,
    pub t2: Option<u32>,
}

impl DhcpOptions {
    /// Parse an option stream. Unknown options are skipped; malformed option
    /// lengths and wrong lengths for known options return `Corrupted`. A
    /// stream that ends exactly at a boundary without `END` is accepted.
    pub fn parse(buf: &[u8]) -> KernelResult<Self> {
        let mut options = Self::default();
        let mut offset = 0usize;
        while offset < buf.len() {
            let code = buf[offset];
            if code == DHCP_OPTION_PAD {
                offset += 1;
                continue;
            }
            if code == DHCP_OPTION_END {
                break;
            }
            if offset + 1 >= buf.len() {
                return Err(KernelError::Corrupted);
            }
            let len = usize::from(buf[offset + 1]);
            let start = offset + 2;
            let end = start.checked_add(len).ok_or(KernelError::Corrupted)?;
            if end > buf.len() {
                return Err(KernelError::Corrupted);
            }
            let value = &buf[start..end];
            match code {
                DHCP_OPTION_MESSAGE_TYPE => {
                    if len != 1 {
                        return Err(KernelError::Corrupted);
                    }
                    if options.message_type.is_none() {
                        options.message_type = DhcpMessageType::from_u8(value[0]);
                    }
                }
                DHCP_OPTION_SERVER_ID => {
                    options.server_id = Some(address_option(value)?);
                }
                DHCP_OPTION_REQUESTED_IP => {
                    options.requested_ip = Some(address_option(value)?);
                }
                DHCP_OPTION_SUBNET_MASK => {
                    options.subnet_mask = Some(address_option(value)?);
                }
                DHCP_OPTION_ROUTER | DHCP_OPTION_DNS => {
                    if len < 4 || !len.is_multiple_of(4) {
                        return Err(KernelError::Corrupted);
                    }
                    let address = ipv4_at(value, 0);
                    if code == DHCP_OPTION_ROUTER {
                        options.router.get_or_insert(address);
                    } else {
                        options.dns.get_or_insert(address);
                    }
                }
                DHCP_OPTION_LEASE_TIME | DHCP_OPTION_T1 | DHCP_OPTION_T2 => {
                    if len != 4 {
                        return Err(KernelError::Corrupted);
                    }
                    let seconds = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
                    match code {
                        DHCP_OPTION_LEASE_TIME => options.lease_time = Some(seconds),
                        DHCP_OPTION_T1 => options.t1 = Some(seconds),
                        _ => options.t2 = Some(seconds),
                    }
                }
                _ => {}
            }
            offset = end;
        }
        Ok(options)
    }

    /// Encoded length including the terminating `END` option.
    fn wire_len(&self) -> usize {
        let mut len = 1;
        if self.message_type.is_some() {
            len += 3;
        }
        for present in [
            self.server_id.is_some(),
            self.requested_ip.is_some(),
            self.subnet_mask.is_some(),
            self.router.is_some(),
            self.dns.is_some(),
            self.lease_time.is_some(),
            self.t1.is_some(),
            self.t2.is_some(),
        ] {
            if present {
                len += 6;
            }
        }
        len
    }

    fn write_to(&self, buf: &mut [u8]) -> KernelResult<usize> {
        let needed = self.wire_len();
        if buf.len() < needed {
            return Err(KernelError::InvalidArgument);
        }
        let mut offset = 0usize;
        if let Some(message_type) = self.message_type {
            buf[offset] = DHCP_OPTION_MESSAGE_TYPE;
            buf[offset + 1] = 1;
            buf[offset + 2] = message_type.value();
            offset += 3;
        }
        if let Some(address) = self.server_id {
            offset += write_address_option(&mut buf[offset..], DHCP_OPTION_SERVER_ID, address);
        }
        if let Some(address) = self.requested_ip {
            offset += write_address_option(&mut buf[offset..], DHCP_OPTION_REQUESTED_IP, address);
        }
        if let Some(address) = self.subnet_mask {
            offset += write_address_option(&mut buf[offset..], DHCP_OPTION_SUBNET_MASK, address);
        }
        if let Some(address) = self.router {
            offset += write_address_option(&mut buf[offset..], DHCP_OPTION_ROUTER, address);
        }
        if let Some(address) = self.dns {
            offset += write_address_option(&mut buf[offset..], DHCP_OPTION_DNS, address);
        }
        for (code, seconds) in [
            (DHCP_OPTION_LEASE_TIME, self.lease_time),
            (DHCP_OPTION_T1, self.t1),
            (DHCP_OPTION_T2, self.t2),
        ] {
            if let Some(seconds) = seconds {
                buf[offset] = code;
                buf[offset + 1] = 4;
                buf[offset + 2..offset + 6].copy_from_slice(&seconds.to_be_bytes());
                offset += 6;
            }
        }
        buf[offset] = DHCP_OPTION_END;
        offset += 1;
        Ok(offset)
    }
}

/// One DHCP/BOOTP message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhcpMessage {
    pub header: DhcpHeader,
    pub options: DhcpOptions,
}

impl DhcpMessage {
    /// Parse a complete DHCP message including the magic cookie.
    pub fn parse(buf: &[u8]) -> KernelResult<Self> {
        if buf.len() < DHCP_MIN_MESSAGE_LEN {
            return Err(KernelError::InvalidArgument);
        }
        let header = DhcpHeader::parse(&buf[..DHCP_HEADER_LEN])?;
        if buf[DHCP_HEADER_LEN..DHCP_MIN_MESSAGE_LEN] != DHCP_MAGIC_COOKIE[..] {
            return Err(KernelError::Corrupted);
        }
        let options = DhcpOptions::parse(&buf[DHCP_MIN_MESSAGE_LEN..])?;
        Ok(Self { header, options })
    }

    /// Serialize into `buf`, returning the number of bytes written.
    ///
    /// The encoded message always carries the magic cookie and a terminating
    /// `END` option.
    pub fn write_to(&self, buf: &mut [u8]) -> KernelResult<usize> {
        let options_len = self.options.wire_len();
        let total = DHCP_MIN_MESSAGE_LEN
            .checked_add(options_len)
            .ok_or(KernelError::InvalidArgument)?;
        if buf.len() < total {
            return Err(KernelError::InvalidArgument);
        }
        self.header.write_to(&mut buf[..DHCP_HEADER_LEN])?;
        buf[DHCP_HEADER_LEN..DHCP_MIN_MESSAGE_LEN].copy_from_slice(&DHCP_MAGIC_COOKIE);
        let written = self
            .options
            .write_to(&mut buf[DHCP_MIN_MESSAGE_LEN..total])?;
        if written != options_len {
            return Err(KernelError::Corrupted);
        }
        Ok(total)
    }

    /// Allocate and encode the message.
    pub fn encode(&self) -> KernelResult<Vec<u8>> {
        let needed = DHCP_MIN_MESSAGE_LEN + self.options.wire_len();
        let total = needed.max(DHCP_MIN_PACKET_LEN);
        let mut buf = vec![0u8; total];
        let written = self.write_to(&mut buf[..needed])?;
        if written != needed {
            return Err(KernelError::Corrupted);
        }
        Ok(buf)
    }

    /// Build a broadcast DISCOVER request.
    pub fn discover(xid: u32, mac: MacAddr) -> Self {
        Self::request_base(xid, mac, DhcpMessageType::Discover)
    }

    /// Build a REQUEST selecting `requested_ip` from `server_id`.
    pub fn request(xid: u32, mac: MacAddr, requested_ip: Ipv4Addr, server_id: Ipv4Addr) -> Self {
        let mut message = Self::request_base(xid, mac, DhcpMessageType::Request);
        message.options.requested_ip = Some(requested_ip);
        message.options.server_id = Some(server_id);
        message
    }

    /// Build a renewal REQUEST for `ciaddr` (unicast to the server).
    pub fn renew(xid: u32, mac: MacAddr, ciaddr: Ipv4Addr) -> Self {
        let mut message = Self::request_base(xid, mac, DhcpMessageType::Request);
        message.header.ciaddr = ciaddr;
        message.header.flags = 0;
        message
    }

    /// Build a rebinding REQUEST for `ciaddr` (broadcast to any server).
    pub fn rebind(xid: u32, mac: MacAddr, ciaddr: Ipv4Addr) -> Self {
        let mut message = Self::request_base(xid, mac, DhcpMessageType::Request);
        message.header.ciaddr = ciaddr;
        message
    }

    fn request_base(xid: u32, mac: MacAddr, message_type: DhcpMessageType) -> Self {
        let mut header = DhcpHeader {
            op: DHCP_BOOTREQUEST,
            htype: DHCP_HTYPE_ETHERNET,
            hlen: 6,
            xid,
            flags: DHCP_FLAG_BROADCAST,
            ..DhcpHeader::default()
        };
        header.chaddr[..6].copy_from_slice(&mac.octets());
        Self {
            header,
            options: DhcpOptions {
                message_type: Some(message_type),
                ..DhcpOptions::default()
            },
        }
    }
}

/// DHCP client states (RFC 2131, including renewal and rebinding).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DhcpClientState {
    Init,
    Selecting,
    Requesting,
    Bound,
    Renewing,
    Rebinding,
}

/// Timer values derived from a lease (seconds from acquisition).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhcpTimers {
    pub t1_secs: u32,
    pub t2_secs: u32,
    pub lease_secs: u32,
}

/// Address and options assigned by the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhcpLease {
    pub ip: Ipv4Addr,
    pub subnet_mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub lease_time: Option<u32>,
    pub server_id: Option<Ipv4Addr>,
}

/// Result of feeding one datagram to [`DhcpClient::on_packet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DhcpEvent {
    /// Valid OFFER; the client moved to `Requesting`, call [`DhcpClient::request`].
    Offer,
    /// Valid ACK; the lease is available from [`DhcpClient::lease`].
    Ack,
    /// Server refused the request; the client is back in `Init`.
    Nak,
    /// Packet was not addressed to this transaction/state.
    Ignored,
}

/// Bounded DHCP client transaction state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpClient {
    mac: MacAddr,
    state: DhcpClientState,
    xid: u32,
    offered_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
    lease: Option<DhcpLease>,
    t1: Option<u32>,
    t2: Option<u32>,
}

impl DhcpClient {
    pub fn new(mac: MacAddr) -> Self {
        Self {
            mac,
            state: DhcpClientState::Init,
            xid: 0,
            offered_ip: None,
            server_id: None,
            lease: None,
            t1: None,
            t2: None,
        }
    }

    pub const fn state(&self) -> DhcpClientState {
        self.state
    }

    pub const fn xid(&self) -> u32 {
        self.xid
    }

    pub const fn lease(&self) -> Option<DhcpLease> {
        self.lease
    }

    pub const fn offered_ip(&self) -> Option<Ipv4Addr> {
        self.offered_ip
    }

    pub const fn server_id(&self) -> Option<Ipv4Addr> {
        self.server_id
    }

    /// Start (or restart) a transaction and return the DISCOVER payload.
    pub fn start(&mut self, xid: u32) -> KernelResult<Vec<u8>> {
        let payload = DhcpMessage::discover(xid, self.mac).encode()?;
        self.state = DhcpClientState::Selecting;
        self.xid = xid;
        self.offered_ip = None;
        self.server_id = None;
        self.lease = None;
        self.t1 = None;
        self.t2 = None;
        Ok(payload)
    }

    /// Build a renewal REQUEST from `Bound` using `ciaddr` = leased IP.
    ///
    /// The caller sends the payload unicast to the DHCP server and switches
    /// its timer to T1/T2 renewal handling.
    pub fn renew(&mut self, xid: u32) -> KernelResult<Vec<u8>> {
        if self.state != DhcpClientState::Bound {
            return Err(KernelError::InvalidArgument);
        }
        let Some(lease) = self.lease else {
            return Err(KernelError::InvalidArgument);
        };
        let payload = DhcpMessage::renew(xid, self.mac, lease.ip).encode()?;
        self.xid = xid;
        self.state = DhcpClientState::Renewing;
        Ok(payload)
    }

    /// Build a rebinding REQUEST (broadcast) from `Bound` or `Renewing`.
    pub fn rebind(&mut self, xid: u32) -> KernelResult<Vec<u8>> {
        let Some(lease) = self.lease else {
            return Err(KernelError::InvalidArgument);
        };
        if !matches!(
            self.state,
            DhcpClientState::Bound | DhcpClientState::Renewing | DhcpClientState::Rebinding
        ) {
            return Err(KernelError::InvalidArgument);
        }
        let payload = DhcpMessage::rebind(xid, self.mac, lease.ip).encode()?;
        self.xid = xid;
        self.state = DhcpClientState::Rebinding;
        Ok(payload)
    }

    /// T1/T2/lease timers derived from the current lease and options 58/59.
    pub fn timers(&self) -> Option<DhcpTimers> {
        let lease = self.lease?;
        let lease_secs = lease.lease_time?;
        if lease_secs == 0 {
            return None;
        }
        let default_t1 = lease_secs / 2;
        let default_t2 = lease_secs.saturating_mul(7) / 8;
        let t1 = self.t1.unwrap_or(default_t1).min(lease_secs);
        let t2 = self.t2.unwrap_or(default_t2).clamp(t1, lease_secs.max(t1));
        Some(DhcpTimers {
            t1_secs: t1,
            t2_secs: t2,
            lease_secs,
        })
    }

    /// Build the REQUEST payload after an OFFER.
    pub fn request(&self) -> KernelResult<Vec<u8>> {
        if self.state != DhcpClientState::Requesting {
            return Err(KernelError::InvalidArgument);
        }
        let Some(requested_ip) = self.offered_ip else {
            return Err(KernelError::InvalidArgument);
        };
        let Some(server_id) = self.server_id else {
            return Err(KernelError::InvalidArgument);
        };
        DhcpMessage::request(self.xid, self.mac, requested_ip, server_id).encode()
    }

    /// Consume one UDP payload from the server.
    ///
    /// Malformed DHCP returns an error; well-formed packets that are not
    /// relevant to the current transaction/state return [`DhcpEvent::Ignored`].
    pub fn on_packet(&mut self, payload: &[u8]) -> KernelResult<DhcpEvent> {
        let message = DhcpMessage::parse(payload)?;
        if message.header.op != DHCP_BOOTREPLY
            || message.header.htype != DHCP_HTYPE_ETHERNET
            || message.header.hlen != 6
            || message.header.xid != self.xid
            || message.header.chaddr[..6] != self.mac.octets()[..]
        {
            return Ok(DhcpEvent::Ignored);
        }
        match (self.state, message.options.message_type) {
            (DhcpClientState::Selecting, Some(DhcpMessageType::Offer)) => {
                if message.header.yiaddr.is_unspecified() {
                    return Ok(DhcpEvent::Ignored);
                }
                let Some(server_id) = message.options.server_id else {
                    return Ok(DhcpEvent::Ignored);
                };
                self.offered_ip = Some(message.header.yiaddr);
                self.server_id = Some(server_id);
                self.state = DhcpClientState::Requesting;
                Ok(DhcpEvent::Offer)
            }
            (DhcpClientState::Requesting, Some(DhcpMessageType::Ack)) => {
                if let Some(expected) = self.server_id
                    && message
                        .options
                        .server_id
                        .is_some_and(|server| server != expected)
                {
                    return Ok(DhcpEvent::Ignored);
                }
                let ip = if message.header.yiaddr.is_unspecified() {
                    let Some(offered) = self.offered_ip else {
                        return Ok(DhcpEvent::Ignored);
                    };
                    offered
                } else {
                    message.header.yiaddr
                };
                self.lease = Some(DhcpLease {
                    ip,
                    subnet_mask: message.options.subnet_mask,
                    router: message.options.router,
                    dns: message.options.dns,
                    lease_time: message.options.lease_time,
                    server_id: message.options.server_id.or(self.server_id),
                });
                self.t1 = message.options.t1;
                self.t2 = message.options.t2;
                self.state = DhcpClientState::Bound;
                Ok(DhcpEvent::Ack)
            }
            (DhcpClientState::Requesting, Some(DhcpMessageType::Nak)) => {
                if let Some(expected) = self.server_id
                    && message
                        .options
                        .server_id
                        .is_some_and(|server| server != expected)
                {
                    return Ok(DhcpEvent::Ignored);
                }
                self.state = DhcpClientState::Init;
                self.offered_ip = None;
                self.server_id = None;
                self.lease = None;
                self.t1 = None;
                self.t2 = None;
                Ok(DhcpEvent::Nak)
            }
            (
                DhcpClientState::Renewing | DhcpClientState::Rebinding,
                Some(DhcpMessageType::Ack),
            ) => {
                if self.state == DhcpClientState::Renewing
                    && let Some(expected) = self.server_id
                    && message
                        .options
                        .server_id
                        .is_some_and(|server| server != expected)
                {
                    return Ok(DhcpEvent::Ignored);
                }
                let Some(old) = self.lease else {
                    return Ok(DhcpEvent::Ignored);
                };
                let ip = if message.header.yiaddr.is_unspecified() {
                    old.ip
                } else {
                    message.header.yiaddr
                };
                self.lease = Some(DhcpLease {
                    ip,
                    subnet_mask: message.options.subnet_mask.or(old.subnet_mask),
                    router: message.options.router.or(old.router),
                    dns: message.options.dns.or(old.dns),
                    lease_time: message.options.lease_time.or(old.lease_time),
                    server_id: message.options.server_id.or(old.server_id),
                });
                if let Some(server) = message.options.server_id {
                    self.server_id = Some(server);
                }
                if message.options.t1.is_some() {
                    self.t1 = message.options.t1;
                }
                if message.options.t2.is_some() {
                    self.t2 = message.options.t2;
                }
                self.state = DhcpClientState::Bound;
                Ok(DhcpEvent::Ack)
            }
            (
                DhcpClientState::Renewing | DhcpClientState::Rebinding,
                Some(DhcpMessageType::Nak),
            ) => {
                if self.state == DhcpClientState::Renewing
                    && let Some(expected) = self.server_id
                    && message
                        .options
                        .server_id
                        .is_some_and(|server| server != expected)
                {
                    return Ok(DhcpEvent::Ignored);
                }
                self.state = DhcpClientState::Init;
                self.offered_ip = None;
                self.server_id = None;
                self.lease = None;
                self.t1 = None;
                self.t2 = None;
                Ok(DhcpEvent::Nak)
            }
            _ => Ok(DhcpEvent::Ignored),
        }
    }
}

fn ipv4_at(buf: &[u8], offset: usize) -> Ipv4Addr {
    Ipv4Addr::new(
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    )
}

fn address_option(value: &[u8]) -> KernelResult<Ipv4Addr> {
    if value.len() != 4 {
        return Err(KernelError::Corrupted);
    }
    Ok(ipv4_at(value, 0))
}

fn write_address_option(buf: &mut [u8], code: u8, address: Ipv4Addr) -> usize {
    buf[0] = code;
    buf[1] = 4;
    buf[2..6].copy_from_slice(&address.octets());
    6
}
