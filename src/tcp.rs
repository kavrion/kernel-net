//! TCP header and connection state machine skeleton.
//!
//! The state machine covers the classic open/close paths and rejects events
//! that are illegal for the current state. Retransmission, windows and
//! timers are future work.

use kernel_abi::Errno;
use kernel_core::{KernelError, KernelResult};

pub const TCP_MIN_HEADER_LEN: usize = 20;
pub const TCP_MAX_HEADER_LEN: usize = 60;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;
pub const TCP_FLAG_URG: u8 = 0x20;
pub const TCP_FLAG_ECE: u8 = 0x40;
pub const TCP_FLAG_CWR: u8 = 0x80;

/// TCP header; `data_offset_flags` stores the offset in the high nibble and
/// the flag byte in the low byte, matching the wire bytes 12 and 13.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_offset_flags: u16,
    pub window: u16,
    pub checksum: u16,
    pub urgent_ptr: u16,
}

impl TcpHeader {
    pub const LEN: usize = TCP_MIN_HEADER_LEN;

    pub fn new(src_port: u16, dst_port: u16, seq: u32, ack: u32, window: u16, flags: u8) -> Self {
        Self {
            src_port,
            dst_port,
            seq,
            ack,
            data_offset_flags: (5 << 12) | u16::from(flags),
            window,
            checksum: 0,
            urgent_ptr: 0,
        }
    }

    pub fn data_offset(&self) -> usize {
        usize::from(self.data_offset_flags >> 12) * 4
    }

    pub fn flags(&self) -> u8 {
        (self.data_offset_flags & 0x00ff) as u8
    }

    pub fn has_flag(&self, flag: u8) -> bool {
        self.flags() & flag == flag
    }

    pub fn parse(buf: &[u8]) -> KernelResult<(Self, &[u8])> {
        if buf.len() < TCP_MIN_HEADER_LEN {
            return Err(KernelError::InvalidArgument);
        }
        let header = Self {
            src_port: u16::from_be_bytes([buf[0], buf[1]]),
            dst_port: u16::from_be_bytes([buf[2], buf[3]]),
            seq: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            ack: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
            data_offset_flags: u16::from_be_bytes([buf[12], buf[13]]),
            window: u16::from_be_bytes([buf[14], buf[15]]),
            checksum: u16::from_be_bytes([buf[16], buf[17]]),
            urgent_ptr: u16::from_be_bytes([buf[18], buf[19]]),
        };
        let header_len = header.data_offset();
        if !(TCP_MIN_HEADER_LEN..=TCP_MAX_HEADER_LEN).contains(&header_len)
            || header_len > buf.len()
        {
            return Err(KernelError::Corrupted);
        }
        Ok((header, &buf[header_len..]))
    }

    pub fn write_to(&self, buf: &mut [u8]) -> KernelResult<()> {
        let header_len = self.data_offset();
        if !(TCP_MIN_HEADER_LEN..=TCP_MAX_HEADER_LEN).contains(&header_len)
            || buf.len() < header_len
        {
            return Err(KernelError::InvalidArgument);
        }
        buf[..header_len].fill(0);
        buf[0..2].copy_from_slice(&self.src_port.to_be_bytes());
        buf[2..4].copy_from_slice(&self.dst_port.to_be_bytes());
        buf[4..8].copy_from_slice(&self.seq.to_be_bytes());
        buf[8..12].copy_from_slice(&self.ack.to_be_bytes());
        buf[12..14].copy_from_slice(&self.data_offset_flags.to_be_bytes());
        buf[14..16].copy_from_slice(&self.window.to_be_bytes());
        buf[16..18].copy_from_slice(&self.checksum.to_be_bytes());
        buf[18..20].copy_from_slice(&self.urgent_ptr.to_be_bytes());
        Ok(())
    }
}

/// TCP connection states (RFC 9293).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynRecv,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

/// Events consumed by the simplified state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpEvent {
    PassiveOpen,
    ActiveOpen,
    Syn,
    SynAck,
    Ack,
    Fin,
    Rst,
    Timeout,
    Close,
}

impl TcpState {
    /// Apply one event, returning the next state or `EPROTO` if illegal.
    pub fn next(self, event: TcpEvent) -> KernelResult<Self> {
        use TcpEvent::*;
        use TcpState::*;

        let next = match (self, event) {
            (_, Rst) => Closed,
            (Closed, PassiveOpen) => Listen,
            (Closed, ActiveOpen) => SynSent,
            (Closed, Close) => Closed,
            (Listen, Syn) => SynRecv,
            (Listen, Close) => Closed,
            (SynSent, SynAck) => Established,
            (SynSent, Syn) => SynRecv,
            (SynSent, Timeout) => Closed,
            (SynRecv, Ack) => Established,
            (SynRecv, Timeout) => Closed,
            (Established, Ack) => Established,
            (Established, Close) => FinWait1,
            (Established, Fin) => CloseWait,
            (FinWait1, Ack) => FinWait2,
            (FinWait1, Fin) => Closing,
            (FinWait1, Timeout) => Closed,
            (FinWait2, Fin) => TimeWait,
            (FinWait2, Timeout) => Closed,
            (CloseWait, Close) => LastAck,
            (Closing, Ack) => TimeWait,
            (LastAck, Ack) => Closed,
            (TimeWait, Ack) => TimeWait,
            (TimeWait, Timeout) => Closed,
            _ => return Err(KernelError::Abi(Errno::EPROTO)),
        };
        Ok(next)
    }
}

/// Minimal connection wrapper holding the current state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpConnection {
    state: TcpState,
}

impl TcpConnection {
    pub const fn new() -> Self {
        Self {
            state: TcpState::Closed,
        }
    }

    pub const fn state(&self) -> TcpState {
        self.state
    }

    pub fn on_event(&mut self, event: TcpEvent) -> KernelResult<()> {
        self.state = self.state.next(event)?;
        Ok(())
    }
}

impl Default for TcpConnection {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_open_and_teardown() {
        let mut connection = TcpConnection::new();
        assert_eq!(connection.state(), TcpState::Closed);

        connection.on_event(TcpEvent::ActiveOpen).unwrap();
        assert_eq!(connection.state(), TcpState::SynSent);
        connection.on_event(TcpEvent::SynAck).unwrap();
        assert_eq!(connection.state(), TcpState::Established);

        connection.on_event(TcpEvent::Close).unwrap();
        assert_eq!(connection.state(), TcpState::FinWait1);
        connection.on_event(TcpEvent::Ack).unwrap();
        assert_eq!(connection.state(), TcpState::FinWait2);
        connection.on_event(TcpEvent::Fin).unwrap();
        assert_eq!(connection.state(), TcpState::TimeWait);
        connection.on_event(TcpEvent::Timeout).unwrap();
        assert_eq!(connection.state(), TcpState::Closed);
    }

    #[test]
    fn passive_open_and_remote_close() {
        let mut connection = TcpConnection::new();
        connection.on_event(TcpEvent::PassiveOpen).unwrap();
        assert_eq!(connection.state(), TcpState::Listen);
        connection.on_event(TcpEvent::Syn).unwrap();
        assert_eq!(connection.state(), TcpState::SynRecv);
        connection.on_event(TcpEvent::Ack).unwrap();
        assert_eq!(connection.state(), TcpState::Established);

        connection.on_event(TcpEvent::Fin).unwrap();
        assert_eq!(connection.state(), TcpState::CloseWait);
        connection.on_event(TcpEvent::Close).unwrap();
        assert_eq!(connection.state(), TcpState::LastAck);
        connection.on_event(TcpEvent::Ack).unwrap();
        assert_eq!(connection.state(), TcpState::Closed);
    }

    #[test]
    fn simultaneous_close_uses_closing() {
        let mut connection = TcpConnection::new();
        connection.on_event(TcpEvent::ActiveOpen).unwrap();
        connection.on_event(TcpEvent::SynAck).unwrap();
        connection.on_event(TcpEvent::Close).unwrap();
        connection.on_event(TcpEvent::Fin).unwrap();
        assert_eq!(connection.state(), TcpState::Closing);
        connection.on_event(TcpEvent::Ack).unwrap();
        assert_eq!(connection.state(), TcpState::TimeWait);
    }

    #[test]
    fn rst_always_closes() {
        for state in [
            TcpState::Listen,
            TcpState::SynSent,
            TcpState::Established,
            TcpState::FinWait1,
            TcpState::TimeWait,
        ] {
            assert_eq!(state.next(TcpEvent::Rst).unwrap(), TcpState::Closed);
        }
    }

    #[test]
    fn illegal_transitions_are_protocol_errors() {
        assert_eq!(
            TcpState::Closed.next(TcpEvent::Ack).err().unwrap(),
            KernelError::Abi(Errno::EPROTO)
        );
        assert_eq!(
            TcpState::Listen.next(TcpEvent::Fin).err().unwrap(),
            KernelError::Abi(Errno::EPROTO)
        );
        assert_eq!(
            TcpState::Established.next(TcpEvent::Timeout).err().unwrap(),
            KernelError::Abi(Errno::EPROTO)
        );
    }

    #[test]
    fn header_roundtrip_and_flags() {
        let header = TcpHeader::new(
            49152,
            443,
            0x1122_3344,
            0x5566_7788,
            64240,
            TCP_FLAG_SYN | TCP_FLAG_ACK,
        );
        assert!(header.has_flag(TCP_FLAG_SYN));
        assert!(header.has_flag(TCP_FLAG_ACK));
        assert!(!header.has_flag(TCP_FLAG_FIN));
        assert_eq!(header.data_offset(), 20);

        let mut buf = [0u8; 24];
        header.write_to(&mut buf).unwrap();
        buf[20..].copy_from_slice(b"data");
        let (parsed, payload) = TcpHeader::parse(&buf).unwrap();
        assert_eq!(parsed, header);
        assert_eq!(payload, b"data");
    }

    #[test]
    fn header_rejects_invalid_offsets() {
        let mut buf = [0u8; TCP_MIN_HEADER_LEN];
        TcpHeader::new(1, 2, 0, 0, 0, TCP_FLAG_SYN)
            .write_to(&mut buf)
            .unwrap();
        assert_eq!(
            TcpHeader::parse(&buf[..19]).err().unwrap(),
            KernelError::InvalidArgument
        );
        buf[12] = 0x40;
        assert_eq!(
            TcpHeader::parse(&buf).err().unwrap(),
            KernelError::Corrupted
        );
    }

    #[test]
    fn abi_layout() {
        assert_eq!(core::mem::size_of::<TcpHeader>(), TCP_MIN_HEADER_LEN);
        assert_eq!(core::mem::offset_of!(TcpHeader, data_offset_flags), 12);
        assert_eq!(core::mem::offset_of!(TcpHeader, checksum), 16);
    }
}
