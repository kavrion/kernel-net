//! ICMP error delivery to TCP connections.
//!
//! Destination-unreachable and time-exceeded messages quote the original IPv4
//! header and the first eight transport bytes; the ports and remote address
//! select the matching connection, which is failed with the mapped errno.

use kernel_abi::Errno;

use crate::addr::Ipv4Addr;
use crate::ipv4::{IPPROTO_TCP, IPPROTO_UDP, IPV4_MIN_HEADER_LEN};
use crate::netdev::NetDevice;
use crate::tcp::TcpState;

use super::NetStack;

impl<D: NetDevice> NetStack<D> {
    /// Deliver an ICMP destination-unreachable/time-exceeded error quoted
    /// packet to a matching TCP connection.
    pub(in crate::stack) fn handle_icmp_error(&mut self, icmp_type: u8, code: u8, quoted: &[u8]) {
        let errno = match icmp_type {
            3 => match code {
                3 => Errno::ECONNREFUSED,
                4 => Errno::EMSGSIZE,
                0 | 1 | 2 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 => Errno::EHOSTUNREACH,
                _ => Errno::ENETUNREACH,
            },
            11 => Errno::EHOSTUNREACH,
            _ => return,
        };
        if quoted.len() < IPV4_MIN_HEADER_LEN + 4 {
            return;
        }
        let ihl = usize::from(quoted[0] & 0x0f) * 4;
        if !(IPV4_MIN_HEADER_LEN..=60).contains(&ihl) || quoted.len() < ihl + 4 {
            return;
        }
        let dst_ip = Ipv4Addr::new(quoted[16], quoted[17], quoted[18], quoted[19]);
        let src_port = u16::from_be_bytes([quoted[ihl], quoted[ihl + 1]]);
        let dst_port = u16::from_be_bytes([quoted[ihl + 2], quoted[ihl + 3]]);
        match quoted[9] {
            IPPROTO_TCP => {
                for connection in self.tcp_sockets.values_mut() {
                    if connection.local_port != src_port
                        || connection.remote != Some((dst_ip, dst_port))
                    {
                        continue;
                    }
                    if connection.state.state() == TcpState::Closed {
                        continue;
                    }
                    connection.fail(errno);
                }
            }
            IPPROTO_UDP => {
                if let Some(queue) = self.udp_sockets.get_mut(&src_port) {
                    queue.error = Some(errno);
                }
            }
            _ => {}
        }
    }
}
