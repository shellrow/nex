#![allow(clippy::useless_conversion)]

use crate::udp::UdpConfig;
use socket2::{Domain, Protocol, Socket, Type as SockType};
use std::io;
use std::net::IpAddr;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};

/// Synchronous low level UDP socket.
#[derive(Debug)]
pub struct UdpSocket {
    socket: Socket,
}

/// Metadata returned from `recv_msg`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpRecvMeta {
    /// Number of bytes received into the data buffer.
    pub bytes_read: usize,
    /// True if the datagram exceeded the buffer and its trailing bytes were discarded.
    pub truncated: bool,
    /// Source address of the datagram.
    pub source_addr: SocketAddr,
    /// Destination address that received the datagram, if provided by ancillary data.
    pub destination_addr: Option<IpAddr>,
    /// Interface index on which the datagram was received, if provided.
    pub interface_index: Option<u32>,
}

/// Optional metadata used by `send_msg`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UdpSendMeta {
    /// Explicit source IP address to use for transmission when supported.
    pub source_addr: Option<IpAddr>,
    /// Explicit outgoing interface index when supported.
    pub interface_index: Option<u32>,
}

impl UdpSocket {
    /// Create a socket from the provided configuration.
    pub fn from_config(config: &UdpConfig) -> io::Result<Self> {
        let socket = super::configured_socket(config, false)?;
        Ok(Self { socket })
    }

    /// Create a socket of arbitrary type (DGRAM or RAW).
    pub fn new(domain: Domain, sock_type: SockType) -> io::Result<Self> {
        let socket = Socket::new(domain, sock_type, Some(Protocol::UDP))?;
        socket.set_nonblocking(false)?;
        Ok(Self { socket })
    }

    /// Convenience constructor for IPv4 DGRAM.
    pub fn v4_dgram() -> io::Result<Self> {
        Self::new(Domain::IPV4, SockType::DGRAM)
    }

    /// Convenience constructor for IPv6 DGRAM.
    pub fn v6_dgram() -> io::Result<Self> {
        Self::new(Domain::IPV6, SockType::DGRAM)
    }

    /// IPv4 RAW UDP. Requires administrator privileges.
    pub fn raw_v4() -> io::Result<Self> {
        Self::new(Domain::IPV4, SockType::RAW)
    }

    /// IPv6 RAW UDP. Requires administrator privileges.
    pub fn raw_v6() -> io::Result<Self> {
        Self::new(Domain::IPV6, SockType::RAW)
    }

    /// Send data.
    pub fn send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.socket.send_to(buf, &target.into())
    }

    /// Send data with ancillary metadata (`sendmsg` on Unix).
    ///
    /// When supported by the current OS, source address and interface index are
    /// propagated using packet-info control messages.
    #[cfg(unix)]
    pub fn send_msg(
        &self,
        buf: &[u8],
        target: SocketAddr,
        meta: Option<&UdpSendMeta>,
    ) -> io::Result<usize> {
        super::message::send(self.as_raw_fd(), buf, target, meta)
    }

    /// Send data with ancillary metadata (`sendmsg` is not available on this platform build).
    #[cfg(not(unix))]
    pub fn send_msg(
        &self,
        _buf: &[u8],
        _target: SocketAddr,
        _meta: Option<&UdpSendMeta>,
    ) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "send_msg is only supported on Unix",
        ))
    }

    /// Receive data.
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        // SAFETY: `MaybeUninit<u8>` has the same layout as `u8`, and the slice
        // preserves the original buffer's length and lifetime.
        let buf_maybe = unsafe {
            std::slice::from_raw_parts_mut(
                buf.as_mut_ptr() as *mut std::mem::MaybeUninit<u8>,
                buf.len(),
            )
        };

        let (n, addr) = self.socket.recv_from(buf_maybe)?;
        let addr = addr
            .as_socket()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid address format"))?;

        Ok((n, addr))
    }

    /// Receive data with ancillary metadata (`recvmsg` on Unix).
    ///
    /// This allows extracting packet-info control messages such as destination
    /// address and incoming interface index when enabled with
    /// `set_recv_pktinfo_v4` / `set_recv_pktinfo_v6`.
    #[cfg(unix)]
    pub fn recv_msg(&self, buf: &mut [u8]) -> io::Result<UdpRecvMeta> {
        super::message::receive(self.as_raw_fd(), buf)
    }

    /// Receive data with ancillary metadata (`recvmsg` is not available on this platform build).
    #[cfg(not(unix))]
    pub fn recv_msg(&self, _buf: &mut [u8]) -> io::Result<UdpRecvMeta> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "recv_msg is only supported on Unix",
        ))
    }

    pub fn set_ttl(&self, ttl: u32) -> io::Result<()> {
        self.socket.set_ttl_v4(ttl)
    }

    pub fn ttl(&self) -> io::Result<u32> {
        self.socket.ttl_v4()
    }

    pub fn set_hoplimit(&self, hops: u32) -> io::Result<()> {
        self.socket.set_unicast_hops_v6(hops)
    }

    pub fn hoplimit(&self) -> io::Result<u32> {
        self.socket.unicast_hops_v6()
    }

    pub fn set_reuseaddr(&self, on: bool) -> io::Result<()> {
        self.socket.set_reuse_address(on)
    }

    pub fn reuseaddr(&self) -> io::Result<bool> {
        self.socket.reuse_address()
    }

    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "tvos",
        target_os = "visionos",
        target_os = "watchos"
    ))]
    pub fn set_reuseport(&self, on: bool) -> io::Result<()> {
        self.socket.set_reuse_port(on)
    }

    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "tvos",
        target_os = "visionos",
        target_os = "watchos"
    ))]
    pub fn reuseport(&self) -> io::Result<bool> {
        self.socket.reuse_port()
    }

    pub fn set_broadcast(&self, on: bool) -> io::Result<()> {
        self.socket.set_broadcast(on)
    }

    pub fn broadcast(&self) -> io::Result<bool> {
        self.socket.broadcast()
    }

    /// Join an IPv4 multicast group on the selected interface.
    pub fn join_multicast_v4(&self, group: &Ipv4Addr, interface: &Ipv4Addr) -> io::Result<()> {
        self.socket.join_multicast_v4(group, interface)
    }

    /// Leave an IPv4 multicast group on the selected interface.
    pub fn leave_multicast_v4(&self, group: &Ipv4Addr, interface: &Ipv4Addr) -> io::Result<()> {
        self.socket.leave_multicast_v4(group, interface)
    }

    /// Join an IPv6 multicast group on the selected interface index.
    pub fn join_multicast_v6(&self, group: &Ipv6Addr, interface: u32) -> io::Result<()> {
        self.socket.join_multicast_v6(group, interface)
    }

    /// Leave an IPv6 multicast group on the selected interface index.
    pub fn leave_multicast_v6(&self, group: &Ipv6Addr, interface: u32) -> io::Result<()> {
        self.socket.leave_multicast_v6(group, interface)
    }

    pub fn set_recv_buffer_size(&self, size: usize) -> io::Result<()> {
        self.socket.set_recv_buffer_size(size)
    }

    pub fn recv_buffer_size(&self) -> io::Result<usize> {
        self.socket.recv_buffer_size()
    }

    pub fn set_send_buffer_size(&self, size: usize) -> io::Result<()> {
        self.socket.set_send_buffer_size(size)
    }

    pub fn send_buffer_size(&self) -> io::Result<usize> {
        self.socket.send_buffer_size()
    }

    pub fn set_tos(&self, tos: u32) -> io::Result<()> {
        self.socket.set_tos_v4(tos)
    }

    pub fn tos(&self) -> io::Result<u32> {
        self.socket.tos_v4()
    }

    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    pub fn set_tclass_v6(&self, tclass: u32) -> io::Result<()> {
        self.socket.set_tclass_v6(tclass)
    }

    #[cfg(any(
        target_os = "android",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_os = "linux",
        target_os = "macos",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    pub fn tclass_v6(&self) -> io::Result<u32> {
        self.socket.tclass_v6()
    }

    pub fn set_only_v6(&self, only_v6: bool) -> io::Result<()> {
        self.socket.set_only_v6(only_v6)
    }

    pub fn only_v6(&self) -> io::Result<bool> {
        self.socket.only_v6()
    }

    pub fn set_keepalive(&self, on: bool) -> io::Result<()> {
        self.socket.set_keepalive(on)
    }

    pub fn keepalive(&self) -> io::Result<bool> {
        self.socket.keepalive()
    }

    /// Enable IPv4 packet-info ancillary data receiving (`IP_PKTINFO`) where supported.
    pub fn set_recv_pktinfo_v4(&self, on: bool) -> io::Result<()> {
        crate::udp::set_recv_pktinfo_v4(&self.socket, on)
    }

    /// Enable IPv6 packet-info ancillary data receiving (`IPV6_RECVPKTINFO`) where supported.
    pub fn set_recv_pktinfo_v6(&self, on: bool) -> io::Result<()> {
        crate::udp::set_recv_pktinfo_v6(&self.socket, on)
    }

    /// Query whether IPv4 packet-info ancillary data receiving is enabled.
    pub fn recv_pktinfo_v4(&self) -> io::Result<bool> {
        crate::udp::recv_pktinfo_v4(&self.socket)
    }

    /// Query whether IPv6 packet-info ancillary data receiving is enabled.
    pub fn recv_pktinfo_v6(&self) -> io::Result<bool> {
        crate::udp::recv_pktinfo_v6(&self.socket)
    }

    /// Retrieve the local socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket
            .local_addr()?
            .as_socket()
            .ok_or_else(|| io::Error::other("failed to retrieve local address"))
    }

    /// Convert into a raw `std::net::UdpSocket`.
    pub fn to_std(self) -> io::Result<StdUdpSocket> {
        Ok(self.socket.into())
    }

    /// Construct from a raw `socket2::Socket`.
    pub fn from_socket(socket: Socket) -> Self {
        Self { socket }
    }

    /// Borrow the inner `socket2::Socket`.
    pub fn socket(&self) -> &Socket {
        &self.socket
    }

    /// Consume and return the inner `socket2::Socket`.
    pub fn into_socket(self) -> Socket {
        self.socket
    }

    #[cfg(unix)]
    pub fn as_raw_fd(&self) -> std::os::unix::io::RawFd {
        use std::os::fd::AsRawFd;
        self.socket.as_raw_fd()
    }

    #[cfg(windows)]
    pub fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
        use std::os::windows::io::AsRawSocket;
        self.socket.as_raw_socket()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_v4_socket() {
        let sock = UdpSocket::v4_dgram().expect("create socket");
        sock.socket
            .bind(&"0.0.0.0:0".parse::<SocketAddr>().unwrap().into())
            .expect("bind");
        let addr = sock.local_addr().expect("addr");
        assert!(addr.is_ipv4());
    }

    #[test]
    fn v4_socket_options_and_family_mismatch() {
        let sock = UdpSocket::v4_dgram().expect("create socket");
        sock.socket
            .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
            .expect("bind");

        sock.set_ttl(37).expect("set ttl");
        assert_eq!(sock.ttl().expect("ttl"), 37);
        sock.set_broadcast(true).expect("set broadcast");
        assert!(sock.broadcast().expect("broadcast"));

        let mismatch = sock.send_to(&[], "[::1]:9".parse().unwrap());
        assert!(mismatch.is_err(), "IPv6 target must fail on IPv4 socket");
    }

    #[test]
    fn v4_multicast_membership_round_trip() {
        let sock = UdpSocket::v4_dgram().expect("create socket");
        sock.socket
            .bind(&"0.0.0.0:0".parse::<SocketAddr>().unwrap().into())
            .expect("bind");
        let group = Ipv4Addr::new(239, 255, 0, 1);

        sock.join_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED)
            .expect("join multicast");
        sock.leave_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED)
            .expect("leave multicast");
    }

    #[test]
    fn v6_hop_limit_round_trip() {
        let sock = UdpSocket::v6_dgram().expect("create socket");
        sock.socket
            .bind(&"[::1]:0".parse::<SocketAddr>().unwrap().into())
            .expect("bind");

        sock.set_hoplimit(23).expect("set hop limit");
        assert_eq!(sock.hoplimit().expect("hop limit"), 23);
    }
}
