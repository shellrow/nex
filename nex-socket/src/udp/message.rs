//! Unix UDP ancillary data shared by blocking and Tokio sockets.
#![allow(clippy::useless_conversion)]

use super::{UdpRecvMeta, UdpSendMeta};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::RawFd;

pub(super) fn send(
    raw_fd: RawFd,
    buf: &[u8],
    target: SocketAddr,
    meta: Option<&UdpSendMeta>,
) -> io::Result<usize> {
    use nix::sys::socket::{MsgFlags, SockaddrIn, SockaddrIn6, sendmsg};
    use std::io::IoSlice;

    let iov = [IoSlice::new(buf)];
    let packet_info_meta =
        meta.filter(|meta| meta.source_addr.is_some() || meta.interface_index.is_some());

    match target {
        SocketAddr::V4(addr) => {
            let sockaddr = SockaddrIn::from(addr);
            #[cfg(any(
                target_os = "android",
                target_os = "linux",
                target_os = "netbsd",
                target_vendor = "apple"
            ))]
            {
                if let Some(meta) = packet_info_meta {
                    if meta.source_addr.is_some_and(|src| !src.is_ipv4()) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "source_addr family does not match target",
                        ));
                    }
                    // SAFETY: A zero bit pattern is a valid initial
                    // `in_pktinfo` value.
                    let mut pktinfo: libc::in_pktinfo = unsafe { std::mem::zeroed() };
                    if let Some(src) = meta.source_addr.and_then(|ip| match ip {
                        IpAddr::V4(v4) => Some(v4),
                        IpAddr::V6(_) => None,
                    }) {
                        #[cfg(target_os = "netbsd")]
                        {
                            pktinfo.ipi_addr.s_addr = u32::from_ne_bytes(src.octets());
                        }
                        #[cfg(not(target_os = "netbsd"))]
                        {
                            pktinfo.ipi_spec_dst.s_addr = u32::from_ne_bytes(src.octets());
                        }
                    }
                    if let Some(ifindex) = meta.interface_index {
                        pktinfo.ipi_ifindex = ifindex.try_into().map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "interface_index is out of range for this platform",
                            )
                        })?;
                    }
                    let cmsgs = [nix::sys::socket::ControlMessage::Ipv4PacketInfo(&pktinfo)];
                    return sendmsg(raw_fd, &iov, &cmsgs, MsgFlags::empty(), Some(&sockaddr))
                        .map_err(|e| io::Error::from_raw_os_error(e as i32));
                }
            }
            if packet_info_meta.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "send_msg packet-info metadata is not supported on this platform",
                ));
            }
            sendmsg(raw_fd, &iov, &[], MsgFlags::empty(), Some(&sockaddr))
                .map_err(|e| io::Error::from_raw_os_error(e as i32))
        }
        SocketAddr::V6(addr) => {
            let sockaddr = SockaddrIn6::from(addr);
            #[cfg(any(
                target_os = "android",
                target_os = "freebsd",
                target_os = "linux",
                target_os = "netbsd",
                target_vendor = "apple"
            ))]
            {
                if let Some(meta) = packet_info_meta {
                    if meta.source_addr.is_some_and(|src| !src.is_ipv6()) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "source_addr family does not match target",
                        ));
                    }
                    // SAFETY: A zero bit pattern is a valid initial
                    // `in6_pktinfo` value.
                    let mut pktinfo: libc::in6_pktinfo = unsafe { std::mem::zeroed() };
                    if let Some(src) = meta.source_addr.and_then(|ip| match ip {
                        IpAddr::V4(_) => None,
                        IpAddr::V6(v6) => Some(v6),
                    }) {
                        pktinfo.ipi6_addr.s6_addr = src.octets();
                    }
                    if let Some(ifindex) = meta.interface_index {
                        pktinfo.ipi6_ifindex = ifindex.try_into().map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "interface_index is out of range for this platform",
                            )
                        })?;
                    }
                    let cmsgs = [nix::sys::socket::ControlMessage::Ipv6PacketInfo(&pktinfo)];
                    return sendmsg(raw_fd, &iov, &cmsgs, MsgFlags::empty(), Some(&sockaddr))
                        .map_err(|e| io::Error::from_raw_os_error(e as i32));
                }
            }
            if packet_info_meta.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "send_msg packet-info metadata is not supported on this platform",
                ));
            }
            sendmsg(raw_fd, &iov, &[], MsgFlags::empty(), Some(&sockaddr))
                .map_err(|e| io::Error::from_raw_os_error(e as i32))
        }
    }
}

pub(super) fn receive(raw_fd: RawFd, buf: &mut [u8]) -> io::Result<UdpRecvMeta> {
    use nix::sys::socket::{MsgFlags, SockaddrStorage, recvmsg};
    use std::io::IoSliceMut;

    let mut iov = [IoSliceMut::new(buf)];
    #[cfg(any(
        target_os = "android",
        target_os = "fuchsia",
        target_os = "linux",
        target_vendor = "apple",
        target_os = "netbsd"
    ))]
    let mut cmsgspace = nix::cmsg_space!(libc::in_pktinfo, libc::in6_pktinfo);
    #[cfg(all(
        not(any(
            target_os = "android",
            target_os = "fuchsia",
            target_os = "linux",
            target_vendor = "apple",
            target_os = "netbsd"
        )),
        any(target_os = "freebsd", target_os = "openbsd")
    ))]
    let mut cmsgspace = nix::cmsg_space!(libc::in6_pktinfo);
    #[cfg(all(
        not(any(
            target_os = "android",
            target_os = "fuchsia",
            target_os = "linux",
            target_vendor = "apple",
            target_os = "netbsd"
        )),
        not(any(target_os = "freebsd", target_os = "openbsd"))
    ))]
    let mut cmsgspace = nix::cmsg_space!(libc::c_int);
    let msg = recvmsg::<SockaddrStorage>(raw_fd, &mut iov, Some(&mut cmsgspace), MsgFlags::empty())
        .map_err(|e| io::Error::from_raw_os_error(e as i32))?;

    let source_addr = msg
        .address
        .and_then(|addr: SockaddrStorage| {
            if let Some(v4) = addr.as_sockaddr_in() {
                return Some(SocketAddr::from(*v4));
            }
            if let Some(v6) = addr.as_sockaddr_in6() {
                return Some(SocketAddr::from(*v6));
            }
            None
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid source address"))?;

    let mut meta = UdpRecvMeta {
        bytes_read: msg.bytes,
        truncated: msg.flags.contains(MsgFlags::MSG_TRUNC),
        source_addr,
        destination_addr: None,
        interface_index: None,
    };

    for cmsg in msg.cmsgs().map_err(io::Error::from)? {
        match cmsg {
            #[cfg(any(
                target_os = "android",
                target_os = "fuchsia",
                target_os = "linux",
                target_vendor = "apple",
                target_os = "netbsd"
            ))]
            nix::sys::socket::ControlMessageOwned::Ipv4PacketInfo(info) => {
                let destination =
                    IpAddr::V4(std::net::Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes()));
                let index = info.ipi_ifindex.try_into().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "received invalid interface index",
                    )
                })?;
                meta.destination_addr = Some(destination);
                meta.interface_index = Some(index);
                break;
            }
            #[cfg(any(
                target_os = "android",
                target_os = "freebsd",
                target_os = "linux",
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos",
                target_os = "visionos",
                target_os = "watchos",
                target_os = "netbsd",
                target_os = "openbsd"
            ))]
            nix::sys::socket::ControlMessageOwned::Ipv6PacketInfo(info) => {
                let destination = IpAddr::V6(std::net::Ipv6Addr::from(info.ipi6_addr.s6_addr));
                let index = info.ipi6_ifindex.try_into().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "received invalid interface index",
                    )
                })?;
                meta.destination_addr = Some(destination);
                meta.interface_index = Some(index);
                break;
            }
            _ => {}
        }
    }

    Ok(meta)
}
