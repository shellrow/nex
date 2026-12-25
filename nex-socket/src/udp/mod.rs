//! UDP socket.
//!
//! Provides synchronous and asynchronous UDP APIs along with
//! configuration utilities for common socket options.
#[cfg(feature = "async")]
mod async_impl;
mod config;
#[cfg(unix)]
mod message;
mod sync_impl;

use std::io;

use socket2::{Protocol, Socket};

use crate::SocketFamily;

#[cfg(any(
    target_os = "android",
    target_os = "fuchsia",
    target_os = "linux",
    target_vendor = "apple"
))]
fn set_bool_sockopt(
    socket: &Socket,
    level: libc::c_int,
    optname: libc::c_int,
    on: bool,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let value: libc::c_int = if on { 1 } else { 0 };
    // SAFETY: The socket descriptor is open and `value` is readable with the
    // exact size supplied for the duration of setsockopt.
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            optname,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(any(
    target_os = "android",
    target_os = "fuchsia",
    target_os = "linux",
    target_vendor = "apple"
))]
fn get_bool_sockopt(socket: &Socket, level: libc::c_int, optname: libc::c_int) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: The socket descriptor is open; `value` and `len` are writable for
    // the duration of getsockopt.
    let ret = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            optname,
            (&mut value as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if ret == 0 {
        Ok(value != 0)
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) fn set_recv_pktinfo(socket: &Socket, family: SocketFamily, on: bool) -> io::Result<()> {
    match family {
        SocketFamily::IPV4 => set_recv_pktinfo_v4(socket, on),
        SocketFamily::IPV6 => set_recv_pktinfo_v6(socket, on),
    }
}

#[cfg(any(
    target_os = "android",
    target_os = "fuchsia",
    target_os = "linux",
    target_vendor = "apple"
))]
pub(crate) fn set_recv_pktinfo_v4(socket: &Socket, on: bool) -> io::Result<()> {
    set_bool_sockopt(socket, libc::IPPROTO_IP, libc::IP_PKTINFO, on)
}

#[cfg(not(any(
    target_os = "android",
    target_os = "fuchsia",
    target_os = "linux",
    target_vendor = "apple"
)))]
pub(crate) fn set_recv_pktinfo_v4(_socket: &Socket, _on: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "IP_PKTINFO is not supported on this platform",
    ))
}

#[cfg(any(
    target_os = "android",
    target_os = "fuchsia",
    target_os = "linux",
    target_vendor = "apple"
))]
pub(crate) fn set_recv_pktinfo_v6(socket: &Socket, on: bool) -> io::Result<()> {
    set_bool_sockopt(socket, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, on)
}

#[cfg(not(any(
    target_os = "android",
    target_os = "fuchsia",
    target_os = "linux",
    target_vendor = "apple"
)))]
pub(crate) fn set_recv_pktinfo_v6(_socket: &Socket, _on: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "IPV6_RECVPKTINFO is not supported on this platform",
    ))
}

#[cfg(any(
    target_os = "android",
    target_os = "fuchsia",
    target_os = "linux",
    target_vendor = "apple"
))]
pub(crate) fn recv_pktinfo_v4(socket: &Socket) -> io::Result<bool> {
    get_bool_sockopt(socket, libc::IPPROTO_IP, libc::IP_PKTINFO)
}

#[cfg(not(any(
    target_os = "android",
    target_os = "fuchsia",
    target_os = "linux",
    target_vendor = "apple"
)))]
pub(crate) fn recv_pktinfo_v4(_socket: &Socket) -> io::Result<bool> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "IP_PKTINFO is not supported on this platform",
    ))
}

#[cfg(any(
    target_os = "android",
    target_os = "fuchsia",
    target_os = "linux",
    target_vendor = "apple"
))]
pub(crate) fn recv_pktinfo_v6(socket: &Socket) -> io::Result<bool> {
    get_bool_sockopt(socket, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
}

#[cfg(not(any(
    target_os = "android",
    target_os = "fuchsia",
    target_os = "linux",
    target_vendor = "apple"
)))]
pub(crate) fn recv_pktinfo_v6(_socket: &Socket) -> io::Result<bool> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "IPV6_RECVPKTINFO is not supported on this platform",
    ))
}

#[cfg(feature = "async")]
pub use async_impl::*;
pub use config::*;
pub use sync_impl::*;

fn configured_socket(config: &UdpConfig, nonblocking: bool) -> io::Result<Socket> {
    config.validate()?;

    let socket = Socket::new(
        config.socket_family.to_domain(),
        config.socket_type.to_sock_type(),
        Some(Protocol::UDP),
    )?;

    socket.set_nonblocking(nonblocking)?;

    // Set socket options based on configuration
    if let Some(flag) = config.reuseaddr {
        socket.set_reuse_address(flag)?;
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
    if let Some(flag) = config.reuseport {
        socket.set_reuse_port(flag)?;
    }
    if let Some(flag) = config.broadcast {
        socket.set_broadcast(flag)?;
    }
    if let Some(ttl) = config.ttl {
        socket.set_ttl_v4(ttl)?;
    }
    if let Some(hoplimit) = config.hoplimit {
        socket.set_unicast_hops_v6(hoplimit)?;
    }
    if let Some(timeout) = config.read_timeout {
        socket.set_read_timeout(Some(timeout))?;
    }
    if let Some(timeout) = config.write_timeout {
        socket.set_write_timeout(Some(timeout))?;
    }
    if let Some(size) = config.recv_buffer_size {
        socket.set_recv_buffer_size(size)?;
    }
    if let Some(size) = config.send_buffer_size {
        socket.set_send_buffer_size(size)?;
    }
    if let Some(tos) = config.tos {
        socket.set_tos_v4(tos)?;
    }
    crate::apply_tclass_v6(&socket, config.tclass_v6)?;
    if let Some(only_v6) = config.only_v6 {
        socket.set_only_v6(only_v6)?;
    }
    if let Some(on) = config.recv_pktinfo {
        crate::udp::set_recv_pktinfo(&socket, config.socket_family, on)?;
    }

    // Linux: optional interface name
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
    if let Some(iface) = &config.bind_device {
        socket.bind_device(Some(iface.as_bytes()))?;
    }

    // bind to the specified address if provided
    if let Some(addr) = config.bind_addr {
        socket.bind(&addr.into())?;
    }

    Ok(socket)
}
