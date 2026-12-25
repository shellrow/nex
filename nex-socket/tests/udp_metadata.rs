#![cfg(any(target_os = "linux", target_os = "macos"))]

use nex_socket::{
    SocketFamily,
    udp::{UdpConfig, UdpSocket},
};
use std::{net::SocketAddr, time::Duration};

fn config(addr: SocketAddr) -> UdpConfig {
    UdpConfig::new_with_family(SocketFamily::from_socket_addr(&addr))
        .with_bind(addr)
        .with_recv_pktinfo(true)
        .with_read_timeout(Duration::from_secs(2))
}

#[test]
fn receives_ipv4_and_ipv6_packet_info_on_loopback() {
    for addr in ["127.0.0.1:0", "[::1]:0"] {
        let addr = addr.parse().unwrap();
        let receiver = UdpSocket::from_config(&config(addr)).unwrap();
        let sender = std::net::UdpSocket::bind(addr).unwrap();
        let target = receiver.local_addr().unwrap();
        sender.send_to(b"hello", target).unwrap();
        let mut buf = [0; 5];
        let meta = receiver.recv_msg(&mut buf).unwrap();
        assert_eq!(meta.bytes_read, buf.len());
        assert_eq!(&buf, b"hello");
        assert_eq!(meta.source_addr, sender.local_addr().unwrap());
        assert_eq!(meta.destination_addr, Some(target.ip()));
        assert!(meta.interface_index.is_some_and(|index| index > 0));
    }
}

#[cfg(feature = "async")]
#[test]
fn async_metadata_reports_truncation_and_preserves_message_boundaries() {
    use nex_socket::udp::{AsyncUdpSocket, UdpSendMeta};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let addr = addr.parse().unwrap();
            let receiver = AsyncUdpSocket::from_config(&config(addr)).unwrap();
            let sender = AsyncUdpSocket::from_config(&config(addr)).unwrap();
            let target = receiver.local_addr().unwrap();
            let info = UdpSendMeta {
                source_addr: Some(target.ip()),
                interface_index: None,
            };
            for data in [b"hello".as_slice(), b"ok", b""] {
                assert_eq!(
                    sender.send_msg(data, target, Some(&info)).await.unwrap(),
                    data.len()
                );
                let mut buf = [0; 2];
                let meta = receiver.recv_msg(&mut buf).await.unwrap();
                assert_eq!(meta.truncated, data.len() > buf.len());
                assert_eq!(meta.bytes_read, data.len().min(buf.len()));
                assert_eq!(meta.destination_addr, Some(target.ip()));
                assert_eq!(meta.source_addr, sender.local_addr().unwrap());
                assert_eq!(&buf[..meta.bytes_read], &data[..meta.bytes_read]);
            }
        }
        let socket = AsyncUdpSocket::from_config(
            &config("127.0.0.1:0".parse().unwrap()).with_read_timeout(Duration::from_millis(30)),
        )
        .unwrap();
        let error = tokio::time::timeout(Duration::from_secs(2), socket.recv_msg(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    });
}
