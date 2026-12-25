use bytes::Bytes;
use nex_packet::builder::udp::UdpPacketBuilder;
use nex_packet::icmpv6::MutableIcmpv6Packet;
use nex_packet::packet::{MutablePacket, Packet};
use nex_packet::tcp::MutableTcpPacket;
use nex_packet::udp::MutableUdpPacket;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn udp_zero_checksum_is_encoded_as_all_ones() {
    for (address, payload) in [
        (IpAddr::V4(Ipv4Addr::LOCALHOST), [0x01, 0xd5]),
        (IpAddr::V6(Ipv6Addr::LOCALHOST), [0xff, 0xd5]),
    ] {
        // Ports 1 and 2, length 10, and these payloads sum to negative zero.
        let packet = UdpPacketBuilder::new(address, address)
            .source(1)
            .destination(2)
            .payload(Bytes::copy_from_slice(&payload))
            .build()
            .unwrap();
        assert_eq!(packet.header.checksum, 0xffff);
        let mut raw = packet.to_bytes().to_vec();
        let mut mutable = MutableUdpPacket::new(&mut raw).unwrap();
        match address {
            IpAddr::V4(ip) => mutable.set_ipv4_checksum_context(ip, ip),
            IpAddr::V6(ip) => mutable.set_ipv6_checksum_context(ip, ip),
        }
        assert_eq!(mutable.recompute_checksum(), Some(0xffff));
    }
}

#[test]
fn changing_pseudo_header_invalidates_transport_checksums() {
    let source = Ipv6Addr::LOCALHOST;
    let destination = "2001:db8::1".parse().unwrap();
    let changed_destination = "2001:db8::2".parse().unwrap();
    macro_rules! check_context {
        ($packet:expr) => {{
            let mut packet = $packet;
            packet.set_ipv6_checksum_context(source, destination);
            packet.recompute_checksum().unwrap();
            assert!(!packet.is_checksum_dirty());
            packet.set_ipv6_checksum_context(source, changed_destination);
            assert!(packet.is_checksum_dirty());
            packet.enable_auto_checksum();
            let previous = packet.checksum();
            packet.set_ipv6_checksum_context(source, destination);
            assert_ne!(packet.checksum(), previous);
            assert!(!packet.is_checksum_dirty());
            assert_eq!(Some(packet.checksum()), packet.recompute_checksum());
        }};
    }
    let mut udp = [0, 1, 0, 2, 0, 8, 0, 0];
    check_context!(MutableUdpPacket::new(&mut udp).unwrap());
    let mut tcp = [0; 20];
    tcp[12] = 0x50;
    check_context!(MutableTcpPacket::new(&mut tcp).unwrap());
    let mut icmpv6 = [128, 0, 0, 0, 0, 0, 0, 0];
    check_context!(MutableIcmpv6Packet::new(&mut icmpv6).unwrap());
}

// Independent wide accumulator for inputs larger than a normal IP datagram.
fn reference_checksum(data: &[u8], skipword: usize, initial: u64) -> u16 {
    let mut sum = initial;
    for (index, word) in data.chunks(2).enumerate() {
        if index != skipword {
            sum += ((word[0] as u64) << 8) | u64::from(*word.get(1).unwrap_or(&0));
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[test]
fn checksum_handles_inputs_that_overflow_a_u32_accumulator() {
    for length in [131_074, 131_076, 200_001] {
        let data = vec![0xff; length];
        assert_eq!(
            nex_packet::util::checksum(&data, usize::MAX),
            reference_checksum(&data, usize::MAX, 0)
        );
    }
}

#[test]
fn transport_checksum_handles_large_split_inputs() {
    use nex_packet::{ip::IpNextProtocol, util};
    let data = vec![0xff; 200_001];
    let source = Ipv6Addr::LOCALHOST;
    // Two ::1 addresses, UDP protocol, and the 32-bit length's two words.
    let length = data.len() as u64;
    let initial = 2 + 17 + (length >> 16) + (length & 0xffff);
    let expected = reference_checksum(&data, 3, initial);
    for split in [0, 1, 65_535, 131_073, data.len()] {
        assert_eq!(
            util::ipv6_checksum(
                &data[..split],
                3,
                &data[split..],
                &source,
                &source,
                IpNextProtocol::Udp
            ),
            expected
        );
    }
}

#[test]
fn split_checksum_matches_reference_at_every_byte_and_skip_position() {
    use nex_packet::{ip::IpNextProtocol, util};
    let data: Vec<u8> = (0..73).map(|n| (n * 137) as u8).collect();
    for length in [0, 1, 2, 3, 20, 71, 72, 73] {
        let data = &data[..length];
        for skip in (0..=length / 2 + 1).chain([usize::MAX]) {
            let expected = reference_checksum(data, skip, 17 + length as u64);
            for split in 0..=length {
                assert_eq!(
                    util::ipv4_checksum(
                        &data[..split],
                        skip,
                        &data[split..],
                        &Ipv4Addr::UNSPECIFIED,
                        &Ipv4Addr::UNSPECIFIED,
                        IpNextProtocol::Udp
                    ),
                    expected,
                    "length {length}, skip {skip}, split {split}"
                );
            }
        }
    }
}

#[test]
fn mutable_udp_checksum_excludes_trailing_capture_bytes() {
    use nex_packet::udp::{self, UdpPacket};
    let mut data = [0, 1, 0, 2, 0, 9, 0, 0, 0xab, 0xcd, 0xef];
    let packet = UdpPacket::try_from_buf(&data).unwrap();
    let mut view = MutableUdpPacket::new(&mut data).unwrap();
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        match ip {
            IpAddr::V4(addr) => view.set_ipv4_checksum_context(addr, addr),
            IpAddr::V6(addr) => view.set_ipv6_checksum_context(addr, addr),
        }
        assert_eq!(
            view.recompute_checksum(),
            Some(udp::checksum(&packet, &ip, &ip))
        );
    }
    assert_eq!(&view.packet()[9..], &[0xcd, 0xef]);
}

#[test]
fn invalid_mutated_udp_lengths_do_not_panic_or_commit_a_checksum() {
    let mut data = [0, 1, 0, 2, 0, 9, 0, 0, 0xab];
    let mut view = MutableUdpPacket::new(&mut data).unwrap();
    view.set_ipv4_checksum_context(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST);
    view.enable_auto_checksum();
    let original = view.checksum();
    for length in [1, 7, 10, u16::MAX] {
        view.set_length(length);
        assert_eq!(view.payload().len(), view.payload_mut().len());
        assert!(view.is_checksum_dirty());
        assert_eq!(view.recompute_checksum(), None);
        assert_eq!(view.checksum(), original);
    }
    view.set_length(9);
    assert_eq!(view.payload(), &[0xab]);
    assert!(!view.is_checksum_dirty());
}

#[test]
fn split_udp_payload_matches_the_complete_datagram_checksum() {
    use nex_packet::udp::{self, UdpPacket};
    let raw = [0, 1, 0, 2, 0, 13, 0, 0, 0x12, 0x34, 0x56, 0x78, 0x9a];
    let ip4 = Ipv4Addr::LOCALHOST;
    let ip6 = Ipv6Addr::LOCALHOST;
    for split in 8..=raw.len() {
        let mut prefix = raw;
        prefix[5] = split as u8;
        let packet = UdpPacket::try_from_buf(&prefix[..split]).unwrap();
        let tail = &raw[split..];
        let ipv4_sum = 2 * (0x7f00 + 1);
        let ipv6_sum = 2;
        let pseudo = 17 + raw.len() as u64;
        assert_eq!(
            udp::ipv4_checksum_adv(&packet, tail, &ip4, &ip4),
            reference_checksum(&raw, 3, ipv4_sum + pseudo)
        );
        assert_eq!(
            udp::ipv6_checksum_adv(&packet, tail, &ip6, &ip6),
            reference_checksum(&raw, 3, ipv6_sum + pseudo)
        );
    }
}
