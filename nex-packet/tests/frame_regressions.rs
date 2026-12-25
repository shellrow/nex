use nex_packet::frame::{Frame, FrameSlice, FrameView, ParseOption};
use nex_packet::ipv6::Ipv6Packet;

fn ip_option() -> ParseOption {
    ParseOption {
        from_ip_packet: true,
        offset: 0,
    }
}

fn ipv4(fragment_offset: u16) -> Vec<u8> {
    let mut raw = vec![0; 32];
    raw[0] = 0x45;
    raw[2..4].copy_from_slice(&32u16.to_be_bytes());
    raw[6..8].copy_from_slice(&fragment_offset.to_be_bytes());
    raw[9] = 17;
    raw[20..].copy_from_slice(&[0, 1, 0, 2, 0, 12, 0, 0, 1, 2, 3, 4]);
    raw
}

fn ipv6(offset: u16, next: u8) -> Vec<u8> {
    let mut raw = vec![0; 60];
    raw[0] = 0x60;
    raw[4..6].copy_from_slice(&20u16.to_be_bytes());
    raw[6] = 44;
    raw[40] = next;
    raw[42..44].copy_from_slice(&(offset << 3).to_be_bytes());
    raw[48..].copy_from_slice(&[0, 1, 0, 2, 0, 12, 0, 0, 1, 2, 3, 4]);
    raw
}

#[test]
fn noninitial_fragments_preserve_data_without_transport_decoding() {
    for (raw, header_len) in [(ipv4(1), 20), (ipv6(1, 17), 48), (ipv6(1, 60), 48)] {
        let frame = Frame::try_from_buf(&raw, ip_option()).unwrap();
        assert!(frame.transport.is_none());
        assert_eq!(frame.payload.as_ref(), &raw[header_len..]);
        let slices = FrameSlice::try_from_buf(&raw, ip_option()).unwrap();
        assert!(slices.transport.is_none());
        assert_eq!(slices.payload, &raw[header_len..]);
        if header_len == 48 {
            let packet = Ipv6Packet::try_from_buf(&raw).unwrap();
            assert_eq!(packet.payload.as_ref(), &raw[header_len..]);
        }
    }
}

#[test]
fn ipv6_transport_is_decoded_after_extension_header() {
    let raw = ipv6(0, 17);
    let frame = Frame::try_from_buf(&raw, ip_option()).unwrap();
    assert_eq!(frame.transport.unwrap().udp.unwrap().destination, 2);
    assert_eq!(frame.payload.as_ref(), &[1, 2, 3, 4]);
}

#[test]
fn borrowed_payload_excludes_ethernet_padding() {
    let mut raw = vec![0; 14];
    raw[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    raw.extend(ipv4(0));
    raw.extend([0xaa; 14]);
    for option in [
        ParseOption::default(),
        ParseOption {
            from_ip_packet: true,
            offset: 14,
        },
    ] {
        let frame = Frame::try_from_buf(&raw, option.clone()).unwrap();
        let view = FrameView::try_from_buf(&raw, option).unwrap();
        assert_eq!(view.payload, frame.payload.as_ref());
        assert_eq!(view.payload, &[1, 2, 3, 4]);
    }
}

#[test]
fn borrowed_icmp_payloads_match_owned_frames_with_padding() {
    let mut v4 = ipv4(0);
    v4[9] = 1;
    v4[20] = 8;
    let mut v6 = ipv6(0, 58);
    v6[48] = 128;
    for (mut raw, start) in [(v4, 24), (v6, 52)] {
        let end = raw.len();
        raw.extend([0xaa; 8]);
        let frame = Frame::try_from_buf(&raw, ip_option()).unwrap();
        let view = FrameView::try_from_buf(&raw, ip_option()).unwrap();
        assert_eq!(view.payload, &raw[start..end]);
        assert_eq!(view.payload, frame.payload.as_ref());
    }
}

#[test]
fn frame_slice_respects_udp_length_inside_ip_payload() {
    let mut raw = ipv4(0);
    raw.extend_from_slice(&[0x40, 0xaa, 0xbb, 0xcc]);
    let length = raw.len() as u16;
    raw[2..4].copy_from_slice(&length.to_be_bytes());
    let frame = Frame::try_from_buf(&raw, ip_option()).unwrap();
    let slices = FrameSlice::try_from_buf(&raw, ip_option()).unwrap();
    assert_eq!(slices.payload, frame.payload.as_ref());
    assert_eq!(slices.payload, &[1, 2, 3, 4]);
}

#[test]
fn frame_slice_does_not_decode_incomplete_udp_datagrams() {
    let mut raw = ipv4(0);
    raw[24..26].copy_from_slice(&16u16.to_be_bytes());
    let slices = FrameSlice::try_from_buf(&raw, ip_option()).unwrap();
    assert!(slices.transport.is_none());
    assert_eq!(slices.payload, &raw[20..]);
    raw[24..26].copy_from_slice(&7u16.to_be_bytes());
    assert!(FrameSlice::try_from_buf(&raw, ip_option()).is_err());
}

#[test]
fn arp_padding_and_undecodable_ip_are_preserved_in_borrowed_views() {
    use nex_packet::frame::FrameView;
    let mut ethernet = [0u8; 46];
    ethernet[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    ethernet[18..20].copy_from_slice(&[6, 4]);
    ethernet[42..].copy_from_slice(b"tail");
    let view = FrameView::try_from_buf(&ethernet, Default::default()).unwrap();
    assert_eq!(view.payload, b"tail");
    assert_eq!(view.payload.as_ptr(), ethernet[42..].as_ptr());

    ethernet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let view = FrameView::try_from_buf(&ethernet, Default::default()).unwrap();
    assert_eq!(view.payload, &ethernet[14..]);
}

#[test]
fn strict_ipv4_rejects_zero_length_but_lenient_accepts_offload_captures() {
    use nex_packet::{
        ipv4::Ipv4Packet,
        parse::{ParseError, ParseMode},
    };
    let mut raw = ipv4(0);
    raw[2..4].fill(0);
    assert_eq!(
        Frame::try_from_buf(&raw, ip_option())
            .unwrap()
            .payload
            .as_ref(),
        &[1, 2, 3, 4]
    );
    assert!(matches!(
        Ipv4Packet::try_from_buf_with_mode(&raw, ParseMode::Strict),
        Err(ParseError::InvalidLength { value: 0, .. })
    ));
    assert!(Frame::try_from_buf_with_mode(&raw, ip_option(), ParseMode::Strict).is_err());
}

#[test]
fn ipv6_extension_chain_preserves_wire_bytes_and_trait_boundaries() {
    use nex_packet::packet::Packet;
    let mut raw = ipv6(0, 17);
    raw[6] = 0;
    raw[5] += 8;
    raw.splice(40..40, [44, 0, 1, 4, 0, 0, 0, 0]);
    let ip = Ipv6Packet::try_from_buf(&raw).unwrap();
    assert_eq!(ip.to_bytes().as_ref(), raw);
    assert_eq!(Packet::total_len(&ip), raw.len());
    assert_eq!(ip.header_len(), 56);
    assert_eq!(ip.header().as_ref(), &raw[..56]);
    assert_eq!(ip.payload().as_ref(), &raw[56..]);
}

#[test]
fn ipv6_authentication_header_has_consistent_boundaries() {
    use nex_packet::packet::Packet;
    let mut raw = ipv6(0, 51);
    raw[5] += 16;
    raw.splice(48..48, [17, 2, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 3, 4, 5, 6]);
    let ip = Ipv6Packet::try_from_buf(&raw).unwrap();
    let view = FrameView::try_from_buf(&raw, ip_option()).unwrap();
    let slices = FrameSlice::try_from_buf(&raw, ip_option()).unwrap();
    assert_eq!(ip.payload.as_ref(), &raw[64..]);
    assert_eq!(ip.to_bytes().as_ref(), raw);
    assert_eq!(view.payload, slices.payload);
    assert_eq!(view.payload, &[1, 2, 3, 4]);
    assert_eq!(view.transport.unwrap().udp.unwrap().source, 1);
    for len in 48..64 {
        assert!(Ipv6Packet::try_from_buf(&raw[..len]).is_err());
        assert!(FrameSlice::try_from_buf(&raw[..len], ip_option()).is_err());
    }
}

#[test]
fn ipv4_end_of_options_preserves_padding_and_header_boundaries() {
    use nex_packet::{ipv4::Ipv4Packet, packet::Packet};
    let mut raw = ipv4(0);
    raw[0] = 0x47;
    raw[3] = 40;
    raw.splice(20..20, [0; 8]);
    let packet = Ipv4Packet::try_from_buf(&raw).unwrap();
    assert_eq!(packet.header().as_ref(), &raw[..28]);
    assert_eq!(packet.to_bytes().as_ref(), raw);
}

#[test]
fn generic_packet_parsing_preserves_structured_errors() {
    use bytes::Bytes;
    use nex_packet::{ipv4::Ipv4Packet, packet::Packet, tcp::TcpPacket, udp::UdpPacket};
    fn check<P: Packet + std::fmt::Debug>(buf: &[u8], expected: nex_packet::parse::ParseError) {
        assert_eq!(P::try_from_buf(buf).unwrap_err(), expected);
        assert_eq!(
            P::try_from_bytes(Bytes::copy_from_slice(buf)).unwrap_err(),
            expected
        );
    }
    check::<Ipv4Packet>(&[], Ipv4Packet::try_from_buf(&[]).unwrap_err());
    check::<Ipv6Packet>(&[], Ipv6Packet::try_from_buf(&[]).unwrap_err());
    check::<UdpPacket>(&[0; 8], UdpPacket::try_from_buf(&[0; 8]).unwrap_err());
    let mut tcp = [0; 24];
    tcp[12] = 0x60;
    tcp[20..22].copy_from_slice(&[2, 5]);
    check::<TcpPacket>(&tcp, TcpPacket::try_from_buf(&tcp).unwrap_err());
}

#[test]
fn ipv6_builder_links_typed_extensions_and_checks_lengths() {
    use bytes::Bytes;
    use nex_packet::{
        builder::ipv6::Ipv6PacketBuilder, ip::IpNextProtocol, ipv6::Ipv6ExtensionHeader,
        packet::Packet,
    };
    let hop = |next| Ipv6ExtensionHeader::HopByHop {
        next,
        data: Bytes::from_static(&[0; 6]),
    };
    let auth = |len| Ipv6ExtensionHeader::Authentication {
        next: IpNextProtocol::Udp,
        data: Bytes::from(vec![0; len]),
    };
    let builder = Ipv6PacketBuilder::new()
        .extension(hop(IpNextProtocol::Ah))
        .extension(auth(14))
        .payload(Bytes::from_static(&[0, 1, 0, 2, 0, 8, 0, 0]));
    let packet = builder.clone().build().unwrap();
    assert_eq!(packet.header.next_header, IpNextProtocol::Hopopt);
    assert_eq!(packet.header.payload_length, 32);
    assert_eq!(builder.header_bytes().unwrap(), packet.header());
    assert_eq!(
        Ipv6Packet::try_from_bytes(packet.to_bytes()).unwrap(),
        packet
    );
    assert!(
        Ipv6PacketBuilder::new()
            .extension(hop(IpNextProtocol::Tcp))
            .extension(auth(14))
            .build()
            .is_err()
    );
    for len in [0, 10, 15, 1023] {
        assert!(
            Ipv6PacketBuilder::new()
                .extension(auth(len))
                .build()
                .is_err()
        );
    }
}

#[test]
fn borrowed_and_owned_tcp_options_share_the_correct_boundaries() {
    use bytes::Bytes;
    use nex_packet::{packet::Packet, tcp::TcpPacket};
    let mut raw = ipv4(0);
    raw.resize(52, 0);
    raw[3] = 52;
    raw[9] = 6;
    raw[32] = 0x70;
    raw[40..44].copy_from_slice(&[2, 4, 0x05, 0xb4]);
    raw[48..].copy_from_slice(b"data");
    let bytes = Bytes::from(raw);
    let view = FrameView::try_from_buf(&bytes, ip_option()).unwrap();
    let owned = Frame::try_from_bytes(bytes.clone(), ip_option()).unwrap();
    assert_eq!(owned.transport, view.transport);
    assert_eq!(owned.payload.as_ptr(), bytes[48..].as_ptr());
    assert_eq!(view.payload.as_ptr(), bytes[48..].as_ptr());
    let tcp = owned.transport.unwrap().tcp.unwrap();
    assert_eq!(tcp.options[0].data().as_ptr(), bytes[42..].as_ptr());
    let packet = TcpPacket::try_from_bytes(bytes.slice(20..)).unwrap();
    assert_eq!(packet.header_len(), 28);
    assert_eq!(packet.to_bytes(), bytes.slice(20..));
}

#[test]
fn incomplete_icmp_headers_are_preserved_by_all_frame_parsers() {
    let mut raw = ipv4(0);
    raw[9] = 1;
    for len in 24..28 {
        let view = FrameView::try_from_buf(&raw[..len], ip_option()).unwrap();
        let slices = FrameSlice::try_from_buf(&raw[..len], ip_option()).unwrap();
        assert!(slices.transport.is_none());
        assert_eq!(slices.payload, view.payload);
    }
}
