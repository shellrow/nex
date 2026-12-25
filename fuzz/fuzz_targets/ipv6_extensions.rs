#![no_main]

mod support;

use libfuzzer_sys::fuzz_target;
use nex_packet::{ipv6::Ipv6Packet, packet::Packet, parse::ParseMode};

fuzz_target!(|data: &[u8]| {
    let data = support::decode_seed(data);
    let data = data.as_ref();
    if let Ok(packet) = Ipv6Packet::try_from_buf(data) {
        let encoded = packet.to_bytes();
        assert_eq!(encoded.len(), Packet::total_len(&packet));
        assert_eq!(packet.header().as_ref(), &encoded[..packet.header_len()]);
        assert_eq!(packet.payload.as_ref(), &encoded[packet.header_len()..]);
    }
    let _ = Ipv6Packet::try_from_buf_with_mode(data, ParseMode::Strict);
});
