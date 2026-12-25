#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use nex_packet::frame::{Frame, FrameSlice, FrameView, ParseOption};
use nex_packet::parse::ParseMode;

fuzz_target!(|data: &[u8]| {
    let bytes = Bytes::copy_from_slice(data);
    for option in [
        ParseOption::default(),
        ParseOption {
            from_ip_packet: true,
            offset: 0,
        },
    ] {
        let _ = FrameSlice::try_from_buf(data, option.clone());
        for mode in [ParseMode::Strict, ParseMode::Lenient] {
            let owned = Frame::try_from_bytes_with_mode(bytes.clone(), option.clone(), mode);
            let view = FrameView::try_from_buf_with_mode(data, option.clone(), mode);
            match (owned, view) {
                (Ok(owned), Ok(view)) => {
                    assert_eq!(owned.datalink, view.datalink);
                    assert_eq!(owned.ip, view.ip);
                    assert_eq!(owned.transport, view.transport);
                    assert_eq!(owned.payload.as_ref(), view.payload);
                    assert_eq!(owned.packet_len, data.len());
                }
                (Err(left), Err(right)) => assert_eq!(left, right),
                _ => panic!("borrowed and owned frame parsing disagree"),
            }
        }
    }
});
