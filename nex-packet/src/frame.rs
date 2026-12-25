use bytes::Bytes;
use nex_core::mac::MacAddr;

use crate::{
    arp::{ArpHeader, ArpPacket},
    ethernet::{EtherType, EthernetHeader, EthernetPacket},
    icmp::{IcmpHeader, IcmpPacket},
    icmpv6::{Icmpv6Header, Icmpv6Packet},
    ip::IpNextProtocol,
    ipv4::{Ipv4Header, parse_ipv4_parts},
    ipv6::{Ipv6Header, ipv6_layout},
    parse::{ParseError, ParseMode},
    tcp::{TcpHeader, TcpPacket},
    udp::{UdpHeader, UdpPacket},
};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct DatalinkLayer {
    pub ethernet: Option<EthernetHeader>,
    pub arp: Option<ArpHeader>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct IpLayer {
    pub ipv4: Option<Ipv4Header>,
    pub ipv6: Option<Ipv6Header>,
    pub icmp: Option<IcmpHeader>,
    pub icmpv6: Option<Icmpv6Header>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct TransportLayer {
    pub tcp: Option<TcpHeader>,
    pub udp: Option<UdpHeader>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Default)]
pub struct ParseOption {
    pub from_ip_packet: bool,
    pub offset: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Frame {
    pub datalink: Option<DatalinkLayer>,
    pub ip: Option<IpLayer>,
    pub transport: Option<TransportLayer>,
    pub payload: Bytes,
    pub packet_len: usize,
}

/// Allocation-free borrowed slices for each decoded frame layer.
///
/// This view identifies protocol boundaries without constructing owned packet
/// headers. Use the protocol-specific parser for decoded fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameSlice<'a> {
    /// Complete captured input.
    pub packet: &'a [u8],
    /// Link-layer header, when the input includes one.
    pub datalink: Option<&'a [u8]>,
    /// IP or ARP header, including variable-length options/extensions.
    pub network: Option<&'a [u8]>,
    /// TCP, UDP, ICMP, or ICMPv6 header.
    pub transport: Option<&'a [u8]>,
    /// Bytes after the last recognized header.
    pub payload: &'a [u8],
    /// Decoded Ethernet type when available.
    pub ethertype: Option<EtherType>,
    /// Decoded IP next-header value when available.
    pub ip_protocol: Option<IpNextProtocol>,
}

impl<'a> FrameSlice<'a> {
    /// Parse layer boundaries without copying or allocating packet bytes.
    pub fn try_from_buf(packet: &'a [u8], option: ParseOption) -> Result<Self, ParseError> {
        let (datalink, ethertype, network_bytes) = if option.from_ip_packet {
            let network_bytes = packet
                .get(option.offset..)
                .ok_or(ParseError::InvalidLength {
                    context: "frame IP offset",
                    value: option.offset,
                })?;
            let ethertype = match network_bytes.first().map(|byte| byte >> 4) {
                Some(4) => EtherType::Ipv4,
                Some(6) => EtherType::Ipv6,
                _ => {
                    return Err(ParseError::Malformed {
                        context: "frame IP version",
                    });
                }
            };
            (None, ethertype, network_bytes)
        } else {
            if packet.len() < 14 {
                return Err(ParseError::BufferTooShort {
                    context: "Ethernet frame",
                    minimum: 14,
                    actual: packet.len(),
                });
            }
            (
                Some(&packet[..14]),
                EtherType::new(u16::from_be_bytes([packet[12], packet[13]])),
                &packet[14..],
            )
        };

        let mut view = Self {
            packet,
            datalink,
            network: None,
            transport: None,
            payload: network_bytes,
            ethertype: Some(ethertype),
            ip_protocol: None,
        };

        match ethertype {
            EtherType::Ipv4 => view.parse_ipv4(network_bytes)?,
            EtherType::Ipv6 => view.parse_ipv6(network_bytes)?,
            EtherType::Arp if network_bytes.len() >= 28 && network_bytes[4..6] == [6, 4] => {
                view.network = Some(&network_bytes[..28]);
                view.payload = &network_bytes[28..];
            }
            _ => {}
        }
        Ok(view)
    }

    fn parse_ipv4(&mut self, bytes: &'a [u8]) -> Result<(), ParseError> {
        if bytes.len() < 20 {
            return Err(ParseError::BufferTooShort {
                context: "IPv4 frame",
                minimum: 20,
                actual: bytes.len(),
            });
        }
        if bytes[0] >> 4 != 4 {
            return Err(ParseError::Malformed {
                context: "IPv4 frame version",
            });
        }
        let header_len = (bytes[0] as usize & 0x0f) * 4;
        if header_len < 20 || header_len > bytes.len() {
            return Err(ParseError::InvalidLength {
                context: "IPv4 frame header",
                value: header_len,
            });
        }
        let declared = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        let packet_len = if declared == 0 {
            bytes.len()
        } else {
            declared.min(bytes.len())
        };
        if packet_len < header_len {
            return Err(ParseError::InvalidLength {
                context: "IPv4 frame total length",
                value: declared,
            });
        }
        self.network = Some(&bytes[..header_len]);
        let protocol = IpNextProtocol::new(bytes[9]);
        self.ip_protocol = Some(protocol);
        if u16::from_be_bytes([bytes[6], bytes[7]]) & 0x1fff != 0 {
            self.payload = &bytes[header_len..packet_len];
            return Ok(());
        }
        self.parse_transport(protocol, &bytes[header_len..packet_len])
    }

    fn parse_ipv6(&mut self, bytes: &'a [u8]) -> Result<(), ParseError> {
        let layout = ipv6_layout(bytes, false, |_, _| {})?;
        self.network = Some(&bytes[..layout.header_len]);
        self.ip_protocol = Some(layout.protocol);
        if layout.noninitial_fragment {
            self.payload = layout.payload;
            return Ok(());
        }
        self.parse_transport(layout.protocol, layout.payload)
    }

    fn parse_transport(
        &mut self,
        protocol: IpNextProtocol,
        mut bytes: &'a [u8],
    ) -> Result<(), ParseError> {
        let header_len = match protocol {
            IpNextProtocol::Tcp => {
                if bytes.len() < 20 {
                    self.payload = bytes;
                    return Ok(());
                }
                let length = (bytes[12] as usize >> 4) * 4;
                if length < 20 || length > bytes.len() {
                    return Err(ParseError::InvalidLength {
                        context: "TCP frame header",
                        value: length,
                    });
                }
                length
            }
            IpNextProtocol::Udp => {
                if bytes.len() < 8 {
                    self.payload = bytes;
                    return Ok(());
                }
                let length = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
                if length < 8 {
                    return Err(ParseError::InvalidLength {
                        context: "UDP frame length",
                        value: length,
                    });
                }
                if length > bytes.len() {
                    self.payload = bytes;
                    return Ok(());
                }
                bytes = &bytes[..length];
                8
            }
            IpNextProtocol::Icmp | IpNextProtocol::Icmpv6 => {
                let valid_family = matches!(
                    (self.ethertype, protocol),
                    (Some(EtherType::Ipv4), IpNextProtocol::Icmp)
                        | (Some(EtherType::Ipv6), IpNextProtocol::Icmpv6)
                );
                if !valid_family || bytes.len() < 8 {
                    self.payload = bytes;
                    return Ok(());
                }
                4
            }
            _ => {
                self.payload = bytes;
                return Ok(());
            }
        };
        self.transport = Some(&bytes[..header_len]);
        self.payload = &bytes[header_len..];
        Ok(())
    }
}

impl Frame {
    /// Explicitly parse the decoded UDP payload as QUIC, without port-based
    /// detection or authentication. Returns `None` for frames without UDP.
    pub fn quic_packets(
        &self,
        options: crate::quic::QuicParseOptions,
    ) -> Option<crate::quic::QuicDatagram<'_>> {
        self.transport.as_ref()?.udp.as_ref()?;
        Some(crate::quic::QuicDatagram::new(&self.payload, options))
    }

    /// Parse a frame from a raw buffer.
    ///
    /// Unknown or currently unsupported payloads are preserved in `payload`
    /// so callers can still inspect the raw bytes.
    pub fn from_buf(packet: &[u8], option: ParseOption) -> Option<Self> {
        Self::try_from_buf(packet, option).ok()
    }

    /// Parse a frame and return a structured error on failure.
    pub fn try_from_buf(packet: &[u8], option: ParseOption) -> Result<Self, ParseError> {
        Self::try_from_buf_with_mode(packet, option, ParseMode::Lenient)
    }

    /// Parse a frame from owned bytes while preserving payload slices when possible.
    pub fn try_from_bytes(packet: Bytes, option: ParseOption) -> Result<Self, ParseError> {
        Self::try_from_bytes_with_mode(packet, option, ParseMode::Lenient)
    }

    /// Parse a frame using the requested validation mode.
    pub fn try_from_buf_with_mode(
        packet: &[u8],
        option: ParseOption,
        mode: ParseMode,
    ) -> Result<Self, ParseError> {
        Ok(FrameView::try_from_buf_with_mode(packet, option, mode)?
            .into_owned(Bytes::copy_from_slice))
    }

    /// Parse an owned frame using the requested validation mode.
    pub fn try_from_bytes_with_mode(
        packet: Bytes,
        option: ParseOption,
        mode: ParseMode,
    ) -> Result<Self, ParseError> {
        let store = |slice: &[u8]| packet.slice_ref(slice);
        Ok(FrameView::parse(&packet, option, mode, store)?.into_owned(store))
    }

    /// Parse a frame using validation-oriented strict IP parsing.
    #[deprecated(note = "use Frame::try_from_buf_with_mode with ParseMode::Strict")]
    pub fn try_from_buf_strict(packet: &[u8], option: ParseOption) -> Result<Self, ParseError> {
        Self::try_from_buf_with_mode(packet, option, ParseMode::Strict)
    }

    /// Parse a frame from owned bytes using validation-oriented strict IP parsing.
    #[deprecated(note = "use Frame::try_from_bytes_with_mode with ParseMode::Strict")]
    pub fn try_from_bytes_strict(packet: Bytes, option: ParseOption) -> Result<Self, ParseError> {
        Self::try_from_bytes_with_mode(packet, option, ParseMode::Strict)
    }

    /// Parse a frame using validation-oriented strict IP parsing.
    #[deprecated(note = "use Frame::try_from_buf_with_mode with ParseMode::Strict")]
    pub fn from_buf_strict(packet: &[u8], option: ParseOption) -> Option<Self> {
        Self::try_from_buf_with_mode(packet, option, ParseMode::Strict).ok()
    }
}

/// Borrowed-payload frame view with decoded owned headers.
///
/// The payload is never copied. IPv4 and TCP options may allocate storage.
/// Use [`FrameSlice`] for allocation-free inspection of layer boundaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameView<'a> {
    pub datalink: Option<DatalinkLayer>,
    pub ip: Option<IpLayer>,
    pub transport: Option<TransportLayer>,
    pub payload: &'a [u8],
    pub packet_len: usize,
}

impl<'a> FrameView<'a> {
    /// Explicitly parse the decoded UDP payload as QUIC, without port-based
    /// detection or authentication. Returns `None` for frames without UDP.
    pub fn quic_packets(
        &self,
        options: crate::quic::QuicParseOptions,
    ) -> Option<crate::quic::QuicDatagram<'_>> {
        self.transport.as_ref()?.udp.as_ref()?;
        Some(crate::quic::QuicDatagram::new(self.payload, options))
    }

    /// Decode headers and borrow the payload directly from `packet`.
    pub fn from_buf(packet: &'a [u8], option: ParseOption) -> Option<Self> {
        Self::try_from_buf(packet, option).ok()
    }

    /// Parse a frame view and return a structured error on failure.
    pub fn try_from_buf(packet: &'a [u8], option: ParseOption) -> Result<Self, ParseError> {
        Self::try_from_buf_with_mode(packet, option, ParseMode::Lenient)
    }

    /// Decode headers using the requested IP validation mode.
    pub fn try_from_buf_with_mode(
        packet: &'a [u8],
        option: ParseOption,
        mode: ParseMode,
    ) -> Result<Self, ParseError> {
        Self::parse(packet, option, mode, Bytes::copy_from_slice)
    }

    fn into_owned(self, store: impl Fn(&[u8]) -> Bytes) -> Frame {
        Frame {
            datalink: self.datalink,
            ip: self.ip,
            transport: self.transport,
            payload: store(self.payload),
            packet_len: self.packet_len,
        }
    }

    fn parse(
        packet: &'a [u8],
        option: ParseOption,
        mode: ParseMode,
        store: impl Fn(&[u8]) -> Bytes,
    ) -> Result<Self, ParseError> {
        let (ethernet, network) = if option.from_ip_packet {
            let payload = packet.get(option.offset..).ok_or(ParseError::Malformed {
                context: "frame IP header",
            })?;
            let header = ip_link_header(payload).ok_or(ParseError::Malformed {
                context: "frame IP header",
            })?;
            (header, payload)
        } else {
            EthernetPacket::parse_parts(packet)?
        };
        let ethertype = ethernet.ethertype;
        let mut datalink = DatalinkLayer {
            ethernet: Some(ethernet),
            arp: None,
        };
        let mut payload = network;
        if ethertype == EtherType::Arp
            && let Ok((header, rest)) = ArpPacket::parse_parts(network)
        {
            datalink.arp = Some(header);
            payload = rest;
        }
        let mut view = Self {
            datalink: Some(datalink),
            ip: None,
            transport: None,
            payload,
            packet_len: packet.len(),
        };
        let mut ip = IpLayer {
            ipv4: None,
            ipv6: None,
            icmp: None,
            icmpv6: None,
        };
        let strict = mode.is_strict();
        let parsed = match ethertype {
            EtherType::Ipv4 => parse_ipv4_parts(network, strict, &store).map(|(header, rest)| {
                let protocol = header.next_level_protocol;
                let fragment = header.fragment_offset != 0;
                ip.ipv4 = Some(header);
                (protocol, fragment, rest)
            }),
            EtherType::Ipv6 => ipv6_layout(network, strict, |_, _| {}).map(|layout| {
                ip.ipv6 = Some(layout.header);
                (layout.protocol, layout.noninitial_fragment, layout.payload)
            }),
            _ => return Ok(view),
        };
        // Keep undecodable layers intact for inspection in capture mode.
        match parsed {
            Err(error) if strict => return Err(error),
            Err(_) => {}
            Ok((protocol, fragment, rest)) => {
                view.payload = rest;
                if !fragment {
                    view.decode_transport(protocol, &mut ip, store);
                }
            }
        }
        view.ip = Some(ip);
        Ok(view)
    }

    fn decode_transport(
        &mut self,
        protocol: IpNextProtocol,
        ip: &mut IpLayer,
        store: impl Fn(&[u8]) -> Bytes,
    ) {
        let mut transport = TransportLayer {
            tcp: None,
            udp: None,
        };
        match protocol {
            IpNextProtocol::Tcp => {
                if let Ok((header, rest)) = TcpPacket::parse_parts(self.payload, store) {
                    transport.tcp = Some(header);
                    self.payload = rest;
                }
                self.transport = Some(transport);
            }
            IpNextProtocol::Udp => {
                if let Ok((header, rest)) = UdpPacket::parse_parts(self.payload) {
                    transport.udp = Some(header);
                    self.payload = rest;
                }
                self.transport = Some(transport);
            }
            IpNextProtocol::Icmp if ip.ipv4.is_some() => {
                if let Ok((header, rest)) = IcmpPacket::parse_parts(self.payload) {
                    ip.icmp = Some(header);
                    self.payload = rest;
                }
            }
            IpNextProtocol::Icmpv6 if ip.ipv6.is_some() => {
                if let Ok((header, rest)) = Icmpv6Packet::parse_parts(self.payload) {
                    ip.icmpv6 = Some(header);
                    self.payload = rest;
                }
            }
            _ => {}
        }
    }
}

pub fn create_dummy_ethernet_packet(packet: &[u8], offset: usize) -> Option<EthernetPacket> {
    let payload = packet.get(offset..)?;
    Some(EthernetPacket {
        header: ip_link_header(payload)?,
        payload: Bytes::copy_from_slice(payload),
    })
}

fn ip_link_header(payload: &[u8]) -> Option<EthernetHeader> {
    let ethertype = if is_likely_ipv4_packet(payload) {
        EtherType::Ipv4
    } else if is_likely_ipv6_packet(payload) {
        EtherType::Ipv6
    } else {
        return None;
    };

    Some(EthernetHeader {
        destination: MacAddr::zero(),
        source: MacAddr::zero(),
        ethertype,
    })
}

fn is_likely_ipv4_packet(packet: &[u8]) -> bool {
    if packet.len() < 20 {
        return false;
    }
    let version = packet[0] >> 4;
    let header_length = (packet[0] & 0x0f) as usize;
    version == 4 && header_length >= 5 && header_length * 4 <= packet.len()
}

fn is_likely_ipv6_packet(packet: &[u8]) -> bool {
    if packet.len() < 40 {
        return false;
    }
    (packet[0] >> 4) == 6
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ethernet::ETHERNET_HEADER_LEN;

    #[test]
    fn frame_preserves_unknown_ethertype_payload() {
        let payload = [0xde, 0xad, 0xbe, 0xef];
        let mut raw = vec![0u8; ETHERNET_HEADER_LEN + payload.len()];
        raw[12] = 0x88;
        raw[13] = 0xb5;
        raw[ETHERNET_HEADER_LEN..].copy_from_slice(&payload);

        let frame = Frame::from_buf(&raw, ParseOption::default()).expect("frame");

        assert_eq!(frame.payload, Bytes::from(payload.to_vec()));
        assert!(frame.ip.is_none());
        assert!(frame.transport.is_none());
    }

    #[test]
    fn frame_keeps_known_ethertype_parsing_behavior() {
        let mut raw = vec![0u8; ETHERNET_HEADER_LEN + 20 + 8 + 4];
        raw[12] = 0x08;
        raw[13] = 0x00;
        raw[14] = 0x45;
        raw[15] = 0x00;
        raw[16] = 0x00;
        raw[17] = 0x20;
        raw[18] = 0x00;
        raw[19] = 0x01;
        raw[20] = 0x00;
        raw[21] = 0x00;
        raw[22] = 64;
        raw[23] = IpNextProtocol::Udp.value();
        raw[24] = 0;
        raw[25] = 0;
        raw[26] = 192;
        raw[27] = 0;
        raw[28] = 2;
        raw[29] = 1;
        raw[30] = 198;
        raw[31] = 51;
        raw[32] = 100;
        raw[33] = 2;
        raw[34] = 0x04;
        raw[35] = 0xd2;
        raw[36] = 0x00;
        raw[37] = 0x35;
        raw[38] = 0x00;
        raw[39] = 0x0c;
        raw[40] = 0x00;
        raw[41] = 0x00;
        raw[42..46].copy_from_slice(&[1, 2, 3, 4]);

        let frame = Frame::from_buf(&raw, ParseOption::default()).expect("frame");

        assert_eq!(
            frame
                .ip
                .as_ref()
                .and_then(|ip| ip.ipv4.as_ref())
                .map(|h| h.version),
            Some(4)
        );
        assert_eq!(
            frame
                .transport
                .as_ref()
                .and_then(|tr| tr.udp.as_ref())
                .map(|h| h.destination),
            Some(53)
        );
        assert_eq!(frame.payload, Bytes::from_static(&[1, 2, 3, 4]));
    }

    #[test]
    fn dummy_ethernet_packet_uses_lightweight_ip_detection() {
        let ipv4 = [
            0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 64, 17, 0, 0, 127, 0, 0, 1, 127, 0, 0,
            1,
        ];
        let packet = create_dummy_ethernet_packet(&ipv4, 0).expect("dummy ethernet");
        assert_eq!(packet.header.ethertype, EtherType::Ipv4);
        assert_eq!(packet.payload, Bytes::from(ipv4.to_vec()));
    }

    #[test]
    fn frame_slice_borrows_ipv4_tcp_layers() {
        let bytes = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00, 0x45, 0, 0, 44, 0, 0, 0, 0, 64, 6, 0,
            0, 192, 0, 2, 1, 198, 51, 100, 2, 0, 80, 0x04, 0xd2, 0, 0, 0, 0, 0, 0, 0, 0, 0x50,
            0x18, 0, 0, 0, 0, 0, 0, b'd', b'a', b't', b'a',
        ];

        let view = FrameSlice::try_from_buf(&bytes, ParseOption::default()).expect("frame slice");
        assert_eq!(view.datalink, Some(&bytes[..14]));
        assert_eq!(view.network, Some(&bytes[14..34]));
        assert_eq!(view.transport, Some(&bytes[34..54]));
        assert_eq!(view.payload, b"data");
        assert_eq!(view.ip_protocol, Some(IpNextProtocol::Tcp));
        assert!(std::ptr::eq(view.payload.as_ptr(), bytes[54..].as_ptr()));
    }

    #[test]
    fn frame_slice_walks_ipv6_extension_headers() {
        let mut bytes = vec![0u8; 14 + 40 + 8 + 8 + 3];
        bytes[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        bytes[14] = 0x60;
        bytes[18..20].copy_from_slice(&19u16.to_be_bytes());
        bytes[20] = 0;
        bytes[21] = 64;
        bytes[54] = 17;
        bytes[55] = 0;
        bytes[62..64].copy_from_slice(&1234u16.to_be_bytes());
        bytes[64..66].copy_from_slice(&53u16.to_be_bytes());
        bytes[66..68].copy_from_slice(&11u16.to_be_bytes());
        bytes[70..].copy_from_slice(b"dns");

        let view = FrameSlice::try_from_buf(&bytes, ParseOption::default()).expect("frame slice");
        assert_eq!(view.network.expect("network").len(), 48);
        assert_eq!(view.transport.expect("transport").len(), 8);
        assert_eq!(view.payload, b"dns");
        assert_eq!(view.ip_protocol, Some(IpNextProtocol::Udp));
    }
}
