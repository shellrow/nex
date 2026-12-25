# Packet types

| Type | Use |
| --- | --- |
| `FrameSlice<'a>` | Inspect layer boundaries in the original buffer without allocation. |
| `FrameView<'a>` | Read decoded headers and borrow the payload. Only decoded IPv4 and TCP options may allocate. |
| `Frame` and protocol packet types | Keep decoded fields and owned payloads. Parsers that accept `Bytes` can share its storage. |
| `MutablePacket` implementations | Edit an existing buffer in place. |
| Protocol builders | Construct a new packet and validate field sizes before encoding. |

`GenericMutablePacket` caches header and payload boundaries. After changing a length or another structural field through `packet_mut()`, call `refresh_layout()` before using the slices. `freeze()` reparses the bytes to produce an owned packet.

Use `try_from_buf` or `try_from_bytes` for structured parse errors. For IP captures, `ParseMode::Lenient` accepts available payload bytes when a capture ends early and uses the captured length for IPv4 offload packets with a zero total length. `ParseMode::Strict` rejects both cases. Strict frame parsing validates IP lengths and IPv4 options. It preserves undecodable transport bytes for inspection.

## Frame ownership

`FrameView::try_from_buf_with_mode` borrows its payload directly from the input. Keep that buffer alive while using the view. For example, process the view before calling a datalink receiver's `next()` again. To retain a frame, parse a slice with `Frame::try_from_buf` or move an existing `Bytes` into `Frame::try_from_bytes`. Slices of a shared `Bytes` can keep the entire backing allocation alive.

## IPv6 extensions in 0.30

The base header's `next_header` identifies the first extension. Each extension's `next` identifies the header that follows it. The builder sets the base field from a typed first extension and checks links between typed extensions. For a raw extension, supply its type in the preceding header and include the next-header octet in the raw bytes. Authentication headers are parsed structurally without verifying integrity. Noninitial fragments retain their continuation bytes as payload.

`Ipv6Packet::header()` includes all parsed extensions. Its payload starts after the final parsed extension. `MutableIpv6Packet` edits the fixed 40-byte base header and exposes extensions as part of its mutable payload. Use `GenericMutablePacket<Ipv6Packet>` to edit with decoded boundaries.

## UDP length and padding

`MutableUdpPacket::length()` reads the on-wire field. The effective length is bounded by the backing buffer, with zero selecting the entire buffer during construction. `recompute_checksum()` excludes trailing bytes and returns `None` for an invalid nonzero length or missing pseudo-header context. After editing bytes through a mutable slice, call `mark_checksum_dirty()` to notify the checksum tracker.

## DNS wire names in 0.29

`DnsResponsePacket::name` stores the complete encoded owner name. It replaces the two-byte `name_tag` field. To migrate a compression pointer, use `name_tag.to_be_bytes().to_vec()`. A root name is `vec![0]`. Persisted Serde records also need this field conversion.

Compression offsets refer to the start of the original DNS message. Use `DnsName::try_from_message(message, offset)` to decode a name at a known offset. Parsed records retain their wire encoding, so an unmodified message can be serialized again. When editing the layout, the caller must update affected pointers, section counts, and RDATA lengths.

For an individual question or resource record, `header()` returns that record and `payload()` returns the bytes that follow it. `to_bytes()` includes both. On a complete `DnsPacket`, the header slice includes all declared sections and the payload contains trailing bytes.
