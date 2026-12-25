//! Utilities for working with packets, eg. checksumming.

use crate::ip::IpNextProtocol;
use nex_core::bitfield::u16be;

use std::net::{Ipv4Addr, Ipv6Addr};

/// Convert a value to a byte array.
pub trait Octets {
    /// Output type - bytes array.
    type Output;

    /// Return a value as bytes (big-endian order).
    fn octets(&self) -> Self::Output;
}

impl Octets for u64 {
    type Output = [u8; 8];

    fn octets(&self) -> Self::Output {
        [
            (*self >> 56) as u8,
            (*self >> 48) as u8,
            (*self >> 40) as u8,
            (*self >> 32) as u8,
            (*self >> 24) as u8,
            (*self >> 16) as u8,
            (*self >> 8) as u8,
            *self as u8,
        ]
    }
}

impl Octets for u32 {
    type Output = [u8; 4];

    fn octets(&self) -> Self::Output {
        [
            (*self >> 24) as u8,
            (*self >> 16) as u8,
            (*self >> 8) as u8,
            *self as u8,
        ]
    }
}

impl Octets for u16 {
    type Output = [u8; 2];

    fn octets(&self) -> Self::Output {
        [(*self >> 8) as u8, *self as u8]
    }
}

impl Octets for u8 {
    type Output = [u8; 1];

    fn octets(&self) -> Self::Output {
        [*self]
    }
}

/// Calculates a checksum. Used by ipv4 and icmp. The two bytes starting at `skipword * 2` will be
/// ignored. Supposed to be the checksum field, which is regarded as zero during calculation.
pub fn checksum(data: &[u8], skipword: usize) -> u16be {
    if data.is_empty() {
        return 0;
    }
    let sum = sum_be_words(data, skipword);
    finalize_checksum(sum)
}

fn fold_sum(mut sum: u32) -> u32 {
    while sum >> 16 != 0 {
        sum = (sum >> 16) + (sum & 0xFFFF);
    }
    sum
}

fn finalize_checksum(sum: u32) -> u16be {
    !fold_sum(sum) as u16
}

/// Calculate the checksum for a packet built on IPv4. Used by UDP and TCP.
pub fn ipv4_checksum(
    data: &[u8],
    skipword: usize,
    extra_data: &[u8],
    source: &Ipv4Addr,
    destination: &Ipv4Addr,
    next_level_protocol: IpNextProtocol,
) -> u16be {
    transport_checksum(
        ipv4_word_sum(source) + ipv4_word_sum(destination),
        next_level_protocol,
        data.len() + extra_data.len(),
        sum_be_words_joined(data, skipword, extra_data),
    )
}

pub(crate) fn ipv4_word_sum(ip: &Ipv4Addr) -> u32 {
    let octets = ip.octets();
    ((octets[0] as u32) << 8 | octets[1] as u32) + ((octets[2] as u32) << 8 | octets[3] as u32)
}

/// Calculate the checksum for a packet built on IPv6.
pub fn ipv6_checksum(
    data: &[u8],
    skipword: usize,
    extra_data: &[u8],
    source: &Ipv6Addr,
    destination: &Ipv6Addr,
    next_level_protocol: IpNextProtocol,
) -> u16be {
    transport_checksum(
        ipv6_word_sum(source) + ipv6_word_sum(destination),
        next_level_protocol,
        data.len() + extra_data.len(),
        sum_be_words_joined(data, skipword, extra_data),
    )
}

pub(crate) fn ipv6_word_sum(ip: &Ipv6Addr) -> u32 {
    ip.segments().iter().map(|x| *x as u32).sum()
}

/// Combine the address words, protocol and length with a segment sum.
/// The segment includes the transport header with its checksum field zeroed.
pub(crate) fn transport_checksum(
    address_sum: u32,
    protocol: IpNextProtocol,
    length: usize,
    segment_sum: u32,
) -> u16be {
    let len = length as u32;
    let pseudo = address_sum + u32::from(protocol.value()) + (len >> 16) + (len & 0xffff);
    finalize_checksum(pseudo + segment_sum)
}

/// Sum all words (16 bit chunks) in the given data. The word at word offset
/// `skipword` will be skipped. Each word is treated as big endian.
fn sum_be_words(data: &[u8], mut skipword: usize) -> u32 {
    let (words, tail) = data.as_chunks::<2>();
    let mut sum = 0;
    // A block of 65,536 maximum words plus the previous folded carry fits
    // in u32. Keeping the inner loop branch-free allows vectorization.
    for block in words.chunks(65_536) {
        let mut subtotal = block
            .iter()
            .map(|word| u32::from(u16::from_be_bytes(*word)))
            .sum::<u32>();
        if let Some(word) = block.get(skipword) {
            subtotal -= u32::from(u16::from_be_bytes(*word));
        }
        skipword = skipword.wrapping_sub(block.len());
        sum = fold_sum(sum + subtotal);
    }
    if let [high] = tail
        && skipword != 0
    {
        sum = fold_sum(sum + (u32::from(*high) << 8));
    }
    sum
}

/// Sum two logically contiguous byte slices without allocating.
pub(crate) fn sum_be_words_joined(data: &[u8], skipword: usize, extra_data: &[u8]) -> u32 {
    if extra_data.is_empty() {
        return sum_be_words(data, skipword);
    }
    let even_len = data.len() & !1;
    let mut sum = sum_be_words(&data[..even_len], skipword);
    let mut next_word = even_len / 2;
    let mut rest = extra_data;
    if data.len() != even_len {
        if skipword != next_word {
            sum += u32::from(u16::from_be_bytes([data[even_len], extra_data[0]]));
        }
        rest = &extra_data[1..];
        next_word += 1;
    }
    fold_sum(sum + sum_be_words(rest, skipword.wrapping_sub(next_word)))
}

#[cfg(test)]
mod tests {
    use super::{checksum, sum_be_words, sum_be_words_joined};
    use core::slice;

    #[test]
    fn sum_be_words_different_skipwords() {
        let data = (0..11).collect::<Vec<u8>>();
        assert_eq!(7190, sum_be_words(&data, 1));
        assert_eq!(6676, sum_be_words(&data, 2));
        // Assert having the skipword outside the range gives correct and equal
        // results
        assert_eq!(7705, sum_be_words(&data, 99));
        assert_eq!(7705, sum_be_words(&data, 101));
    }

    #[test]
    fn sum_be_words_small_sizes() {
        let data_zero = vec![0; 0];
        assert_eq!(0, sum_be_words(&data_zero, 0));
        assert_eq!(0, sum_be_words(&data_zero, 10));
        let data_one = vec![1; 1];
        assert_eq!(0, sum_be_words(&data_zero, 0));
        assert_eq!(256, sum_be_words(&data_one, 1));
        let data_two = vec![1; 2];
        assert_eq!(0, sum_be_words(&data_two, 0));
        assert_eq!(257, sum_be_words(&data_two, 1));
        let data_three = vec![4; 3];
        assert_eq!(1024, sum_be_words(&data_three, 0));
        assert_eq!(1028, sum_be_words(&data_three, 1));
        assert_eq!(2052, sum_be_words(&data_three, 2));
        assert_eq!(2052, sum_be_words(&data_three, 3));
    }

    #[test]
    fn sum_be_words_misaligned_ptr() {
        let mut data = vec![0; 13];
        let ptr = match data.as_ptr() as usize % 2 {
            // SAFETY: The vector contains 13 bytes, so advancing by one still
            // leaves the 12-byte range constructed below in bounds.
            0 => unsafe { data.as_mut_ptr().offset(1) },
            _ => data.as_mut_ptr(),
        };
        // SAFETY: `ptr` points into `data` with at least 12 writable bytes
        // remaining for the lifetime of this test scope.
        unsafe {
            let slice_data = slice::from_raw_parts_mut(ptr, 12);
            for (i, byte) in slice_data.iter_mut().enumerate().take(11) {
                *byte = i as u8;
            }
            assert_eq!(7190, sum_be_words(slice_data, 1));
            assert_eq!(6676, sum_be_words(slice_data, 2));
            // Assert having the skipword outside the range gives correct and equal
            // results
            assert_eq!(7705, sum_be_words(slice_data, 99));
            assert_eq!(7705, sum_be_words(slice_data, 101));
        }
    }

    #[test]
    fn joined_word_sum_preserves_odd_slice_boundary() {
        assert_eq!(
            sum_be_words(&[0x01, 0x02, 0x03, 0x04], usize::MAX),
            sum_be_words_joined(&[0x01], usize::MAX, &[0x02, 0x03, 0x04])
        );
        assert_eq!(
            sum_be_words(&[0x01, 0x02, 0x03], usize::MAX),
            sum_be_words_joined(&[0x01, 0x02], usize::MAX, &[0x03])
        );
    }

    #[test]
    fn checksum_folds_carries_and_pads_odd_lengths() {
        assert_eq!(checksum(&[0xff, 0xff, 0xff, 0xff], usize::MAX), 0);
        assert_eq!(checksum(&[0x01], usize::MAX), 0xfeff);
        assert_eq!(checksum(&[0x01, 0x02, 0x03], usize::MAX), 0xfbfd);
    }
}
