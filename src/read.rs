// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Leonardo Lopes Pereira <leonardolopespereira@outlook.com>

//! Reads from the image: whole records, and the integers in them in
//! either byte order.

use crate::{ElfImage, ElfParserError};

/// The byte order of an on-disk integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Endianness {
    /// Little-endian, `ELFDATA2LSB`.
    Little,
    /// Big-endian, `ELFDATA2MSB`.
    Big,
}

/// Fills `buf` with the bytes of `image` at `offset`.
///
/// # Errors
///
/// [`ElfParserError::Corrupted`] when the image ends before `buf` is
/// full.
pub(crate) fn read_exact<I: ElfImage + ?Sized>(
    image: &I,
    buf: &mut [u8],
    offset: usize,
) -> Result<(), ElfParserError> {
    if image.read_at(buf, offset) < buf.len() {
        return Err(ElfParserError::Corrupted);
    }
    Ok(())
}

/// The `N` bytes at `offset` in `raw`. Bytes past `raw` read as zero.
fn bytes<const N: usize>(raw: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0; N];
    let src = raw.get(offset..).unwrap_or_default();
    for (dst, src) in out.iter_mut().zip(src) {
        *dst = *src;
    }
    out
}

/// Reads the `u16` at `offset` in `raw`, in `endian`. Bytes past `raw`
/// read as zero.
pub(crate) fn read_u16(raw: &[u8], offset: usize, endian: Endianness) -> u16 {
    let bytes = bytes(raw, offset);
    match endian {
        Endianness::Little => u16::from_le_bytes(bytes),
        Endianness::Big => u16::from_be_bytes(bytes),
    }
}

/// Reads the `u32` at `offset` in `raw`, in `endian`. Bytes past `raw`
/// read as zero.
pub(crate) fn read_u32(raw: &[u8], offset: usize, endian: Endianness) -> u32 {
    let bytes = bytes(raw, offset);
    match endian {
        Endianness::Little => u32::from_le_bytes(bytes),
        Endianness::Big => u32::from_be_bytes(bytes),
    }
}

/// Reads the `u64` at `offset` in `raw`, in `endian`. Bytes past `raw`
/// read as zero.
pub(crate) fn read_u64(raw: &[u8], offset: usize, endian: Endianness) -> u64 {
    let bytes = bytes(raw, offset);
    match endian {
        Endianness::Little => u64::from_le_bytes(bytes),
        Endianness::Big => u64::from_be_bytes(bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::{Endianness, read_u16, read_u32, read_u64};

    #[test]
    fn reads_both_byte_orders() {
        let raw = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(read_u16(&raw, 0, Endianness::Little), 0x0201);
        assert_eq!(read_u16(&raw, 0, Endianness::Big), 0x0102);
        assert_eq!(read_u32(&raw, 0, Endianness::Little), 0x0403_0201);
        assert_eq!(read_u32(&raw, 0, Endianness::Big), 0x0102_0304);
        assert_eq!(
            read_u64(&raw, 0, Endianness::Little),
            0x0807_0605_0403_0201
        );
        assert_eq!(read_u64(&raw, 0, Endianness::Big), 0x0102_0304_0506_0708);
    }

    #[test]
    fn bytes_past_the_record_read_as_zero() {
        let raw = [0x11, 0x22];
        assert_eq!(read_u16(&raw, 1, Endianness::Little), 0x22);
        assert_eq!(read_u32(&raw, 1, Endianness::Little), 0x22);
        assert_eq!(read_u64(&raw, 1, Endianness::Little), 0x22);
        assert_eq!(read_u64(&raw, 1, Endianness::Big), 0x2200_0000_0000_0000);
        assert_eq!(read_u16(&raw, 2, Endianness::Little), 0);
        assert_eq!(read_u32(&raw, 8, Endianness::Little), 0);
        assert_eq!(read_u64(&raw, usize::MAX, Endianness::Little), 0);
    }
}
