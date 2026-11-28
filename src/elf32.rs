// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Leonardo Lopes Pereira <leonardolopespereira@outlook.com>

//! The 32-bit layouts, `Elf32_Ehdr` and `Elf32_Phdr` (`ELFCLASS32`).
//!
//! Every address, offset and size takes four bytes, and `p_flags` comes
//! after `p_memsz`, unlike the 64-bit program header.

use crate::header::{Header, ProgramHeader};
use crate::read::{Endianness, read_exact, read_u16, read_u32};
use crate::{ElfImage, ElfParserError};

/// `sizeof(Elf32_Ehdr)`.
const EHDR_SIZE: usize = 52;
/// `sizeof(Elf32_Phdr)`.
pub(crate) const PHDR_SIZE: usize = 32;

/// Reads the ELF header at the start of `image`.
///
/// # Errors
///
/// [`ElfParserError::Corrupted`] when the image ends inside the header.
pub(crate) fn read_header<I: ElfImage + ?Sized>(
    image: &I,
    endian: Endianness,
) -> Result<Header, ElfParserError> {
    let mut raw = [0; EHDR_SIZE];
    read_exact(image, &mut raw, 0)?;
    Ok(Header {
        e_type: read_u16(&raw, 16, endian),
        e_machine: read_u16(&raw, 18, endian),
        e_entry: read_u32(&raw, 24, endian).into(),
        e_phoff: read_u32(&raw, 28, endian).into(),
        e_phentsize: read_u16(&raw, 42, endian),
        e_phnum: read_u16(&raw, 44, endian),
    })
}

/// Reads the program header at `offset` in `image`.
///
/// # Errors
///
/// [`ElfParserError::Corrupted`] when the image ends inside the header.
pub(crate) fn read_program_header<I: ElfImage + ?Sized>(
    image: &I,
    offset: usize,
    endian: Endianness,
) -> Result<ProgramHeader, ElfParserError> {
    let mut raw = [0; PHDR_SIZE];
    read_exact(image, &mut raw, offset)?;
    Ok(ProgramHeader {
        p_type: read_u32(&raw, 0, endian),
        p_offset: read_u32(&raw, 4, endian).into(),
        p_vaddr: read_u32(&raw, 8, endian).into(),
        p_filesz: read_u32(&raw, 16, endian).into(),
        p_memsz: read_u32(&raw, 20, endian).into(),
        p_flags: read_u32(&raw, 24, endian),
    })
}
