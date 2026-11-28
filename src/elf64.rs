// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Leonardo Lopes Pereira <leonardolopespereira@outlook.com>

//! The 64-bit layouts, `Elf64_Ehdr` and `Elf64_Phdr` (`ELFCLASS64`).
//!
//! Every address, offset and size takes eight bytes, and `p_flags` sits
//! next to `p_type`, unlike the 32-bit program header.

use crate::header::{Header, ProgramHeader};
use crate::read::{Endianness, read_exact, read_u16, read_u32, read_u64};
use crate::{ElfImage, ElfParserError};

/// `sizeof(Elf64_Ehdr)`.
const EHDR_SIZE: usize = 64;
/// `sizeof(Elf64_Phdr)`.
pub(crate) const PHDR_SIZE: usize = 56;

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
        e_entry: read_u64(&raw, 24, endian),
        e_phoff: read_u64(&raw, 32, endian),
        e_phentsize: read_u16(&raw, 54, endian),
        e_phnum: read_u16(&raw, 56, endian),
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
        p_flags: read_u32(&raw, 4, endian),
        p_offset: read_u64(&raw, 8, endian),
        p_vaddr: read_u64(&raw, 16, endian),
        p_filesz: read_u64(&raw, 32, endian),
        p_memsz: read_u64(&raw, 40, endian),
    })
}
