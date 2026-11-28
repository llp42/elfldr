// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Leonardo Lopes Pereira <leonardolopespereira@outlook.com>

//! The identification bytes, and the ELF header and program headers as
//! the rest of the crate sees them, whichever class's layout they came
//! from.

use crate::consts::{
    EI_CLASS, EI_DATA, EI_NIDENT, ELFCLASS32, ELFCLASS64, ELFDATA2LSB,
    ELFDATA2MSB, ELFMAG,
};
use crate::read::Endianness;
use crate::{ElfImage, ElfParserError, elf32, elf64};

/// `EI_CLASS`: the width of an image's addresses, offsets and sizes,
/// and so the layout of its headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// `ELFCLASS32`.
    Elf32,
    /// `ELFCLASS64`.
    Elf64,
}

impl Class {
    /// The highest address an image of this class can name.
    pub(crate) const fn max_address(self) -> u64 {
        match self {
            Self::Elf32 => u32::MAX as u64,
            Self::Elf64 => u64::MAX,
        }
    }

    /// The bytes of one program header of this class.
    pub(crate) const fn program_header_size(self) -> usize {
        match self {
            Self::Elf32 => elf32::PHDR_SIZE,
            Self::Elf64 => elf64::PHDR_SIZE,
        }
    }

    /// Reads the ELF header at the start of `image`.
    ///
    /// # Errors
    ///
    /// [`ElfParserError::Corrupted`] when the image ends inside the
    /// header.
    pub(crate) fn read_header<I: ElfImage + ?Sized>(
        self,
        image: &I,
        endian: Endianness,
    ) -> Result<Header, ElfParserError> {
        match self {
            Self::Elf32 => elf32::read_header(image, endian),
            Self::Elf64 => elf64::read_header(image, endian),
        }
    }

    /// Reads the program header at `offset` in `image`.
    ///
    /// # Errors
    ///
    /// [`ElfParserError::Corrupted`] when the image ends inside the
    /// header.
    pub(crate) fn read_program_header<I: ElfImage + ?Sized>(
        self,
        image: &I,
        offset: usize,
        endian: Endianness,
    ) -> Result<ProgramHeader, ElfParserError> {
        match self {
            Self::Elf32 => elf32::read_program_header(image, offset, endian),
            Self::Elf64 => elf64::read_program_header(image, offset, endian),
        }
    }
}

/// Reads the `e_ident` bytes at the start of `image`: the class and the
/// byte order of the rest.
///
/// # Errors
///
/// [`ElfParserError::NotElf`] when the image is shorter than `e_ident` or
/// does not open with the ELF magic, and [`ElfParserError::WrongArch`]
/// when its class or byte order is not one the format defines.
pub(crate) fn read_ident<I: ElfImage + ?Sized>(
    image: &I,
) -> Result<(Class, Endianness), ElfParserError> {
    let mut raw = [0; EI_NIDENT];
    if image.read_at(&mut raw, 0) < EI_NIDENT || !raw.starts_with(&ELFMAG) {
        return Err(ElfParserError::NotElf);
    }
    let class = match raw.get(EI_CLASS).copied() {
        Some(ELFCLASS32) => Class::Elf32,
        Some(ELFCLASS64) => Class::Elf64,
        _ => return Err(ElfParserError::WrongArch),
    };
    let endian = match raw.get(EI_DATA).copied() {
        Some(ELFDATA2LSB) => Endianness::Little,
        Some(ELFDATA2MSB) => Endianness::Big,
        _ => return Err(ElfParserError::WrongArch),
    };
    Ok((class, endian))
}

/// The fields of `Elf32_Ehdr` or `Elf64_Ehdr` the loader reads, widened
/// to 64 bits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Header {
    /// `e_type`: the object file type.
    pub(crate) e_type: u16,
    /// `e_machine`: the machine the image is for.
    pub(crate) e_machine: u16,
    /// `e_entry`: the entry point, before any rebase.
    pub(crate) e_entry: u64,
    /// `e_phoff`: the file offset of the program-header table.
    pub(crate) e_phoff: u64,
    /// `e_phentsize`: the bytes between two program headers.
    pub(crate) e_phentsize: u16,
    /// `e_phnum`: how many program headers there are.
    pub(crate) e_phnum: u16,
}

/// The fields of `Elf32_Phdr` or `Elf64_Phdr` the loader reads, widened
/// to 64 bits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProgramHeader {
    /// `p_type`: what the header describes.
    pub(crate) p_type: u32,
    /// `p_flags`: the `PF_R`/`PF_W`/`PF_X` bits.
    pub(crate) p_flags: u32,
    /// `p_offset`: the file offset of the segment's bytes.
    pub(crate) p_offset: u64,
    /// `p_vaddr`: where the segment goes, before any rebase.
    pub(crate) p_vaddr: u64,
    /// `p_filesz`: the bytes the file holds for the segment.
    pub(crate) p_filesz: u64,
    /// `p_memsz`: the bytes the segment takes in memory.
    pub(crate) p_memsz: u64,
}
