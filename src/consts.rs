// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Leonardo Lopes Pereira <leonardolopespereira@outlook.com>

//! The numbers the ELF format defines, shared by both classes.

/// `EI_NIDENT`: the identification bytes that start every ELF image.
pub(crate) const EI_NIDENT: usize = 16;
/// `EI_CLASS`: offset of the class byte.
pub(crate) const EI_CLASS: usize = 4;
/// `EI_DATA`: offset of the data-encoding byte.
pub(crate) const EI_DATA: usize = 5;
/// The four magic bytes that open every ELF image.
pub(crate) const ELFMAG: [u8; 4] = *b"\x7fELF";

/// `ELFCLASS32`: 32-bit addresses and sizes.
pub(crate) const ELFCLASS32: u8 = 1;
/// `ELFCLASS64`: 64-bit addresses and sizes.
pub(crate) const ELFCLASS64: u8 = 2;
/// `ELFDATA2LSB`: little-endian.
pub(crate) const ELFDATA2LSB: u8 = 1;
/// `ELFDATA2MSB`: big-endian.
pub(crate) const ELFDATA2MSB: u8 = 2;

/// `ET_REL`: a relocatable file, placed like a position-independent one.
pub(crate) const ET_REL: u16 = 1;
/// `ET_DYN`: a position-independent executable or shared object.
pub(crate) const ET_DYN: u16 = 3;

/// `EM_386`: 32-bit x86.
pub(crate) const EM_386: u16 = 3;
/// `EM_ARM`: 32-bit Arm.
pub(crate) const EM_ARM: u16 = 40;
/// `EM_X86_64`: 64-bit x86.
pub(crate) const EM_X86_64: u16 = 62;
/// `EM_AARCH64`: 64-bit Arm.
pub(crate) const EM_AARCH64: u16 = 183;
/// `EM_RISCV`: RISC-V, either class.
pub(crate) const EM_RISCV: u16 = 243;

/// `PT_LOAD`: a segment to place.
pub(crate) const PT_LOAD: u32 = 1;
/// `PT_GNU_STACK`: the protection the stack wants.
pub(crate) const PT_GNU_STACK: u32 = 0x6474_e551;

/// `PF_X`: the segment is executable.
pub(crate) const PF_X: u32 = 0x1;
/// `PF_W`: the segment is writable.
pub(crate) const PF_W: u32 = 0x2;
/// `PF_R`: the segment is readable.
pub(crate) const PF_R: u32 = 0x4;
