// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Leonardo Lopes Pereira <leonardolopespereira@outlook.com>

//! A loader for static ELF executables, for kernels: it recognizes an
//! image, checks every `PT_LOAD` segment against the image and the address
//! space, and reports the segments to place and the protection the stack
//! wants.
//!
//! The loader never touches memory itself. [`parse`] reads the image
//! through [`ElfImage`], which `[u8]` implements, and the caller places
//! each [`Segment`] from [`ExecInfo::segments`]: it maps
//! [`mem_len`](Segment::mem_len) bytes at [`addr`](Segment::addr), copies
//! the image's bytes in [`file_range`](Segment::file_range) to their
//! start, leaves the rest zero, and applies the segment's protection.
//!
//! ```
//! # #[cfg(any(
//! #     target_arch = "x86_64",
//! #     target_arch = "x86",
//! #     target_arch = "aarch64",
//! #     target_arch = "arm",
//! #     target_arch = "riscv64",
//! #     target_arch = "riscv32",
//! # ))]
//! fn load(image: &[u8]) -> Result<usize, elfldr::ElfParserError> {
//!     let info = elfldr::parse(image, 0x4000_0000)?;
//!     for segment in info.segments() {
//!         let segment = segment?;
//!         let bytes = &image[segment.file_range()];
//!         // Map segment.mem_len() bytes at segment.addr(), copy `bytes`
//!         // to their start, and protect them with
//!         // segment.sectype().protection().
//!         # let _ = bytes;
//!     }
//!     Ok(info.entry())
//! }
//! ```
//!
//! Every segment [`parse`] accepts holds no more file bytes than memory
//! bytes, has its file bytes inside the image, and has an address range
//! that does not wrap, so the caller's own arithmetic on them cannot
//! overflow.
//!
//! | item | purpose |
//! |---|---|
//! | [`parse`] | recognize an image for this machine and report what to place |
//! | [`Target`] | the class, byte order and machine of the images to accept |
//! | [`ElfImage`] | where the image's bytes come from |
//! | [`ExecInfo`] | entry point, load base, stack protection, segments |
//! | [`Segment`] | one `PT_LOAD` segment to place |
//! | [`Segments`] | the iterator over an image's loadable segments |
//! | [`ExecSectype`] | what a segment wants: read/write/execute, allocate, load |
//! | [`Prot`] | the protection bits a segment or the stack wants |
//! | [`ElfParserError`] | why an image was rejected |
//!
//! Both classes are read. The 32-bit and 64-bit headers differ in field
//! order and width, so each class has its own reader for them; everything
//! past the headers is shared.
//!
//! A position-independent image is placed at the base the caller passes.
//! The crate applies no relocations, so such an image relocates itself,
//! as a static PIE or a dynamic linker does.

#![no_std]

mod consts;
mod elf32;
mod elf64;
mod exec;
mod header;
mod read;
mod target;

#[cfg(test)]
extern crate std;

use core::fmt;

use crate::consts::{PF_R, PF_W, PF_X};

pub use crate::exec::{ExecInfo, Segment, Segments};
pub use crate::target::Target;

/// Why an image was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ElfParserError {
    /// The bytes are not an ELF image.
    NotElf,
    /// An ELF image, but not one for the [`Target`]: another class, byte
    /// order or machine.
    WrongArch,
    /// An ELF image for the [`Target`], but mangled.
    Corrupted,
}

impl fmt::Display for ElfParserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotElf => "not an ELF image",
            Self::WrongArch => "wrong architecture",
            Self::Corrupted => "corrupted ELF image",
        })
    }
}

impl core::error::Error for ElfParserError {}

bitflags::bitflags! {
    /// The protection a segment or the stack allows.
    ///
    /// A caller that speaks another protection type converts at its own
    /// boundary.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Prot: u32 {
        /// The region may be read.
        const READ = 0x1;
        /// The region may be written.
        const WRITE = 0x2;
        /// The region may be executed.
        const EXECUTE = 0x4;
    }
}

bitflags::bitflags! {
    /// What one segment of an image wants.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ExecSectype: u32 {
        /// The segment is readable.
        const READ = Prot::READ.bits();
        /// The segment is writable.
        const WRITE = Prot::WRITE.bits();
        /// The segment is executable.
        const EXECUTE = Prot::EXECUTE.bits();
        /// The segment needs memory allocated for it.
        const ALLOC = 0x0100;
        /// The segment's contents come from the image.
        const LOAD = 0x0200;
    }
}

impl ExecSectype {
    /// The [`Prot`] bits of `self`.
    #[must_use]
    pub const fn protection(self) -> Prot {
        Prot::from_bits_truncate(self.bits())
    }
}

/// The protection the `PF_R`/`PF_W`/`PF_X` bits of `p_flags` ask for.
pub(crate) const fn protection(p_flags: u32) -> Prot {
    let mut prot = Prot::empty();
    if p_flags & PF_R != 0 {
        prot = prot.union(Prot::READ);
    }
    if p_flags & PF_W != 0 {
        prot = prot.union(Prot::WRITE);
    }
    if p_flags & PF_X != 0 {
        prot = prot.union(Prot::EXECUTE);
    }
    prot
}

/// The bytes of an ELF image, wherever they are.
///
/// `[u8]` implements it for an image in memory. A source that is not one
/// slice, such as a file read through a pager, implements it itself.
pub trait ElfImage {
    /// The image's length in bytes.
    fn size(&self) -> usize;

    /// Reads up to `buf.len()` bytes at `offset` into `buf`, and returns
    /// how many it read, as `FileExt::read_at` does.
    ///
    /// A short read is no error here: [`Target::parse`] reports the image
    /// as [`ElfParserError::NotElf`] or [`ElfParserError::Corrupted`].
    /// Past the end of the image, it reads `0` bytes.
    fn read_at(&self, buf: &mut [u8], offset: usize) -> usize;
}

impl ElfImage for [u8] {
    fn size(&self) -> usize {
        self.len()
    }

    fn read_at(&self, buf: &mut [u8], offset: usize) -> usize {
        let src = self.get(offset..).unwrap_or_default();
        let len = src.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..len), src.get(..len)) {
            dst.copy_from_slice(src);
        }
        len
    }
}

/// Parses the ELF executable in `image`, an image for the machine this
/// crate is built for, and reports its entry point, stack protection and
/// loadable segments: [`Target::parse`] for [`Target::NATIVE`].
///
/// # Errors
///
/// As [`Target::parse`].
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "x86",
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "riscv64",
    target_arch = "riscv32",
))]
pub fn parse<I: ElfImage + ?Sized>(
    image: &I,
    pie_base: usize,
) -> Result<ExecInfo<'_, I>, ElfParserError> {
    Target::NATIVE.parse(image, pie_base)
}
