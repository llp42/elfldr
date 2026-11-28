// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Leonardo Lopes Pereira <leonardolopespereira@outlook.com>

//! The kind of image a loader accepts: one class, byte order and machine.

use crate::consts::{EM_386, EM_AARCH64, EM_ARM, EM_RISCV, EM_X86_64};
use crate::header::Class;
use crate::read::Endianness;
use crate::{ElfImage, ElfParserError, ExecInfo, exec};

/// The images a loader accepts: one ELF class, byte order and machine.
///
/// [`Target::NATIVE`] is the machine this crate is built for, and what
/// [`parse`](crate::parse) accepts. The others serve a kernel that runs
/// images for another machine than its own, such as 32-bit x86 programs
/// beside 64-bit ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    class: Class,
    endian: Endianness,
    machine: u16,
}

/// The byte order of the machine this crate is built for.
#[cfg(target_endian = "little")]
const NATIVE_ENDIAN: Endianness = Endianness::Little;
/// The byte order of the machine this crate is built for.
#[cfg(target_endian = "big")]
const NATIVE_ENDIAN: Endianness = Endianness::Big;

impl Target {
    /// 64-bit x86: `ELFCLASS64`, little-endian, `EM_X86_64`.
    pub const X86_64: Self = Self::little(Class::Elf64, EM_X86_64);
    /// 32-bit x86: `ELFCLASS32`, little-endian, `EM_386`.
    pub const X86: Self = Self::little(Class::Elf32, EM_386);
    /// 64-bit Arm: `ELFCLASS64`, little-endian, `EM_AARCH64`.
    pub const AARCH64: Self = Self::little(Class::Elf64, EM_AARCH64);
    /// 32-bit Arm: `ELFCLASS32`, little-endian, `EM_ARM`.
    pub const ARM: Self = Self::little(Class::Elf32, EM_ARM);
    /// 64-bit RISC-V: `ELFCLASS64`, little-endian, `EM_RISCV`.
    pub const RISCV64: Self = Self::little(Class::Elf64, EM_RISCV);
    /// 32-bit RISC-V: `ELFCLASS32`, little-endian, `EM_RISCV`.
    pub const RISCV32: Self = Self::little(Class::Elf32, EM_RISCV);

    /// The machine this crate is built for, in its byte order.
    #[cfg(target_arch = "x86_64")]
    pub const NATIVE: Self = Self::X86_64.native();
    /// The machine this crate is built for, in its byte order.
    #[cfg(target_arch = "x86")]
    pub const NATIVE: Self = Self::X86.native();
    /// The machine this crate is built for, in its byte order.
    #[cfg(target_arch = "aarch64")]
    pub const NATIVE: Self = Self::AARCH64.native();
    /// The machine this crate is built for, in its byte order.
    #[cfg(target_arch = "arm")]
    pub const NATIVE: Self = Self::ARM.native();
    /// The machine this crate is built for, in its byte order.
    #[cfg(target_arch = "riscv64")]
    pub const NATIVE: Self = Self::RISCV64.native();
    /// The machine this crate is built for, in its byte order.
    #[cfg(target_arch = "riscv32")]
    pub const NATIVE: Self = Self::RISCV32.native();

    /// A little-endian target of `class` for `machine`.
    const fn little(class: Class, machine: u16) -> Self {
        Self {
            class,
            endian: Endianness::Little,
            machine,
        }
    }

    /// `self` in the byte order of the machine this crate is built for.
    #[cfg_attr(
        not(any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "riscv32",
        )),
        expect(dead_code, reason = "only a known machine has a native target")
    )]
    const fn native(self) -> Self {
        Self {
            endian: NATIVE_ENDIAN,
            ..self
        }
    }

    /// `self` in the other byte order, for the tests of big-endian
    /// images on a little-endian machine.
    #[cfg(test)]
    pub(crate) const fn big_endian(self) -> Self {
        Self {
            endian: Endianness::Big,
            ..self
        }
    }

    /// The class of the images `self` accepts.
    pub(crate) const fn class(self) -> Class {
        self.class
    }

    /// The byte order of the images `self` accepts.
    pub(crate) const fn endian(self) -> Endianness {
        self.endian
    }

    /// The `e_machine` of the images `self` accepts.
    pub(crate) const fn machine(self) -> u16 {
        self.machine
    }

    /// Parses the ELF executable in `image`, an image for `self`, and
    /// reports its entry point, stack protection and loadable segments.
    ///
    /// A position-independent image (`ET_DYN`, or `ET_REL` as GNU Mach
    /// treats it) is placed at `pie_base`: the base is added to its entry
    /// point and to every segment's address. Any other image is placed
    /// where its program headers say, and `pie_base` is unused.
    ///
    /// Every program header is read, and every `PT_LOAD` segment checked,
    /// before this returns, so a mangled image is rejected before the
    /// caller places any segment.
    ///
    /// # Errors
    ///
    /// Returns [`ElfParserError::NotElf`] when the bytes are not an ELF
    /// image, [`ElfParserError::WrongArch`] when they are an image of
    /// another class, byte order or machine than `self`, and
    /// [`ElfParserError::Corrupted`] when a recognized image is mangled:
    /// a header the image does not hold, a segment whose file bytes end
    /// past the image or outnumber its memory bytes, or an address that
    /// overflows once rebased.
    pub fn parse<I: ElfImage + ?Sized>(
        self,
        image: &I,
        pie_base: usize,
    ) -> Result<ExecInfo<'_, I>, ElfParserError> {
        exec::parse(image, pie_base, self)
    }
}
