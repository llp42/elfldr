// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Leonardo Lopes Pereira <leonardolopespereira@outlook.com>

//! The walk over an image's program headers, the checks on each
//! loadable segment, and what the walk reports.

use core::fmt;
use core::iter::FusedIterator;
use core::ops::Range;

use crate::consts::{ET_DYN, ET_REL, PT_GNU_STACK, PT_LOAD};
use crate::header::{Class, Header, ProgramHeader, read_ident};
use crate::read::Endianness;
use crate::{ElfImage, ElfParserError, ExecSectype, Prot, Target, protection};

/// `value` as a `usize`.
///
/// # Errors
///
/// [`ElfParserError::Corrupted`] when `value` does not fit, which only a
/// 64-bit image on a 32-bit machine can ask for.
fn to_usize(value: u64) -> Result<usize, ElfParserError> {
    usize::try_from(value).map_err(|_| ElfParserError::Corrupted)
}

/// `addr` moved up by `base`.
///
/// # Errors
///
/// [`ElfParserError::Corrupted`] when the sum passes `limit`, the highest
/// address the image's class can name.
fn rebase(addr: u64, base: usize, limit: u64) -> Result<u64, ElfParserError> {
    u64::try_from(base)
        .ok()
        .and_then(|base| addr.checked_add(base))
        .filter(|&addr| addr <= limit)
        .ok_or(ElfParserError::Corrupted)
}

/// Where an image's program-header table is, and how to read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Table {
    class: Class,
    endian: Endianness,
    offset: usize,
    stride: usize,
    count: u16,
}

impl Table {
    /// The table `header` names, in an image of `size` bytes.
    ///
    /// # Errors
    ///
    /// [`ElfParserError::Corrupted`] when the entries are shorter than a
    /// program header of `class`, or the table ends past the image.
    fn new(
        header: &Header,
        class: Class,
        endian: Endianness,
        size: usize,
    ) -> Result<Self, ElfParserError> {
        let stride = usize::from(header.e_phentsize);
        let count = header.e_phnum;
        let offset = if count == 0 {
            0
        } else {
            if stride < class.program_header_size() {
                return Err(ElfParserError::Corrupted);
            }
            let offset = to_usize(header.e_phoff)?;
            match stride
                .checked_mul(usize::from(count))
                .and_then(|len| offset.checked_add(len))
            {
                Some(end) if end <= size => offset,
                _ => return Err(ElfParserError::Corrupted),
            }
        };
        Ok(Self {
            class,
            endian,
            offset,
            stride,
            count,
        })
    }

    /// Reads program header `index` from `image`.
    ///
    /// # Errors
    ///
    /// [`ElfParserError::Corrupted`] when the image ends inside it.
    fn read<I: ElfImage + ?Sized>(
        self,
        image: &I,
        index: u16,
    ) -> Result<ProgramHeader, ElfParserError> {
        let offset = self
            .stride
            .checked_mul(usize::from(index))
            .and_then(|at| self.offset.checked_add(at))
            .ok_or(ElfParserError::Corrupted)?;
        self.class.read_program_header(image, offset, self.endian)
    }
}

/// One `PT_LOAD` segment: where its bytes are in the image, where it goes,
/// and what it wants.
///
/// Its file bytes lie inside the image, they are no more than its memory
/// bytes, and its address range ends at or below the highest address the
/// image's class can name: [`Segment::file_range`] and
/// `addr() + mem_len()` cannot overflow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    offset: usize,
    file_len: usize,
    addr: usize,
    mem_len: usize,
    sectype: ExecSectype,
}

impl Segment {
    /// Checks the `PT_LOAD` header `phdr` of an image of `size` bytes
    /// placed at `base`, whose class names no address past `limit`.
    ///
    /// # Errors
    ///
    /// [`ElfParserError::Corrupted`] when the segment holds more file
    /// bytes than memory bytes, its file bytes end past the image, or its
    /// address range ends past `limit` or past `usize` once rebased.
    fn new(
        phdr: &ProgramHeader,
        base: usize,
        size: usize,
        limit: u64,
    ) -> Result<Self, ElfParserError> {
        if phdr.p_filesz > phdr.p_memsz {
            return Err(ElfParserError::Corrupted);
        }
        let offset = to_usize(phdr.p_offset)?;
        let file_len = to_usize(phdr.p_filesz)?;
        if offset.checked_add(file_len).is_none_or(|end| end > size) {
            return Err(ElfParserError::Corrupted);
        }
        let addr = rebase(phdr.p_vaddr, base, limit)?;
        let end = addr
            .checked_add(phdr.p_memsz)
            .filter(|&end| end <= limit)
            .ok_or(ElfParserError::Corrupted)?;
        if usize::try_from(end).is_err() {
            return Err(ElfParserError::Corrupted);
        }
        let prot = protection(phdr.p_flags);
        Ok(Self {
            offset,
            file_len,
            addr: to_usize(addr)?,
            mem_len: to_usize(phdr.p_memsz)?,
            sectype: ExecSectype::ALLOC
                | ExecSectype::LOAD
                | ExecSectype::from_bits_truncate(prot.bits()),
        })
    }

    /// The segment's offset in the image.
    #[must_use]
    pub const fn offset(self) -> usize {
        self.offset
    }

    /// The bytes the image holds for the segment.
    #[must_use]
    pub const fn file_len(self) -> usize {
        self.file_len
    }

    /// Where the segment's file bytes are in the image:
    /// `offset()..offset() + file_len()`.
    #[must_use]
    pub const fn file_range(self) -> Range<usize> {
        self.offset..self.offset + self.file_len
    }

    /// Where the segment goes, rebased for a position-independent image.
    #[must_use]
    pub const fn addr(self) -> usize {
        self.addr
    }

    /// The bytes the segment takes in memory: its file bytes, then zeroes
    /// up to this length.
    #[must_use]
    pub const fn mem_len(self) -> usize {
        self.mem_len
    }

    /// What the segment wants.
    #[must_use]
    pub const fn sectype(self) -> ExecSectype {
        self.sectype
    }
}

/// The image [`Target::parse`] recognized.
///
/// It borrows the image, so that its segments are read from the image
/// they were checked against.
pub struct ExecInfo<'a, I: ElfImage + ?Sized = [u8]> {
    image: &'a I,
    table: Table,
    base: usize,
    entry: usize,
    stack_prot: Prot,
}

impl<'a, I: ElfImage + ?Sized> ExecInfo<'a, I> {
    /// The entry point the image wants, rebased for a
    /// position-independent image.
    #[must_use]
    pub const fn entry(&self) -> usize {
        self.entry
    }

    /// What was added to the image's addresses: the base passed to
    /// [`Target::parse`] for a position-independent image, `0` for any
    /// other.
    #[must_use]
    pub const fn base(&self) -> usize {
        self.base
    }

    /// The protection the image wants on its stack: that of its last
    /// `PT_GNU_STACK` header, or all of [`Prot`] when it has none.
    #[must_use]
    pub const fn stack_prot(&self) -> Prot {
        self.stack_prot
    }

    /// The image's loadable segments, in program-header order.
    #[must_use]
    pub const fn segments(&self) -> Segments<'a, I> {
        Segments {
            image: self.image,
            table: self.table,
            base: self.base,
            index: 0,
        }
    }
}

impl<I: ElfImage + ?Sized> fmt::Debug for ExecInfo<'_, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecInfo")
            .field("entry", &self.entry)
            .field("base", &self.base)
            .field("stack_prot", &self.stack_prot)
            .finish_non_exhaustive()
    }
}

/// The iterator over an image's loadable segments, from
/// [`ExecInfo::segments`].
///
/// [`Target::parse`] has read and checked every program header, so the
/// iterator yields an error only when the image reads differently the
/// second time: one [`ElfParserError::Corrupted`], after which it ends.
pub struct Segments<'a, I: ElfImage + ?Sized = [u8]> {
    image: &'a I,
    table: Table,
    base: usize,
    index: u16,
}

impl<I: ElfImage + ?Sized> Iterator for Segments<'_, I> {
    type Item = Result<Segment, ElfParserError>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.index < self.table.count {
            let phdr = self.table.read(self.image, self.index);
            self.index += 1;
            let segment = phdr.and_then(|phdr| {
                if phdr.p_type == PT_LOAD {
                    let limit = self.table.class.max_address();
                    Segment::new(&phdr, self.base, self.image.size(), limit)
                        .map(Some)
                } else {
                    Ok(None)
                }
            });
            match segment {
                Ok(Some(segment)) => return Some(Ok(segment)),
                Ok(None) => {}
                Err(error) => {
                    self.index = self.table.count;
                    return Some(Err(error));
                }
            }
        }
        None
    }
}

impl<I: ElfImage + ?Sized> FusedIterator for Segments<'_, I> {}

impl<I: ElfImage + ?Sized> fmt::Debug for Segments<'_, I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Segments")
            .field("index", &self.index)
            .field("count", &self.table.count)
            .finish_non_exhaustive()
    }
}

/// Parses `image` as an image for `target`; see [`Target::parse`].
///
/// # Errors
///
/// As [`Target::parse`].
pub(crate) fn parse<I: ElfImage + ?Sized>(
    image: &I,
    pie_base: usize,
    target: Target,
) -> Result<ExecInfo<'_, I>, ElfParserError> {
    let (class, endian) = read_ident(image)?;
    if class != target.class() || endian != target.endian() {
        return Err(ElfParserError::WrongArch);
    }
    let header = class.read_header(image, endian)?;
    if header.e_machine != target.machine() {
        return Err(ElfParserError::WrongArch);
    }

    let size = image.size();
    let table = Table::new(&header, class, endian, size)?;
    let base = match header.e_type {
        ET_DYN | ET_REL => pie_base,
        _ => 0,
    };

    let limit = class.max_address();
    let mut stack_prot = Prot::all();
    for index in 0..table.count {
        let phdr = table.read(image, index)?;
        match phdr.p_type {
            PT_LOAD => {
                let _checked = Segment::new(&phdr, base, size, limit)?;
            }
            PT_GNU_STACK => stack_prot = protection(phdr.p_flags),
            _ => {}
        }
    }

    let entry = to_usize(rebase(header.e_entry, base, limit)?)?;
    Ok(ExecInfo {
        image,
        table,
        base,
        entry,
        stack_prot,
    })
}

#[cfg(test)]
mod tests {
    //! Big-endian images, which no public [`Target`] accepts on a
    //! little-endian machine.

    use std::vec::Vec;

    use crate::{ElfParserError, ExecInfo, ExecSectype, Prot, Segment, Target};

    /// A big-endian image of `target`'s class and machine: one `PT_LOAD`
    /// header for 8 bytes at offset `0x100`, then a `PT_GNU_STACK` header.
    fn big_endian_image(target: Target) -> Vec<u8> {
        let wide = target == Target::X86_64;
        let (ehdr, phdr) = if wide { (64, 56) } else { (52, 32) };
        let mut bytes = Vec::from(*b"\x7fELF");
        bytes.extend_from_slice(&[if wide { 2 } else { 1 }, 2, 1]);
        bytes.resize(16, 0);
        let machine: u16 = if wide { 62 } else { 3 };
        let addr = |bytes: &mut Vec<u8>, value: u32| {
            if wide {
                bytes.extend_from_slice(&u64::from(value).to_be_bytes());
            } else {
                bytes.extend_from_slice(&value.to_be_bytes());
            }
        };
        bytes.extend_from_slice(&2u16.to_be_bytes()); // e_type: ET_EXEC
        bytes.extend_from_slice(&machine.to_be_bytes());
        bytes.extend_from_slice(&1u32.to_be_bytes()); // e_version
        addr(&mut bytes, 0x0040_1000); // e_entry
        addr(&mut bytes, ehdr); // e_phoff
        addr(&mut bytes, 0); // e_shoff
        bytes.extend_from_slice(&0u32.to_be_bytes()); // e_flags
        for half in [ehdr, phdr, 2, 0, 0, 0] {
            // e_ehsize, e_phentsize, e_phnum, then the section fields.
            let half = u16::try_from(half).unwrap_or_default();
            bytes.extend_from_slice(&half.to_be_bytes());
        }
        for (p_type, p_flags, p_offset, p_vaddr, p_size) in [
            (1u32, 0x5u32, 0x100, 0x0040_0000, 8),
            (0x6474_e551, 0x6, 0, 0, 0),
        ] {
            bytes.extend_from_slice(&p_type.to_be_bytes());
            if wide {
                bytes.extend_from_slice(&p_flags.to_be_bytes());
            }
            for field in [p_offset, p_vaddr, p_vaddr, p_size, p_size] {
                addr(&mut bytes, field);
            }
            if !wide {
                bytes.extend_from_slice(&p_flags.to_be_bytes());
            }
            addr(&mut bytes, 1); // p_align
        }
        bytes.resize(0x108, 0);
        bytes
    }

    #[test]
    fn reads_big_endian_images_of_both_classes() {
        for target in [Target::X86_64, Target::X86] {
            let bytes = big_endian_image(target);
            let info = target.big_endian().parse(&bytes[..], 0);
            assert_eq!(info.as_ref().map(ExecInfo::entry), Ok(0x0040_1000));
            assert_eq!(
                info.as_ref().map(ExecInfo::stack_prot),
                Ok(Prot::READ | Prot::WRITE)
            );
            let segments = info.map(|info| {
                info.segments()
                    .map(|segment| {
                        segment.map(|s| {
                            (s.offset(), s.file_len(), s.addr(), s.mem_len())
                        })
                    })
                    .collect::<Vec<_>>()
            });
            assert_eq!(
                segments,
                Ok(Vec::from([Ok((0x100, 8, 0x0040_0000, 8))]))
            );
            let sectype =
                target.big_endian().parse(&bytes[..], 0).map(|info| {
                    info.segments().next().map(|s| s.map(Segment::sectype))
                });
            assert_eq!(
                sectype,
                Ok(Some(Ok(ExecSectype::ALLOC
                    | ExecSectype::LOAD
                    | ExecSectype::READ
                    | ExecSectype::EXECUTE)))
            );
        }
    }

    #[test]
    fn a_big_endian_image_is_wrong_for_a_little_endian_target() {
        let bytes = big_endian_image(Target::X86_64);
        assert_eq!(
            Target::X86_64.parse(&bytes[..], 0).err(),
            Some(ElfParserError::WrongArch)
        );
    }
}
