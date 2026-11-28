// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Leonardo Lopes Pereira <leonardolopespereira@outlook.com>

//! The loader against images built byte by byte: what it recognizes,
//! where it places each segment, and every malformed image it refuses.

use core::cell::Cell;

use elfldr::{
    ElfImage, ElfParserError, ExecInfo, ExecSectype, Prot, Segment, Target,
};

const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;
const ET_REL: u16 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_386: u16 = 3;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PF_X: u32 = 0x1;
const PF_W: u32 = 0x2;
const PF_R: u32 = 0x4;

/// The base the tests place position-independent images at.
const PIE_BASE: usize = 0x4000_0000;
/// Where the tests put segment bytes: past the headers of any image here.
const DATA: u64 = 0x200;

/// One program header, whichever class it is written in.
#[derive(Clone, Copy)]
struct Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
}

/// A `PT_LOAD` header.
const fn load(
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_flags: u32,
) -> Phdr {
    Phdr {
        p_type: PT_LOAD,
        p_flags,
        p_offset,
        p_vaddr,
        p_filesz,
        p_memsz,
    }
}

/// A header of `p_type` that describes no bytes.
const fn other(p_type: u32, p_flags: u32) -> Phdr {
    Phdr {
        p_type,
        p_flags,
        p_offset: 0,
        p_vaddr: 0,
        p_filesz: 0,
        p_memsz: 0,
    }
}

/// An ELF image to build. The program headers follow the ELF header,
/// whatever `e_phoff` says.
#[derive(Clone)]
struct Elf {
    class: u8,
    data: u8,
    e_type: u16,
    e_machine: u16,
    e_entry: u64,
    /// `e_phoff`; `None` writes where the headers are.
    e_phoff: Option<u64>,
    /// `e_phentsize`; `None` writes the class's size.
    e_phentsize: Option<u16>,
    phdrs: Vec<Phdr>,
    /// The image's length: the build pads with zeroes up to it.
    size: usize,
}

impl Elf {
    /// A 64-bit x86 executable with no program headers.
    const fn elf64() -> Self {
        Self {
            class: ELFCLASS64,
            data: ELFDATA2LSB,
            e_type: ET_EXEC,
            e_machine: EM_X86_64,
            e_entry: 0x0040_1000,
            e_phoff: None,
            e_phentsize: None,
            phdrs: Vec::new(),
            size: 0,
        }
    }

    /// A 32-bit x86 executable with no program headers.
    fn elf32() -> Self {
        Self {
            class: ELFCLASS32,
            e_machine: EM_386,
            ..Self::elf64()
        }
    }

    /// `self` with `phdrs`, padded to `size` bytes.
    fn with(mut self, phdrs: &[Phdr], size: u64) -> Self {
        self.phdrs = phdrs.to_vec();
        self.size = usize::try_from(size).unwrap_or_default();
        self
    }

    const fn wide(&self) -> bool {
        self.class == ELFCLASS64
    }

    /// The image's bytes.
    fn build(&self) -> Vec<u8> {
        let (ehdr, phdr) = if self.wide() { (64, 56) } else { (52, 32) };
        let stride = self.e_phentsize.unwrap_or(phdr);
        let mut out = Writer {
            bytes: Vec::from(*b"\x7fELF"),
            big: self.data == ELFDATA2MSB,
            wide: self.wide(),
        };
        out.bytes.extend_from_slice(&[self.class, self.data, 1]);
        out.bytes.resize(16, 0);
        out.half(self.e_type);
        out.half(self.e_machine);
        out.word(1); // e_version
        out.addr(self.e_entry);
        out.addr(self.e_phoff.unwrap_or_else(|| ehdr.into()));
        out.addr(0); // e_shoff
        out.word(0); // e_flags
        out.half(ehdr);
        out.half(stride);
        out.half(u16::try_from(self.phdrs.len()).unwrap_or_default());
        out.half(0); // e_shentsize
        out.half(0); // e_shnum
        out.half(0); // e_shstrndx
        for header in &self.phdrs {
            let start = out.bytes.len();
            out.word(header.p_type);
            if self.wide() {
                out.word(header.p_flags);
            }
            out.addr(header.p_offset);
            out.addr(header.p_vaddr);
            out.addr(header.p_vaddr); // p_paddr
            out.addr(header.p_filesz);
            out.addr(header.p_memsz);
            if !self.wide() {
                out.word(header.p_flags);
            }
            out.addr(1); // p_align
            out.bytes.resize(start + usize::from(stride.max(phdr)), 0);
        }
        if out.bytes.len() < self.size {
            out.bytes.resize(self.size, 0);
        }
        out.bytes
    }
}

/// Writes integers in an image's byte order and class.
struct Writer {
    bytes: Vec<u8>,
    big: bool,
    wide: bool,
}

impl Writer {
    fn put<const N: usize>(&mut self, le: [u8; N], be: [u8; N]) {
        self.bytes
            .extend_from_slice(if self.big { &be } else { &le });
    }

    fn half(&mut self, value: u16) {
        self.put(value.to_le_bytes(), value.to_be_bytes());
    }

    fn word(&mut self, value: u32) {
        self.put(value.to_le_bytes(), value.to_be_bytes());
    }

    /// An address, offset or size: eight bytes in a 64-bit image, the low
    /// four in a 32-bit one.
    fn addr(&mut self, value: u64) {
        if self.wide {
            self.put(value.to_le_bytes(), value.to_be_bytes());
        } else {
            let low = value & u64::from(u32::MAX);
            self.word(u32::try_from(low).unwrap_or_default());
        }
    }
}

/// What a test compares of a segment: offset, file length, address,
/// memory length and section type.
type Placed = (usize, usize, usize, usize, ExecSectype);

const fn placed(segment: Segment) -> Placed {
    (
        segment.offset(),
        segment.file_len(),
        segment.addr(),
        segment.mem_len(),
        segment.sectype(),
    )
}

/// Every segment of `info`, or the first error.
fn segments(info: &ExecInfo<'_>) -> Result<Vec<Placed>, ElfParserError> {
    info.segments().map(|segment| segment.map(placed)).collect()
}

/// The error `target` rejects `bytes` with, if any.
fn rejection(
    target: Target,
    bytes: &[u8],
    base: usize,
) -> Option<ElfParserError> {
    target.parse(bytes, base).err()
}

const LOAD: ExecSectype = ExecSectype::ALLOC.union(ExecSectype::LOAD);

#[test]
fn recognizes_nothing_shorter_than_the_identification() {
    assert_eq!(
        rejection(Target::X86_64, b"", 0),
        Some(ElfParserError::NotElf)
    );
    assert_eq!(
        rejection(Target::X86_64, b"\x7fELF\x02\x01", 0),
        Some(ElfParserError::NotElf)
    );
}

#[test]
fn refuses_a_bad_magic() {
    for index in 0..4 {
        let mut bytes = Elf::elf64().build();
        if let Some(byte) = bytes.get_mut(index) {
            *byte ^= 0x20;
        }
        assert_eq!(
            rejection(Target::X86_64, &bytes, 0),
            Some(ElfParserError::NotElf)
        );
    }
}

#[test]
fn refuses_a_class_or_byte_order_the_format_does_not_define() {
    for (class, data) in [(0, ELFDATA2LSB), (3, ELFDATA2LSB), (2, 0), (2, 3)] {
        let elf = Elf {
            class,
            data,
            ..Elf::elf64()
        };
        assert_eq!(
            rejection(Target::X86_64, &elf.build(), 0),
            Some(ElfParserError::WrongArch)
        );
    }
}

#[test]
fn refuses_an_image_for_another_target() {
    let elf32 = Elf::elf32().build();
    let big = Elf {
        data: ELFDATA2MSB,
        ..Elf::elf64()
    }
    .build();
    let i386 = Elf {
        e_machine: EM_386,
        ..Elf::elf64()
    }
    .build();
    let elf64 = Elf::elf64().build();
    for (target, bytes) in [
        (Target::X86_64, &elf32),
        (Target::X86_64, &big),
        (Target::X86_64, &i386),
        (Target::AARCH64, &elf64),
        (Target::RISCV64, &elf64),
        (Target::X86, &elf64),
        (Target::ARM, &elf32),
        (Target::RISCV32, &elf32),
    ] {
        assert_eq!(
            rejection(target, bytes, 0),
            Some(ElfParserError::WrongArch)
        );
    }
}

#[test]
fn refuses_a_truncated_elf_header() {
    let elf64 = Elf::elf64().build();
    let elf32 = Elf::elf32().build();
    for (target, bytes, len) in [
        (Target::X86_64, &elf64, 16),
        (Target::X86_64, &elf64, 63),
        (Target::X86, &elf32, 51),
    ] {
        let bytes = bytes.get(..len).unwrap_or_default();
        assert_eq!(
            rejection(target, bytes, 0),
            Some(ElfParserError::Corrupted)
        );
    }
}

#[test]
fn loads_a_64_bit_executable() -> Result<(), ElfParserError> {
    let bytes = Elf::elf64()
        .with(&[load(DATA, 0x0040_0000, 8, 0x20, PF_R | PF_X)], DATA + 8)
        .build();
    let info = Target::X86_64.parse(&bytes[..], PIE_BASE)?;
    assert_eq!(info.entry(), 0x0040_1000);
    assert_eq!(info.base(), 0);
    assert_eq!(info.stack_prot(), Prot::all());
    let rx = LOAD | ExecSectype::READ | ExecSectype::EXECUTE;
    assert_eq!(segments(&info)?, [(0x200, 8, 0x0040_0000, 0x20, rx)]);
    Ok(())
}

#[test]
fn loads_a_32_bit_executable() -> Result<(), ElfParserError> {
    let bytes = Elf::elf32()
        .with(
            &[
                load(DATA, 0x0804_8000, 8, 8, PF_R | PF_X),
                load(DATA + 8, 0x0804_9000, 4, 0x100, PF_R | PF_W),
                other(PT_GNU_STACK, PF_R | PF_W),
            ],
            DATA + 12,
        )
        .build();
    let info = Target::X86.parse(&bytes[..], PIE_BASE)?;
    assert_eq!(info.entry(), 0x0040_1000);
    assert_eq!(info.stack_prot(), Prot::READ | Prot::WRITE);
    let rx = LOAD | ExecSectype::READ | ExecSectype::EXECUTE;
    let rw = LOAD | ExecSectype::READ | ExecSectype::WRITE;
    assert_eq!(
        segments(&info)?,
        [
            (0x200, 8, 0x0804_8000, 8, rx),
            (0x208, 4, 0x0804_9000, 0x100, rw)
        ]
    );
    Ok(())
}

#[test]
fn places_a_position_independent_image_at_the_base()
-> Result<(), ElfParserError> {
    for e_type in [ET_DYN, ET_REL] {
        let bytes = Elf {
            e_type,
            e_entry: 0x1000,
            ..Elf::elf64()
        }
        .with(&[load(DATA, 0, 8, 8, PF_R)], DATA + 8)
        .build();
        let info = Target::X86_64.parse(&bytes[..], PIE_BASE)?;
        assert_eq!(info.base(), PIE_BASE);
        assert_eq!(info.entry(), PIE_BASE + 0x1000);
        let r = LOAD | ExecSectype::READ;
        assert_eq!(segments(&info)?, [(0x200, 8, PIE_BASE, 8, r)]);
    }
    Ok(())
}

#[test]
fn places_any_other_image_where_it_says() -> Result<(), ElfParserError> {
    for e_type in [ET_EXEC, 0, 4, 99, 0xfe00] {
        let bytes = Elf {
            e_type,
            ..Elf::elf64()
        }
        .with(&[load(DATA, 0x0040_0000, 8, 8, PF_R)], DATA + 8)
        .build();
        let info = Target::X86_64.parse(&bytes[..], PIE_BASE)?;
        assert_eq!(info.base(), 0);
        assert_eq!(info.entry(), 0x0040_1000);
        let r = LOAD | ExecSectype::READ;
        assert_eq!(segments(&info)?, [(0x200, 8, 0x0040_0000, 8, r)]);
    }
    Ok(())
}

#[test]
fn reports_loadable_segments_in_header_order() -> Result<(), ElfParserError> {
    let bytes = Elf::elf64()
        .with(
            &[
                other(PT_NOTE, PF_R),
                load(DATA, 0x0040_0000, 4, 4, 0),
                other(PT_GNU_STACK, PF_R | PF_W),
                load(DATA + 4, 0x0040_1000, 4, 8, PF_R | PF_W | PF_X),
                other(PT_GNU_STACK, PF_R),
            ],
            DATA + 8,
        )
        .build();
    let info = Target::X86_64.parse(&bytes[..], 0)?;
    assert_eq!(info.stack_prot(), Prot::READ);
    let rwx =
        LOAD | ExecSectype::READ | ExecSectype::WRITE | ExecSectype::EXECUTE;
    assert_eq!(
        segments(&info)?,
        [
            (0x200, 4, 0x0040_0000, 4, LOAD),
            (0x204, 4, 0x0040_1000, 8, rwx)
        ]
    );
    Ok(())
}

#[test]
fn an_image_without_program_headers_places_nothing()
-> Result<(), ElfParserError> {
    for elf in [Elf::elf64(), Elf::elf32()] {
        let target = if elf.wide() {
            Target::X86_64
        } else {
            Target::X86
        };
        let bytes = Elf {
            e_phoff: Some(u64::MAX),
            e_phentsize: Some(0),
            ..elf
        }
        .build();
        let info = target.parse(&bytes[..], 0)?;
        assert_eq!(info.stack_prot(), Prot::all());
        assert_eq!(segments(&info)?, []);
    }
    Ok(())
}

#[test]
fn a_segment_may_end_at_the_end_of_the_image() -> Result<(), ElfParserError> {
    let bytes = Elf::elf64()
        .with(&[load(DATA, 0x0040_0000, 8, 8, PF_R)], DATA + 8)
        .build();
    let info = Target::X86_64.parse(&bytes[..], 0)?;
    let ranges = info
        .segments()
        .map(|segment| segment.map(Segment::file_range))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges.first(), Some(&(0x200..0x208)));
    assert_eq!(bytes.len(), 0x208);
    Ok(())
}

#[test]
fn a_segment_may_end_at_the_top_of_its_class_address_space()
-> Result<(), ElfParserError> {
    // Each segment ends at the highest address of its class.
    let top32 = u64::from(u32::MAX) - 0xfff;
    let bytes = Elf::elf32()
        .with(&[load(DATA, top32, 8, 0xfff, PF_R)], DATA + 8)
        .build();
    let info = Target::X86.parse(&bytes[..], 0)?;
    let r = LOAD | ExecSectype::READ;
    assert_eq!(segments(&info)?, [(0x200, 8, 0xffff_f000, 0xfff, r)]);

    let top64 = u64::MAX - 0xfff;
    let bytes = Elf::elf64()
        .with(&[load(DATA, top64, 8, 0xfff, PF_R)], DATA + 8)
        .build();
    let info = Target::X86_64.parse(&bytes[..], 0);
    if usize::BITS == 64 {
        let addr = usize::MAX - 0xfff;
        assert_eq!(segments(&info?)?, [(0x200, 8, addr, 0xfff, r)]);
    } else {
        // A machine whose usize cannot hold the addresses refuses them.
        assert_eq!(info.err(), Some(ElfParserError::Corrupted));
    }
    Ok(())
}

#[test]
fn refuses_program_headers_shorter_than_the_class_layout() {
    for (elf, target, phentsize) in [
        (Elf::elf64(), Target::X86_64, 55),
        (Elf::elf64(), Target::X86_64, 32),
        (Elf::elf32(), Target::X86, 31),
    ] {
        let bytes = Elf {
            e_phentsize: Some(phentsize),
            ..elf
        }
        .with(&[load(DATA, 0x1000, 8, 8, PF_R)], DATA + 8)
        .build();
        assert_eq!(
            rejection(target, &bytes, 0),
            Some(ElfParserError::Corrupted)
        );
    }
}

#[test]
fn refuses_a_program_header_table_past_the_image() {
    for e_phoff in [DATA + 1, u64::MAX - 8, u64::MAX] {
        let bytes = Elf {
            e_phoff: Some(e_phoff),
            ..Elf::elf64()
        }
        .with(&[load(DATA, 0x1000, 8, 8, PF_R)], DATA + 56)
        .build();
        assert_eq!(
            rejection(Target::X86_64, &bytes, 0),
            Some(ElfParserError::Corrupted)
        );
    }
    // Entries 64 bytes apart, the last one cut after its 56 header bytes:
    // every header reads, but the table runs past the image.
    let mut bytes = Elf {
        e_phentsize: Some(64),
        ..Elf::elf64()
    }
    .with(
        &[load(0, 0x1000, 0, 0, PF_R), load(0, 0x2000, 0, 0, PF_R)],
        0,
    )
    .build();
    bytes.truncate(64 + 64 + 56);
    assert_eq!(
        rejection(Target::X86_64, &bytes, 0),
        Some(ElfParserError::Corrupted)
    );
    bytes.resize(64 + 64 + 64, 0);
    assert_eq!(rejection(Target::X86_64, &bytes, 0), None);
}

#[test]
fn refuses_a_segment_with_more_file_bytes_than_memory_bytes() {
    for (elf, target) in
        [(Elf::elf64(), Target::X86_64), (Elf::elf32(), Target::X86)]
    {
        let bytes = elf
            .with(&[load(DATA, 0x1000, 8, 7, PF_R)], DATA + 8)
            .build();
        assert_eq!(
            rejection(target, &bytes, 0),
            Some(ElfParserError::Corrupted)
        );
    }
}

#[test]
fn refuses_a_segment_past_the_end_of_the_image() {
    for (elf, target) in
        [(Elf::elf64(), Target::X86_64), (Elf::elf32(), Target::X86)]
    {
        let bytes = elf
            .with(&[load(DATA, 0x1000, 9, 9, PF_R)], DATA + 8)
            .build();
        assert_eq!(
            rejection(target, &bytes, 0),
            Some(ElfParserError::Corrupted)
        );
    }
}

#[test]
fn refuses_a_segment_whose_file_range_overflows() {
    let bytes = Elf::elf64()
        .with(&[load(u64::MAX, 0x1000, 1, 1, PF_R)], DATA)
        .build();
    assert_eq!(
        rejection(Target::X86_64, &bytes, 0),
        Some(ElfParserError::Corrupted)
    );
}

#[test]
fn refuses_a_segment_past_the_top_of_its_class_address_space() {
    // Each segment ends one byte past the highest address of its class,
    // so a 32-bit one is refused on a 64-bit machine too.
    let top64 = u64::MAX - 0xfff;
    let top32 = u64::from(u32::MAX) - 0xfff;
    for (elf, target, top) in [
        (Elf::elf64(), Target::X86_64, top64),
        (Elf::elf32(), Target::X86, top32),
    ] {
        let bytes = elf.with(&[load(DATA, top, 0, 0x1000, PF_R)], DATA).build();
        assert_eq!(
            rejection(target, &bytes, 0),
            Some(ElfParserError::Corrupted)
        );
    }
}

#[test]
fn refuses_a_base_that_moves_an_address_past_its_class() {
    for (elf, target, top) in [
        (Elf::elf64(), Target::X86_64, usize::MAX),
        (Elf::elf32(), Target::X86, 0xffff_ffff),
    ] {
        let pie = Elf {
            e_type: ET_DYN,
            e_entry: 0,
            ..elf
        };
        let segment = pie
            .clone()
            .with(&[load(DATA, 0x1000, 0, 8, PF_R)], DATA)
            .build();
        assert_eq!(
            rejection(target, &segment, top - 0xfff),
            Some(ElfParserError::Corrupted)
        );
        let entry = Elf { e_entry: 1, ..pie }.build();
        assert_eq!(rejection(target, &entry, top - 1), None);
        assert_eq!(
            rejection(target, &entry, top),
            Some(ElfParserError::Corrupted)
        );
    }
}

/// An image whose reads can be made to fail after it was parsed.
struct Flaky {
    bytes: Vec<u8>,
    fail: Cell<bool>,
}

impl ElfImage for Flaky {
    fn size(&self) -> usize {
        self.bytes.len()
    }

    fn read_at(&self, buf: &mut [u8], offset: usize) -> usize {
        if self.fail.get() {
            return 0;
        }
        self.bytes.read_at(buf, offset)
    }
}

#[test]
fn segments_end_after_a_failed_read() -> Result<(), ElfParserError> {
    let image = Flaky {
        bytes: Elf::elf64()
            .with(
                &[
                    load(DATA, 0x1000, 8, 8, PF_R),
                    load(DATA, 0x2000, 8, 8, PF_R),
                ],
                DATA + 8,
            )
            .build(),
        fail: Cell::new(false),
    };
    let info = Target::X86_64.parse(&image, 0)?;
    image.fail.set(true);
    let mut segments = info.segments();
    assert_eq!(segments.next(), Some(Err(ElfParserError::Corrupted)));
    assert_eq!(segments.next(), None);
    assert_eq!(segments.next(), None);
    Ok(())
}

#[test]
fn a_slice_reads_what_it_holds() {
    let image: &[u8] = &[1, 2, 3, 4];
    let mut buf = [0; 3];
    assert_eq!(image.size(), 4);
    assert_eq!(image.read_at(&mut buf, 0), 3);
    assert_eq!(buf, [1, 2, 3]);
    assert_eq!(image.read_at(&mut buf, 2), 2);
    assert_eq!(buf, [3, 4, 3]);
    assert_eq!(image.read_at(&mut buf, 4), 0);
    assert_eq!(image.read_at(&mut buf, usize::MAX), 0);
}

#[test]
fn errors_read_as_text() {
    assert_eq!(ElfParserError::NotElf.to_string(), "not an ELF image");
    assert_eq!(ElfParserError::WrongArch.to_string(), "wrong architecture");
    assert_eq!(ElfParserError::Corrupted.to_string(), "corrupted ELF image");
}

#[test]
#[cfg(target_arch = "x86_64")]
fn parse_accepts_images_for_this_machine() -> Result<(), ElfParserError> {
    assert_eq!(Target::NATIVE, Target::X86_64);
    let bytes = Elf::elf64()
        .with(&[load(DATA, 0x0040_0000, 8, 8, PF_R)], DATA + 8)
        .build();
    assert_eq!(elfldr::parse(&bytes[..], 0)?.entry(), 0x0040_1000);
    assert_eq!(
        elfldr::parse(&Elf::elf32().build()[..], 0).err(),
        Some(ElfParserError::WrongArch)
    );
    Ok(())
}
