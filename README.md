# elfldr

A `no_std` loader for static ELF executables, for kernels. It recognizes an image, checks every `PT_LOAD` segment
against the image and the address space, and reports the entry point, the segments to place and the protection the
stack wants. The caller maps the pages: the crate never touches memory.

- Both classes, 32-bit and 64-bit, in either byte order. `parse` accepts images for the machine the crate is built
  for: x86-64, x86, AArch64, Arm or RISC-V. `Target` names the others, for a kernel that runs 32-bit programs beside
  64-bit ones.
- Every segment `parse` accepts holds no more file bytes than memory bytes, has its file bytes inside the image, and
  ends at or below the highest address its class can name, so the caller's arithmetic on it cannot overflow. A
  mangled image is rejected before the caller places any segment.
- A position-independent image (`ET_DYN`, or `ET_REL` as GNU Mach treats it) goes at the base the caller passes. No
  relocations are applied: such an image relocates itself, as a static PIE or a dynamic linker does.
- The image is read through the `ElfImage` trait, which `[u8]` implements. A source that is not one slice, such as a
  file read through a pager, implements it itself.
- No dependency but `bitflags`, for `Prot` and `ExecSectype`.

## Example

```rust
fn load(image: &[u8]) -> Result<usize, elfldr::ElfParserError> {
    let info = elfldr::parse(image, 0x4000_0000)?;
    for segment in info.segments() {
        let segment = segment?;
        let bytes = &image[segment.file_range()];
        // Map segment.mem_len() bytes at segment.addr(), copy `bytes` to their start, and protect them with
        // segment.sectype().protection().
    }
    Ok(info.entry())
}
```

## Tests

`cargo test` runs the unit tests of the byte reads and of big-endian images, and `tests/parse.rs`, which builds
images byte by byte for both classes and checks each rejection.

## License

MIT, see [LICENSE](LICENSE).
