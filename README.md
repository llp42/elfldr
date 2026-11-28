# elfldr

A `no_std` loader for static ELF executables, for kernels. It reads an image's headers, checks the segments it asks
to have placed, and reports them with the entry point and the protection the stack wants. The kernel maps the pages
and copies the bytes: the crate never touches memory.

- 32-bit and 64-bit images. `parse` accepts images for the machine the crate is built for, in its byte order:
  x86-64, x86, AArch64, Arm or RISC-V. `Target` accepts another, such as 32-bit x86 programs on an x86-64 kernel.
- Every segment `parse` accepts has its file bytes inside the image, no more file bytes than memory bytes, and an
  address range that fits the image's address space (4 GiB for a 32-bit image) and the machine's `usize`. A bad image
  is rejected before the kernel places any segment, and the kernel's own arithmetic on a segment cannot overflow.
- A position-independent image (`ET_DYN`, or `ET_REL` as GNU Mach treats it) goes at the base the kernel passes.
- The image is read through `ElfImage`, which `[u8]` implements. A source that is not one slice in memory, such as a
  file read through a pager, implements it itself.

The only dependency is `bitflags`, for `Prot` and `ExecSectype`. The crate contains no `unsafe` code, and its tests
run on the host.

The minimum supported Rust version is 1.99.

## Example

```rust
fn load(image: &[u8]) -> Result<usize, elfldr::ElfParserError> {
    let info = elfldr::parse(image, 0x4000_0000)?;
    for segment in info.segments() {
        let segment = segment?;
        let bytes = &image[segment.file_range()];
        // Map segment.mem_len() bytes at segment.addr(), copy `bytes` to their start, leave the rest zero, and
        // protect them with segment.sectype().protection().
    }
    Ok(info.entry())
}
```

## Not covered

- Relocation. A position-independent image is placed at the base but not relocated, so it relocates itself, as a
  static PIE or a dynamic linker does.
- Dynamic linking. `PT_INTERP` is not read: an image that names an interpreter is loaded without it.
- Thread-local storage (`PT_TLS`) and the auxiliary vector, which are the kernel's to set up.
- Section headers and symbols, which loading does not need.

## Development

CI runs these checks on each PR:

```sh
cargo fmt --check
cargo clippy --all-targets --locked
cargo test --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
for target in x86_64-unknown-none aarch64-unknown-none riscv64gc-unknown-none-elf \
              riscv32imac-unknown-none-elf thumbv7em-none-eabi; do
  cargo build --locked --target "$target"
done
MIRIFLAGS=-Zmiri-strict-provenance cargo +nightly-2026-10-04 miri test --locked --target i686-unknown-linux-gnu
MIRIFLAGS=-Zmiri-strict-provenance cargo +nightly-2026-10-04 miri test --locked --target s390x-unknown-linux-gnu
```

`Cargo.toml` sets the lint levels, Clippy's pedantic, nursery and cargo groups included, so the checks need no flags
but rustdoc's. CI runs them on the toolchains pinned in `.github/actions/setup-rust` and `.github/workflows/test.yml`.
Each bare-metal build checks the native target of one machine, and needs its target: `rustup target add` it. Miri
runs the tests on a 32-bit and a big-endian machine, where `usize` and the native byte order differ from x86-64's.

`tests/parse.rs` builds images byte by byte, in both classes, and holds a test for each image the loader must refuse.

CI also packages the crate and runs the tests from the package, builds the library on Rust 1.99.0, the minimum, and
lints the Markdown with markdownlint-cli2. A merged PR from an `rc/*` branch publishes the crate and tags the release.

## License

MIT, see [LICENSE](LICENSE).
