# elfldr

A `no_std` loader for static ELF executables, for kernels. It recognizes an image, checks each `PT_LOAD` segment
against the file, and reports the segments to place and the protection the stack wants. The caller maps the pages.

## Status

Nothing is here yet. Version 0.0.0 holds the name on crates.io while the loader is written; the first release with
code is 0.1.0.

## License

MIT, see [LICENSE](LICENSE).
