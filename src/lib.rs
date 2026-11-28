// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Leonardo Lopes Pereira <leonardolopespereira@outlook.com>

//! A loader for static ELF executables, for kernels: it recognizes an
//! image, checks each `PT_LOAD` segment against the file, and reports the
//! segments to place and the protection the stack wants.
//!
//! Nothing is here yet. This release holds the name while the loader is
//! written; the first release with code is 0.1.0.

#![no_std]
