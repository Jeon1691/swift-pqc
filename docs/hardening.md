# Memory Safety and Binary Hardening Evidence

This document records memory-safety protections and compiled binary hardening
properties for `SwiftPQC` (addressing the OpenSSF Best Practices `hardening`
criterion).

## 1. Pure-Swift Language Hardening

`SwiftPQC` contains **zero** C, C++, Objective-C, Rust, or assembly source files
and **zero** binary targets (enforced in CI by `scripts/check-no-deps.py`).
Because the entire cryptographic core is compiled as pure Swift:

- Array and buffer accesses perform mandatory runtime bounds checking in both
  Debug and Release (`-O`) builds (trapping rather than overflowing memory).
- Standard integer arithmetic traps on signed/unsigned overflow unless explicit
  wrapping operators (`&+`, `&-`, `&*`) are deliberately used for modular math.
- Untrusted public-key, private-key, ciphertext, signature, and context decoders
  operate exclusively on bounds-checked Swift slices and arrays (no raw pointer
  arithmetic over untrusted inputs).

## 2. Compiled Executable Hardening Inspection

`SwiftPQC` is distributed as a source-only SwiftPM library, so final binary
hardening flags depend on the consuming application's toolchain and linker.
Inspecting the compiled Release executable of the included SwiftPM consumer
(`Examples/SwiftPQCConsumer`) verifies that default SwiftPM Release builds emit
standard OS exploit mitigations:

| Platform / Target | Observed Mechanisms | Verification Command |
| --- | --- | --- |
| **macOS arm64** (Xcode 27.2 / Swift 6.4.2) | Mach-O `MH_PIE` (ASLR position-independent executable) set; `MH_ALLOW_STACK_EXECUTION` absent (non-executable stack) | `(cd Examples/SwiftPQCConsumer && swift build -c release && otool -hv .build/release/SwiftPQCConsumer)` |
| **Linux x86_64** (`swift:6.0-noble` CI) | ELF `ET_DYN` position-independent executable (PIE), non-executable `GNU_STACK` (`RW`, no `E`), and `GNU_RELRO` segment | Checked in `.github/workflows/security.yml` (`readelf -h -l` on Release consumer executable) |

## 3. Limitations

- Compiler/linker hardening flags limit exploitation of memory-corruption bugs
  and complement Swift's language-level bounds checks, but do not prevent logic
  defects, cryptographic side channels, or ARC/Copy-on-Write secret copies
  (documented separately in [docs/security.md](security.md)).
- Consuming apps should preserve default PIE/ASLR/DEP/RELRO settings in their
  own Xcode/SwiftPM build configurations and avoid `-Ounchecked` (which disables
  Swift bounds and overflow traps).
