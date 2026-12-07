# Architecture

`SwiftPQC` is a single-module, zero-dependency Swift Package Manager library
(`Package.swift` product `SwiftPQC`) implementing NIST FIPS 203 (ML-KEM-768)
and FIPS 204 (Pure ML-DSA-65) in pure Swift for 64-bit Apple platforms and
Linux.

```mermaid
flowchart LR
  Caller["Consumer Application / SwiftPM Package"] --> API["Public API Facade\n(MLKEM768, MLDSA65, KEM, SharedSecret, SwiftPQCError)"]
  API --> Sec["Constant-Time & Secret Lifecycle\n(ConstantTime.swift, SecretBox)"]
  API --> Kyber["Internal ML-KEM-768 Core\n(Upstream/SwiftKyber)"]
  API --> Dilithium["Internal ML-DSA-65 Core\n(Upstream/SwiftDilithium)"]
  Kyber --> Digest["Internal FIPS 202 SHA-3 / SHAKE Core\n(Upstream/Digest)"]
  Dilithium --> Digest
  Kyber --> RNG["OS CSPRNG\n(SystemRandomNumberGenerator)"]
  Dilithium --> RNG
  Kyber --> Sec
```

## Module Layout and Trust Boundaries

| Path | Visibility / Role | Trust Boundary & Invariants |
| --- | --- | --- |
| `Sources/SwiftPQC/{MLKEM768,MLDSA65,SharedSecret,SwiftPQCError}.swift` | `public` API surface | Accepts untrusted `DataProtocol` bytes from callers; enforces length, FIPS 203 §7.2/§7.3, FIPS 204 key/hint/context validation, and `Sendable`/redaction contracts. |
| `Sources/SwiftPQC/ConstantTime.swift` | `internal` helpers | Branchless constant-time byte comparison (`ConstantTime.equal`), masked selection (`ConstantTime.select`), and best-effort wipe (`ConstantTime.wipe`). |
| `Sources/SwiftPQC/Upstream/SwiftKyber/` | `internal` ML-KEM-768 math | Ported from MIT `leif-ibsen/SwiftKyber` (`9dcd9efd`, v3.5.0); localized hash state for thread safety, division-free `Kyber.Compress`, branchless implicit rejection. |
| `Sources/SwiftPQC/Upstream/SwiftDilithium/` | `internal` ML-DSA-65 math | Ported from MIT `leif-ibsen/SwiftDilithium` (`452e507c`, v3.6.0); pure external interface `0x00 \|\| len(ctx) \|\| ctx \|\| M`, hedged signing, `SystemRandomNumberGenerator`. |
| `Sources/SwiftPQC/Upstream/Digest/` | `internal` SHA-3 / SHAKE / XOF | Ported from MIT `leif-ibsen/Digest` (`95ba89b4`, v1.13.0) minimal Keccak/SHA-3/SHAKE subset; zero external dependencies. |
| `Sources/SwiftPQC/PrivacyInfo.xcprivacy` | Bundled Apple resource | Declares zero tracking and zero collected data. |
| `Tests/SwiftPQCTests/` | Test target only | 195 official NIST ACVP `v1.1.0.44` vectors, boundary/concurrency tests, `#if canImport(CryptoKit)` Apple CryptoKit interop, and OpenSSL 3.5+ interop. |
| `Fuzz/` | Standalone fuzz harness | `FuzzTarget.swift` (`LLVMFuzzerTestOneInput`) built directly with `swiftc` against the library sources (see `Fuzz/README.md`); no SwiftPM manifest, so it adds zero targets/dependencies to root `Package.swift`. |
| `Examples/SwiftPQCConsumer/` | Standalone consumer smoke package | Verifies clean SwiftPM product import and round-trip execution. |

## Cryptographic Data Flows

1. **ML-KEM-768 Key Establishment (FIPS 203):**
   - `MLKEM768.PrivateKey()` draws 64 bytes (`d || z`) from
     `SystemRandomNumberGenerator`, derives the 1,184-byte encapsulation key
     `ek` and 2,400-byte decapsulation key `dk`, and stores sensitive bytes in
     `SecretBox`.
   - `MLKEM768.PublicKey(rawRepresentation:)` enforces exact length (`1,184`)
     and every 12-bit coefficient `< 3329` (FIPS 203 §7.2) before accepting any
     untrusted key.
   - `encapsulate()` draws a fresh 32-byte random message via OS CSPRNG and
     returns `KEM.EncapsulationResult(sharedSecret, encapsulated)`.
   - `decapsulate(_:)` validates exact ciphertext length (`1,088`) and runs
     constant-time implicit rejection (`ConstantTime.select`) on any corrupted
     ciphertext without throwing.
2. **Pure ML-DSA-65 Digital Signatures (FIPS 204):**
   - `MLDSA65.PrivateKey()` draws a 32-byte seed `ξ` from
     `SystemRandomNumberGenerator` and derives the 1,952-byte public key and
     4,032-byte expanded secret key.
   - `signature(for:context:)` rejects `context.count > 255` (`invalidContextLength`),
     builds `M' = 0x00 || len(ctx) || ctx || M`, draws fresh 32-byte hedging
     randomness from OS CSPRNG, and outputs a 3,309-byte signature.
   - `isValidSignature(_:for:context:)` fails closed (`false`) on invalid
     lengths, `context > 255`, non-canonical hint indices, norm bounds, or
     commitment mismatch.

## Out-of-Scope Boundaries

`SwiftPQC` performs **zero** network I/O, **zero** file/keychain storage, and
**zero** TLS/protocol framing. Protocol composition, peer authentication, key
storage, and forward-secrecy session management belong to calling applications.
See [docs/interfaces.md](interfaces.md), [docs/security.md](security.md), and
[docs/assurance-case.md](assurance-case.md) for API and assurance details.
