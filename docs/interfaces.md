# SwiftPQC Public Interface Reference

This document specifies the complete public Swift API exported by the `SwiftPQC`
library module (`Package.swift` product `SwiftPQC`). Every type, property,
initializer, method, byte length, and error case below is verified directly
against `Sources/SwiftPQC/{MLKEM768,MLDSA65,SharedSecret,SwiftPQCError}.swift`.

Internal upstream primitives (`Sources/SwiftPQC/Upstream/**`) and deterministic
KAT helpers (`encapsulateDeterministic`, `signatureExternal`, `signatureInternal`,
`isValidInternalSignature`) are intentionally `internal` and excluded from the
public API.

## Conventions and Contracts

- **Byte Types:** Public inputs accept any `Foundation.DataProtocol`; serialized
  outputs return `Foundation.Data`.
- **Concurrency:** Every public type conforms to `Sendable` and is safe to use
  concurrently across Swift tasks and threads.
- **Redaction:** `MLKEM768.PrivateKey`, `MLDSA65.PrivateKey`, and `SharedSecret`
  conform to `CustomStringConvertible` and `CustomDebugStringConvertible` and
  always format secret material as `<redacted>`.
- **Zeroization & Constant-Time Limits:** Sensitive keys and shared secrets are
  held in an internal reference box (`SecretBox`) that performs best-effort wipe
  on `deinit` (`ConstantTime.wipe`). Pure-Swift ARC/Copy-on-Write and compiler
  limitations are documented in [docs/security.md](security.md).
- **Randomness:** All randomized key generation, encapsulation, and hedged
  signing draw fresh entropy from Swift's OS-backed `SystemRandomNumberGenerator`.
- **No Silent Downgrade:** `SwiftPQC` never substitutes classical algorithms or
  different parameter sets.

## `KEM`

Namespace for Key Encapsulation Mechanism shared types, aligned with `CryptoKit.KEM`.

### `KEM.EncapsulationResult`

`public struct EncapsulationResult: Sendable`

| Member | Type | Description |
| --- | --- | --- |
| `sharedSecret` | `public let sharedSecret: SharedSecret` | 32-byte shared secret established with the public key owner. |
| `encapsulated` | `public let encapsulated: Data` | 1,088-byte ML-KEM-768 ciphertext to send to the private key holder. |
| `init(sharedSecret:encapsulated:)` | `public init(sharedSecret: SharedSecret, encapsulated: Data)` | Constructs an encapsulation result from its components. |

## `SharedSecret`

`public struct SharedSecret: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible`

Sensitive 32-byte shared secret established by `MLKEM768`, mirroring
`CryptoKit.SymmetricKey` access ergonomics without importing `CryptoKit`.

| Member | Signature / Behavior |
| --- | --- |
| `byteCount` | `public var byteCount: Int` — Always `32` for ML-KEM-768. |
| `rawRepresentation` | `public var rawRepresentation: Data` — Returns a `Data` copy of the secret bytes. Prefer `withUnsafeBytes` when feeding a KDF to minimize copies. |
| `withUnsafeBytes(_:)` | `public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R` — Read-only view of the underlying bytes. |
| `==` | `public static func == (lhs: SharedSecret, rhs: SharedSecret) -> Bool` — Constant-time byte comparison (`ConstantTime.equal`). |
| `description` / `debugDescription` | `"SharedSecret(<redacted>, 32 bytes)"`. |

## `MLKEM768` (FIPS 203)

`public enum MLKEM768: Sendable`

Implements ML-KEM-768 (NIST FIPS 203, NIST Security Category 3). ML-KEM
establishes a shared secret to a recipient's public key and does **not**
authenticate the sender on its own.

### Constants

| Constant | Value | Specification |
| --- | ---: | --- |
| `MLKEM768.publicKeyByteCount` | `1_184` | FIPS 203 Table 2 encapsulation key (`ek`) length |
| `MLKEM768.expandedPrivateKeyByteCount` | `2_400` | FIPS 203 Table 2 expanded decapsulation key (`dk`) length |
| `MLKEM768.seedByteCount` | `64` | Compact seed `d \|\| z` (aligned with `CryptoKit.MLKEM768`) |
| `MLKEM768.ciphertextByteCount` | `1_088` | FIPS 203 Table 2 ciphertext (`c`) length |
| `MLKEM768.sharedSecretByteCount` | `32` | FIPS 203 Table 2 shared secret (`K`) length |

### `MLKEM768.PublicKey`

`public struct PublicKey: Sendable, Equatable, Hashable`

| Member | Signature | Behavior & Errors |
| --- | --- | --- |
| `init(rawRepresentation:)` | `public init<D: DataProtocol>(rawRepresentation: D) throws` | Enforces FIPS 203 §7.2 checks: throws `invalidPublicKeyLength(expected: 1184, actual:)` on wrong length and `invalidPublicKey` if any 12-bit coefficient is `>= 3329`. |
| `rawRepresentation` | `public var rawRepresentation: Data` | 1,184-byte FIPS 203 encapsulation key. |
| `encapsulate()` | `public func encapsulate() throws -> KEM.EncapsulationResult` | Generates a fresh 32-byte random message via OS CSPRNG and returns `(sharedSecret, encapsulated)`. |
| `==` / `hash(into:)` | Value equality and hashing over the 1,184 public key bytes. | — |

### `MLKEM768.PrivateKey`

`public struct PrivateKey: Sendable, CustomStringConvertible, CustomDebugStringConvertible`

| Member | Signature | Behavior & Errors |
| --- | --- | --- |
| `publicKey` | `public let publicKey: PublicKey` | Corresponding validated encapsulation key. |
| `generate()` | `public static func generate() throws -> PrivateKey` | Convenience alias for `try PrivateKey()`. |
| `init()` | `public init() throws` | Generates a random 64-byte seed (`d \|\| z`) via OS CSPRNG and derives the key pair. |
| `init(seedRepresentation:publicKey:)` | `public init<D: DataProtocol>(seedRepresentation: D, publicKey: PublicKey? = nil) throws` | Restores key pair from 64-byte seed (`d \|\| z`). Throws `invalidSeedLength(expected: 64, actual:)`, `invalidPrivateKey`, or `keyMismatch` if optional `publicKey` differs. |
| `init(expandedRepresentation:)` | `public init<D: DataProtocol>(expandedRepresentation: D) throws` | Loads 2,400-byte FIPS 203 `dk`. Enforces FIPS 203 §7.3 checks (exact length, embedded `H(ek)` hash check, embedded `ek` modulus check). Throws `invalidPrivateKeyLength(expected: 2400, actual:)` or `invalidPrivateKey`. Sets `seedRepresentation` to `nil`. |
| `seedRepresentation` | `public var seedRepresentation: Data?` | 64-byte compact seed when generated randomly or restored from a seed; `nil` when loaded from `expandedRepresentation`. |
| `expandedRepresentation` | `public var expandedRepresentation: Data` | 2,400-byte FIPS 203 expanded decapsulation key. |
| `decapsulate(_:)` | `public func decapsulate<D: DataProtocol>(_ encapsulated: D) throws -> SharedSecret` | Throws `invalidCiphertextLength(expected: 1088, actual:)` if length != 1,088. **Never throws** on corrupted 1,088-byte ciphertexts; performs constant-time FIPS 203 implicit rejection returning a 32-byte pseudorandom `SharedSecret`. |
| `description` / `debugDescription` | `"MLKEM768.PrivateKey(<redacted>)"` | Secret material is never printed. |

## `MLDSA65` (FIPS 204, Pure External Interface)

`public enum MLDSA65: Sendable`

Implements Pure ML-DSA-65 (NIST FIPS 204, NIST Security Category 3) using the
external domain-separated interface `M' = 0x00 || len(ctx) || ctx || M` with
hedged signing by default. Pre-hash mode (`HashML-DSA`) is intentionally
excluded in v0.1.

### Constants

| Constant | Value | Specification |
| --- | ---: | --- |
| `MLDSA65.publicKeyByteCount` | `1_952` | FIPS 204 Table 2 public key (`pk`) length |
| `MLDSA65.expandedPrivateKeyByteCount` | `4_032` | FIPS 204 Table 2 expanded secret key (`sk`) length |
| `MLDSA65.seedByteCount` | `32` | Compact seed `ξ` (aligned with `CryptoKit.MLDSA65`) |
| `MLDSA65.signatureByteCount` | `3_309` | FIPS 204 Table 2 signature length |
| `MLDSA65.maximumContextByteCount` | `255` | FIPS 204 §5.2 maximum `context` length |

### `MLDSA65.PublicKey`

`public struct PublicKey: Sendable, Equatable, Hashable`

| Member | Signature | Behavior & Errors |
| --- | --- | --- |
| `init(rawRepresentation:)` | `public init<D: DataProtocol>(rawRepresentation: D) throws` | Validates exact 1,952-byte length; throws `invalidPublicKeyLength(expected: 1952, actual:)` or `invalidPublicKey`. |
| `rawRepresentation` | `public var rawRepresentation: Data` | 1,952-byte FIPS 204 public key. |
| `isValidSignature(_:for:)` | `public func isValidSignature<S: DataProtocol, D: DataProtocol>(_ signature: S, for data: D) -> Bool` | Verifies signature over `data` with empty `context` (`[]`). Returns `false` on malformed or non-canonical signatures. |
| `isValidSignature(_:for:context:)` | `public func isValidSignature<S: DataProtocol, D: DataProtocol, C: DataProtocol>(_ signature: S, for data: D, context: C) -> Bool` | Verifies signature over `data` bound to `context` (`0...255` bytes). Returns `false` if signature length != 3,309, `context.count > 255`, hint encoding is non-canonical, or verification fails. |
| `==` / `hash(into:)` | Value equality and hashing over the 1,952 public key bytes. | — |

### `MLDSA65.PrivateKey`

`public struct PrivateKey: Sendable, CustomStringConvertible, CustomDebugStringConvertible`

| Member | Signature | Behavior & Errors |
| --- | --- | --- |
| `publicKey` | `public let publicKey: PublicKey` | Corresponding validated verification key. |
| `init()` | `public init() throws` | Generates a random 32-byte seed (`ξ`) via OS CSPRNG and derives the key pair. |
| `init(seedRepresentation:publicKey:)` | `public init<D: DataProtocol>(seedRepresentation: D, publicKey: PublicKey? = nil) throws` | Restores key pair from 32-byte seed (`ξ`). Throws `invalidSeedLength(expected: 32, actual:)`, `invalidPrivateKey`, or `keyMismatch` if optional `publicKey` differs. |
| `init(expandedRepresentation:)` | `public init<D: DataProtocol>(expandedRepresentation: D) throws` | Loads 4,032-byte FIPS 204 `sk`. Validates exact length, `s1`/`s2` bounds, `t0` reconstruction, and embedded `tr == SHAKE256(pk, 64)`. Throws `invalidPrivateKeyLength(expected: 4032, actual:)` or `invalidPrivateKey`. Sets `seedRepresentation` to `nil`. |
| `seedRepresentation` | `public var seedRepresentation: Data?` | 32-byte compact seed when generated randomly or restored from a seed; `nil` when loaded from `expandedRepresentation`. |
| `expandedRepresentation` | `public var expandedRepresentation: Data` | 4,032-byte FIPS 204 expanded secret key. |
| `signature(for:)` | `public func signature<D: DataProtocol>(for data: D) throws -> Data` | Produces a 3,309-byte hedged Pure ML-DSA-65 signature over `data` with empty `context`. |
| `signature(for:context:)` | `public func signature<D: DataProtocol, C: DataProtocol>(for data: D, context: C) throws -> Data` | Produces a 3,309-byte hedged Pure ML-DSA-65 signature bound to `context`. Throws `invalidContextLength(maximum: 255, actual:)` if `context.count > 255`. |
| `description` / `debugDescription` | `"MLDSA65.PrivateKey(<redacted>)"` | Secret material is never printed. |

## `SwiftPQCError`

`public enum SwiftPQCError: Error, Equatable, Sendable`

| Case | Trigger Condition |
| --- | --- |
| `invalidSeedLength(expected: Int, actual: Int)` | ML-KEM-768 seed != 64 bytes or ML-DSA-65 seed != 32 bytes. |
| `invalidPublicKeyLength(expected: Int, actual: Int)` | ML-KEM-768 public key != 1,184 bytes or ML-DSA-65 public key != 1,952 bytes. |
| `invalidPublicKey` | Public key failed structural validation (e.g., FIPS 203 §7.2 coefficient >= 3329). |
| `invalidPrivateKeyLength(expected: Int, actual: Int)` | ML-KEM-768 expanded key != 2,400 bytes or ML-DSA-65 expanded key != 4,032 bytes. |
| `invalidPrivateKey` | Expanded private key failed structural or consistency validation (`H(ek)`, `tr`, `s1`/`s2`/`t0`). |
| `invalidCiphertextLength(expected: Int, actual: Int)` | ML-KEM-768 ciphertext != 1,088 bytes. |
| `invalidContextLength(maximum: Int, actual: Int)` | ML-DSA-65 `context` > 255 bytes. |
| `keyMismatch` | Caller-supplied `publicKey` does not match the public key derived from `seedRepresentation`. |

## Apple `CryptoKit` Interoperability Mapping

| `SwiftPQC` | Apple `CryptoKit` (iOS 26 / macOS 26+) | Wire Compatibility |
| --- | --- | --- |
| `MLKEM768.PublicKey(rawRepresentation:)` | `CryptoKit.MLKEM768.PublicKey(rawRepresentation:)` | Identical 1,184-byte FIPS 203 `ek` |
| `MLKEM768.PrivateKey(seedRepresentation:publicKey:)` | `CryptoKit.MLKEM768.PrivateKey(seedRepresentation:publicKey:)` | Identical 64-byte `d \|\| z` seed |
| `MLDSA65.PublicKey(rawRepresentation:)` | `CryptoKit.MLDSA65.PublicKey(rawRepresentation:)` | Identical 1,952-byte FIPS 204 `pk` |
| `MLDSA65.PrivateKey(seedRepresentation:publicKey:)` | `CryptoKit.MLDSA65.PrivateKey(seedRepresentation:publicKey:)` | Identical 32-byte `ξ` seed |
| `signature(for:context:)` / `isValidSignature(_:for:context:)` | `signature(for:context:)` / `isValidSignature(_:for:context:)` | Identical 3,309-byte FIPS 204 Pure ML-DSA signature |
