// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

import Foundation

/// ML-DSA-65 (FIPS 204) pure digital signature algorithm.
///
/// Implements the FIPS 204 external Pure ML-DSA interface (`M' = 0x00 || len(ctx) || ctx || M`)
/// with hedged signing by default and optional context strings up to 255 bytes.
/// Pre-hash mode (`HashML-DSA`) is intentionally excluded from v0.1.
public enum MLDSA65: Sendable {
    /// Public key size in bytes (FIPS 204 Table 2).
    public static let publicKeyByteCount = 1_952
    /// Expanded secret key size in bytes (FIPS 204 Table 2).
    public static let expandedPrivateKeyByteCount = 4_032
    /// Compact seed (`ξ`) size in bytes (FIPS 204 / Apple CryptoKit `seedRepresentation`).
    public static let seedByteCount = 32
    /// Signature size in bytes (FIPS 204 Table 2).
    public static let signatureByteCount = 3_309
    /// Maximum context string length in bytes (FIPS 204 §5.2).
    public static let maximumContextByteCount = 255

    /// An ML-DSA-65 public verification key.
    public struct PublicKey: Sendable, Equatable, Hashable {
        private let inner: DilithiumPublicKey

        /// Creates a public key from its 1,952-byte FIPS 204 raw representation.
        public init<D: DataProtocol>(rawRepresentation: D) throws {
            let bytes = Array(rawRepresentation)
            guard bytes.count == MLDSA65.publicKeyByteCount else {
                throw SwiftPQCError.invalidPublicKeyLength(
                    expected: MLDSA65.publicKeyByteCount,
                    actual: bytes.count
                )
            }
            do {
                self.inner = try DilithiumPublicKey(keyBytes: bytes, kind: .ML_DSA_65)
            } catch {
                throw SwiftPQCError.invalidPublicKey
            }
        }

        init(validated inner: DilithiumPublicKey) {
            self.inner = inner
        }

        /// The 1,952-byte FIPS 204 raw representation of the public key.
        public var rawRepresentation: Data {
            Data(inner.keyBytes)
        }

        /// Verifies a Pure ML-DSA-65 signature over `data` with an empty context string.
        public func isValidSignature<S: DataProtocol, D: DataProtocol>(
            _ signature: S,
            for data: D
        ) -> Bool {
            inner.Verify(message: Array(data), signature: Array(signature))
        }

        /// Verifies a Pure ML-DSA-65 signature over `data` bound to `context` (0...255 bytes).
        ///
        /// Returns `false` if `signature` is not 3,309 bytes or `context` exceeds 255 bytes.
        public func isValidSignature<S: DataProtocol, D: DataProtocol, C: DataProtocol>(
            _ signature: S,
            for data: D,
            context: C
        ) -> Bool {
            inner.Verify(
                message: Array(data),
                signature: Array(signature),
                context: Array(context)
            )
        }

        /// Internal `ML-DSA.Verify_internal` hook for FIPS 204 KAT vectors only.
        func isValidInternalSignature(_ signature: [UInt8], for message: [UInt8]) -> Bool {
            inner.dilithium.VerifyInternal(inner.keyBytes, message, signature, inner.aHat)
        }

        public static func == (lhs: PublicKey, rhs: PublicKey) -> Bool {
            lhs.inner.keyBytes == rhs.inner.keyBytes
        }

        public func hash(into hasher: inout Hasher) {
            hasher.combine(inner.keyBytes)
        }
    }

    /// An ML-DSA-65 private signing key.
    public struct PrivateKey: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
        private let dilithium: Dilithium
        private let skBox: SecretBox
        private let seedBox: SecretBox?
        private let aHat: DilithiumMatrix

        /// The corresponding ML-DSA-65 public verification key.
        public let publicKey: PublicKey

        /// Generates a fresh random ML-DSA-65 key pair using the OS CSPRNG.
        public init() throws {
            var (sk, pk, seed) = Dilithium.GenerateKeyPair(kind: .ML_DSA_65)
            var skBytes = sk.keyBytes
            self.dilithium = sk.dilithium
            self.skBox = SecretBox(taking: &skBytes)
            self.seedBox = SecretBox(taking: &seed)
            self.aHat = sk.aHat
            self.publicKey = PublicKey(validated: pk)
        }

        /// Restores an ML-DSA-65 private key from its 32-byte FIPS 204 seed (`ξ`).
        ///
        /// Matches `CryptoKit.MLDSA65.PrivateKey(seedRepresentation:publicKey:)`. If `publicKey`
        /// is provided, it must match the public key derived from the seed.
        public init<D: DataProtocol>(seedRepresentation: D, publicKey: PublicKey? = nil) throws {
            var seedBytes = Array(seedRepresentation)
            defer { ConstantTime.wipe(&seedBytes) }
            guard seedBytes.count == MLDSA65.seedByteCount else {
                throw SwiftPQCError.invalidSeedLength(
                    expected: MLDSA65.seedByteCount,
                    actual: seedBytes.count
                )
            }
            let (sk, pk): (DilithiumSecretKey, DilithiumPublicKey)
            do {
                (sk, pk) = try Dilithium.DeriveKeyPair(kind: .ML_DSA_65, seed: seedBytes)
            } catch {
                throw SwiftPQCError.invalidPrivateKey
            }
            let derivedPublicKey = PublicKey(validated: pk)
            if let expectedPublicKey = publicKey, expectedPublicKey != derivedPublicKey {
                throw SwiftPQCError.keyMismatch
            }
            var skBytes = sk.keyBytes
            self.dilithium = sk.dilithium
            self.skBox = SecretBox(taking: &skBytes)
            self.seedBox = SecretBox(copying: seedBytes)
            self.aHat = sk.aHat
            self.publicKey = derivedPublicKey
        }

        /// Loads an ML-DSA-65 private key from its 4,032-byte FIPS 204 expanded secret key.
        ///
        /// Validates key length, secret polynomial `s1`/`s2` bounds, `t0` reconstruction,
        /// and embedded `tr == SHAKE256(pk, 64)` consistency. Keys loaded in expanded form
        /// do not expose `seedRepresentation` (`nil`).
        public init<D: DataProtocol>(expandedRepresentation: D) throws {
            var skBytes = Array(expandedRepresentation)
            defer { ConstantTime.wipe(&skBytes) }
            guard skBytes.count == MLDSA65.expandedPrivateKeyByteCount else {
                throw SwiftPQCError.invalidPrivateKeyLength(
                    expected: MLDSA65.expandedPrivateKeyByteCount,
                    actual: skBytes.count
                )
            }
            let sk: DilithiumSecretKey
            do {
                sk = try DilithiumSecretKey(keyBytes: skBytes, kind: .ML_DSA_65)
            } catch {
                throw SwiftPQCError.invalidPrivateKey
            }
            self.dilithium = sk.dilithium
            self.skBox = SecretBox(copying: skBytes)
            self.seedBox = nil
            self.aHat = sk.aHat
            self.publicKey = PublicKey(validated: sk.publicKey)
        }

        /// The 32-byte compact seed (`ξ`), when created randomly or from a seed.
        /// Returns `nil` when the key was loaded from an expanded 4,032-byte representation.
        public var seedRepresentation: Data? {
            seedBox?.copyData()
        }

        /// The 4,032-byte FIPS 204 expanded secret key representation.
        public var expandedRepresentation: Data {
            skBox.copyData()
        }

        /// Generates a hedged Pure ML-DSA-65 signature over `data` with an empty context string.
        public func signature<D: DataProtocol>(for data: D) throws -> Data {
            let sigBytes = dilithium.Sign(skBox.bytes, Array(data), [], true, aHat)
            return Data(sigBytes)
        }

        /// Generates a hedged Pure ML-DSA-65 signature over `data` bound to `context` (0...255 bytes).
        ///
        /// Throws `SwiftPQCError.invalidContextLength` if `context` exceeds 255 bytes.
        public func signature<D: DataProtocol, C: DataProtocol>(
            for data: D,
            context: C
        ) throws -> Data {
            let ctxBytes = Array(context)
            guard ctxBytes.count <= MLDSA65.maximumContextByteCount else {
                throw SwiftPQCError.invalidContextLength(
                    maximum: MLDSA65.maximumContextByteCount,
                    actual: ctxBytes.count
                )
            }
            let sigBytes = dilithium.Sign(skBox.bytes, Array(data), ctxBytes, true, aHat)
            return Data(sigBytes)
        }

        /// Internal external-interface signing hook with explicit `rnd` for NIST ACVP KAT vectors only.
        func signatureExternal(
            for message: [UInt8],
            context: [UInt8],
            rnd: [UInt8]
        ) throws -> Data {
            guard context.count <= MLDSA65.maximumContextByteCount else {
                throw SwiftPQCError.invalidContextLength(
                    maximum: MLDSA65.maximumContextByteCount,
                    actual: context.count
                )
            }
            guard rnd.count == 32 else {
                throw SwiftPQCError.invalidSeedLength(expected: 32, actual: rnd.count)
            }
            let domainMessage: [UInt8] = [0x00, UInt8(context.count)] + context + message
            let sigBytes = dilithium.SignInternal(skBox.bytes, domainMessage, rnd, aHat)
            return Data(sigBytes)
        }

        /// Internal `ML-DSA.Sign_internal` hook for NIST ACVP KAT vectors only.
        func signatureInternal(for message: [UInt8], rnd: [UInt8]) throws -> Data {
            guard rnd.count == 32 else {
                throw SwiftPQCError.invalidSeedLength(expected: 32, actual: rnd.count)
            }
            let sigBytes = dilithium.SignInternal(skBox.bytes, message, rnd, aHat)
            return Data(sigBytes)
        }

        public var description: String {
            "MLDSA65.PrivateKey(<redacted>)"
        }

        public var debugDescription: String {
            description
        }
    }
}
