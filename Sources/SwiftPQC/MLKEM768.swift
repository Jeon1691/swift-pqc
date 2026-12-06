// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

import Foundation

/// Namespace for Key Encapsulation Mechanism (KEM) shared types, aligned with `CryptoKit.KEM`.
public enum KEM: Sendable {
    /// The result of a KEM encapsulation operation.
    public struct EncapsulationResult: Sendable {
        /// The 32-byte shared secret established with the public key owner.
        public let sharedSecret: SharedSecret
        /// The ciphertext (encapsulated key) to transmit to the private key owner.
        public let encapsulated: Data

        public init(sharedSecret: SharedSecret, encapsulated: Data) {
            self.sharedSecret = sharedSecret
            self.encapsulated = encapsulated
        }
    }
}

/// ML-KEM-768 (FIPS 203) key encapsulation mechanism.
///
/// ML-KEM establishes a shared secret against a recipient's encapsulation (public) key.
/// It does not provide sender authentication on its own.
public enum MLKEM768: Sendable {
    /// Encapsulation (public) key size in bytes (FIPS 203 Table 2).
    public static let publicKeyByteCount = 1_184
    /// Expanded decapsulation (private) key size in bytes (FIPS 203 Table 2).
    public static let expandedPrivateKeyByteCount = 2_400
    /// Compact seed (`d || z`) size in bytes (FIPS 203 / Apple CryptoKit `seedRepresentation`).
    public static let seedByteCount = 64
    /// Ciphertext size in bytes (FIPS 203 Table 2).
    public static let ciphertextByteCount = 1_088
    /// Shared secret size in bytes (FIPS 203 Table 2).
    public static let sharedSecretByteCount = 32

    /// An ML-KEM-768 encapsulation (public) key.
    public struct PublicKey: Sendable, Equatable, Hashable {
        private let inner: KyberEncapsulationKey

        /// Creates a public key from its 1,184-byte FIPS 203 raw representation.
        ///
        /// Performs the mandatory FIPS 203 §7.2 encapsulation key checks (exact length and
        /// every 12-bit coefficient strictly less than `q = 3329`).
        public init<D: DataProtocol>(rawRepresentation: D) throws {
            let bytes = Array(rawRepresentation)
            guard bytes.count == MLKEM768.publicKeyByteCount else {
                throw SwiftPQCError.invalidPublicKeyLength(
                    expected: MLKEM768.publicKeyByteCount,
                    actual: bytes.count
                )
            }
            do {
                self.inner = try KyberEncapsulationKey(bytes, Kyber(.K768))
            } catch {
                throw SwiftPQCError.invalidPublicKey
            }
        }

        init(validated inner: KyberEncapsulationKey) {
            self.inner = inner
        }

        /// The 1,184-byte FIPS 203 raw representation of the public key.
        public var rawRepresentation: Data {
            Data(inner.keyBytes)
        }

        /// Encapsulates a fresh random shared secret to this public key.
        public func encapsulate() throws -> KEM.EncapsulationResult {
            var (secretBytes, ctBytes) = inner.Encapsulate()
            let secret = SharedSecret(taking: &secretBytes)
            return KEM.EncapsulationResult(sharedSecret: secret, encapsulated: Data(ctBytes))
        }

        /// Internal deterministic encapsulation hook (`ML-KEM.Encaps_internal`) for KAT vectors only.
        func encapsulateDeterministic(message m: [UInt8]) throws -> KEM.EncapsulationResult {
            guard m.count == 32 else {
                throw SwiftPQCError.invalidSeedLength(expected: 32, actual: m.count)
            }
            var (secretBytes, ctBytes) = inner.kyber.ML_KEMEncaps_internal(inner.keyBytes, m)
            let secret = SharedSecret(taking: &secretBytes)
            return KEM.EncapsulationResult(sharedSecret: secret, encapsulated: Data(ctBytes))
        }

        public static func == (lhs: PublicKey, rhs: PublicKey) -> Bool {
            lhs.inner.keyBytes == rhs.inner.keyBytes
        }

        public func hash(into hasher: inout Hasher) {
            hasher.combine(inner.keyBytes)
        }
    }

    /// An ML-KEM-768 decapsulation (private) key.
    public struct PrivateKey: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
        private let kyber: Kyber
        private let dkBox: SecretBox
        private let seedBox: SecretBox?

        /// The corresponding ML-KEM-768 encapsulation (public) key.
        public let publicKey: PublicKey

        /// Generates a fresh random ML-KEM-768 key pair using the OS CSPRNG.
        public static func generate() throws -> PrivateKey {
            try PrivateKey()
        }

        /// Generates a fresh random ML-KEM-768 key pair using the OS CSPRNG.
        public init() throws {
            var (encap, decap, seed) = Kyber.GenerateKeyPair(kind: .K768)
            var dkBytes = decap.keyBytes
            self.kyber = decap.kyber
            self.dkBox = SecretBox(taking: &dkBytes)
            self.seedBox = SecretBox(taking: &seed)
            self.publicKey = PublicKey(validated: encap)
        }

        /// Restores an ML-KEM-768 private key from its 64-byte FIPS 203 seed (`d || z`).
        ///
        /// Matches `CryptoKit.MLKEM768.PrivateKey(seedRepresentation:publicKey:)`. If `publicKey`
        /// is provided, it must match the encapsulation key derived from the seed.
        public init<D: DataProtocol>(seedRepresentation: D, publicKey: PublicKey? = nil) throws {
            var seedBytes = Array(seedRepresentation)
            defer { ConstantTime.wipe(&seedBytes) }
            guard seedBytes.count == MLKEM768.seedByteCount else {
                throw SwiftPQCError.invalidSeedLength(
                    expected: MLKEM768.seedByteCount,
                    actual: seedBytes.count
                )
            }
            let (encap, decap): (KyberEncapsulationKey, KyberDecapsulationKey)
            do {
                (encap, decap) = try Kyber.DeriveKeyPair(kind: .K768, ikm: seedBytes)
            } catch {
                throw SwiftPQCError.invalidPrivateKey
            }
            let derivedPublicKey = PublicKey(validated: encap)
            if let expectedPublicKey = publicKey, expectedPublicKey != derivedPublicKey {
                throw SwiftPQCError.keyMismatch
            }
            var dkBytes = decap.keyBytes
            self.kyber = decap.kyber
            self.dkBox = SecretBox(taking: &dkBytes)
            self.seedBox = SecretBox(copying: seedBytes)
            self.publicKey = derivedPublicKey
        }

        /// Loads an ML-KEM-768 private key from its 2,400-byte FIPS 203 expanded decapsulation key.
        ///
        /// Performs the FIPS 203 §7.3 decapsulation key checks (exact length and embedded
        /// `H(ek)` hash verification) plus an additional, stricter modulus check on the
        /// embedded `ek` (the §7.2 encapsulation-key check). Keys loaded
        /// in expanded form do not expose `seedRepresentation` (`nil`).
        public init<D: DataProtocol>(expandedRepresentation: D) throws {
            var dkBytes = Array(expandedRepresentation)
            defer { ConstantTime.wipe(&dkBytes) }
            guard dkBytes.count == MLKEM768.expandedPrivateKeyByteCount else {
                throw SwiftPQCError.invalidPrivateKeyLength(
                    expected: MLKEM768.expandedPrivateKeyByteCount,
                    actual: dkBytes.count
                )
            }
            let decap: KyberDecapsulationKey
            do {
                decap = try KyberDecapsulationKey(dkBytes, Kyber(.K768))
            } catch {
                throw SwiftPQCError.invalidPrivateKey
            }
            self.kyber = decap.kyber
            self.dkBox = SecretBox(copying: dkBytes)
            self.seedBox = nil
            self.publicKey = PublicKey(validated: decap.encapsulationKey)
        }

        /// The 64-byte compact seed (`d || z`), when created randomly or from a seed.
        /// Returns `nil` when the key was loaded from an expanded 2,400-byte representation.
        public var seedRepresentation: Data? {
            seedBox?.copyData()
        }

        /// The 2,400-byte FIPS 203 expanded decapsulation key representation.
        public var expandedRepresentation: Data {
            dkBox.copyData()
        }

        /// Decapsulates a 1,088-byte ciphertext into a 32-byte shared secret.
        ///
        /// Throws `SwiftPQCError.invalidCiphertextLength` if `encapsulated` is not 1,088 bytes.
        /// For any 1,088-byte ciphertext (including corrupted inputs), this method never throws
        /// and performs FIPS 203 implicit rejection.
        public func decapsulate<D: DataProtocol>(_ encapsulated: D) throws -> SharedSecret {
            let ctBytes = Array(encapsulated)
            guard ctBytes.count == MLKEM768.ciphertextByteCount else {
                throw SwiftPQCError.invalidCiphertextLength(
                    expected: MLKEM768.ciphertextByteCount,
                    actual: ctBytes.count
                )
            }
            var secretBytes = kyber.ML_KEMDecaps(dkBox.bytes, ctBytes)
            return SharedSecret(taking: &secretBytes)
        }

        public var description: String {
            "MLKEM768.PrivateKey(<redacted>)"
        }

        public var debugDescription: String {
            description
        }
    }
}
