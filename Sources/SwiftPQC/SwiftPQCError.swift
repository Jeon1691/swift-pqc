// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

/// Errors thrown by `SwiftPQC` operations.
///
/// Note: ML-KEM decapsulation of a corrupted ciphertext of valid length (1,088 bytes)
/// never throws; per FIPS 203 it performs implicit rejection and returns a 32-byte
/// pseudorandom shared secret.
public enum SwiftPQCError: Error, Equatable, Sendable {
    /// Seed length does not match the algorithm requirement (64 bytes for ML-KEM-768, 32 bytes for ML-DSA-65).
    case invalidSeedLength(expected: Int, actual: Int)
    /// Public key length does not match the algorithm requirement.
    case invalidPublicKeyLength(expected: Int, actual: Int)
    /// Public key failed structural validation (for example, FIPS 203 §7.2 modulus check).
    case invalidPublicKey
    /// Expanded private key length does not match the algorithm requirement.
    case invalidPrivateKeyLength(expected: Int, actual: Int)
    /// Expanded private key failed structural or consistency validation.
    case invalidPrivateKey
    /// Ciphertext length does not match the ML-KEM-768 requirement (1,088 bytes).
    case invalidCiphertextLength(expected: Int, actual: Int)
    /// ML-DSA context string exceeds the FIPS 204 maximum length of 255 bytes.
    case invalidContextLength(maximum: Int, actual: Int)
    /// Caller-supplied public key does not match the key derived from the seed.
    case keyMismatch
}
