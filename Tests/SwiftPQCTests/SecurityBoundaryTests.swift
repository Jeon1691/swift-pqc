// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

import Foundation
import XCTest
@testable import SwiftPQC

final class SecurityBoundaryTests: XCTestCase {

    // MARK: - ML-KEM-768 Input Validation & Implicit Rejection

    func testMLKEM768RoundtripAndImplicitRejection() throws {
        let alice = try MLKEM768.PrivateKey()
        XCTAssertEqual(alice.publicKey.rawRepresentation.count, MLKEM768.publicKeyByteCount)
        XCTAssertEqual(alice.expandedRepresentation.count, MLKEM768.expandedPrivateKeyByteCount)
        XCTAssertEqual(alice.seedRepresentation?.count, MLKEM768.seedByteCount)

        let enc = try alice.publicKey.encapsulate()
        XCTAssertEqual(enc.encapsulated.count, MLKEM768.ciphertextByteCount)
        XCTAssertEqual(enc.sharedSecret.byteCount, MLKEM768.sharedSecretByteCount)

        let dec = try alice.decapsulate(enc.encapsulated)
        XCTAssertEqual(dec, enc.sharedSecret)

        // Corrupted ciphertext of valid length MUST NOT throw and MUST return 32-byte implicit rejection secret
        var corrupted = enc.encapsulated
        corrupted[0] ^= 0x01
        let rejected = try alice.decapsulate(corrupted)
        XCTAssertEqual(rejected.byteCount, MLKEM768.sharedSecretByteCount)
        XCTAssertNotEqual(rejected, enc.sharedSecret)

        // Deterministic implicit rejection: same corrupted ciphertext yields identical J(z || c)
        let rejectedAgain = try alice.decapsulate(corrupted)
        XCTAssertEqual(rejected, rejectedAgain)
    }

    func testMLKEM768RejectsInvalidLengthsAndCorruptedKeys() throws {
        let valid = try MLKEM768.PrivateKey()

        // Public key length
        XCTAssertThrowsError(try MLKEM768.PublicKey(rawRepresentation: Data(repeating: 0, count: 1183))) { err in
            XCTAssertEqual(err as? SwiftPQCError, .invalidPublicKeyLength(expected: 1184, actual: 1183))
        }

        // Public key coefficient >= 3329 (0x0FFF = 4095)
        var nonCanonicalEK = valid.publicKey.rawRepresentation
        nonCanonicalEK[0] = 0xFF
        nonCanonicalEK[1] = 0xFF
        XCTAssertThrowsError(try MLKEM768.PublicKey(rawRepresentation: nonCanonicalEK)) { err in
            XCTAssertEqual(err as? SwiftPQCError, .invalidPublicKey)
        }

        // Seed length
        XCTAssertThrowsError(try MLKEM768.PrivateKey(seedRepresentation: Data(repeating: 0, count: 32))) { err in
            XCTAssertEqual(err as? SwiftPQCError, .invalidSeedLength(expected: 64, actual: 32))
        }

        // Seed with mismatched publicKey
        let other = try MLKEM768.PrivateKey()
        let seed = try XCTUnwrap(valid.seedRepresentation)
        XCTAssertThrowsError(try MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: other.publicKey)) { err in
            XCTAssertEqual(err as? SwiftPQCError, .keyMismatch)
        }

        // Expanded private key length
        XCTAssertThrowsError(try MLKEM768.PrivateKey(expandedRepresentation: Data(repeating: 0, count: 100))) { err in
            XCTAssertEqual(err as? SwiftPQCError, .invalidPrivateKeyLength(expected: 2400, actual: 100))
        }

        // Expanded private key with tampered H(ek) hash
        var tamperedDK = valid.expandedRepresentation
        tamperedDK[2336] ^= 0x80
        XCTAssertThrowsError(try MLKEM768.PrivateKey(expandedRepresentation: tamperedDK)) { err in
            XCTAssertEqual(err as? SwiftPQCError, .invalidPrivateKey)
        }

        // Invalid ciphertext length throws (distinct from corrupted 1088B ciphertext)
        XCTAssertThrowsError(try valid.decapsulate(Data(repeating: 0, count: 1087))) { err in
            XCTAssertEqual(err as? SwiftPQCError, .invalidCiphertextLength(expected: 1088, actual: 1087))
        }
    }

    // MARK: - ML-DSA-65 Input Validation, Context Bounds & Malleability

    func testMLDSA65RoundtripContextBoundsAndTampering() throws {
        let key = try MLDSA65.PrivateKey()
        let msg = Data("SwiftPQC boundary verification".utf8)

        // Empty context & default overload match
        let sigDefault = try key.signature(for: msg)
        XCTAssertEqual(sigDefault.count, MLDSA65.signatureByteCount)
        XCTAssertTrue(key.publicKey.isValidSignature(sigDefault, for: msg))
        XCTAssertTrue(key.publicKey.isValidSignature(sigDefault, for: msg, context: Data()))
        XCTAssertFalse(key.publicKey.isValidSignature(sigDefault, for: msg, context: Data([0x01])))

        // Maximum context length (255 bytes) succeeds
        let maxCtx = Data(repeating: 0xAB, count: 255)
        let sigMaxCtx = try key.signature(for: msg, context: maxCtx)
        XCTAssertTrue(key.publicKey.isValidSignature(sigMaxCtx, for: msg, context: maxCtx))
        XCTAssertFalse(key.publicKey.isValidSignature(sigMaxCtx, for: msg))

        // Over-limit context length (256 bytes) throws on sign and returns false on verify
        let tooLongCtx = Data(repeating: 0xAB, count: 256)
        XCTAssertThrowsError(try key.signature(for: msg, context: tooLongCtx)) { err in
            XCTAssertEqual(err as? SwiftPQCError, .invalidContextLength(maximum: 255, actual: 256))
        }
        XCTAssertFalse(key.publicKey.isValidSignature(sigMaxCtx, for: msg, context: tooLongCtx))

        // Hedged signing produces distinct signatures across calls
        let sigAgain = try key.signature(for: msg)
        XCTAssertNotEqual(sigDefault, sigAgain)
        XCTAssertTrue(key.publicKey.isValidSignature(sigAgain, for: msg))

        // Tampered message, tampered signature, truncated signature all return false without crashing
        XCTAssertFalse(key.publicKey.isValidSignature(sigDefault, for: Data("tampered".utf8)))
        var badSig = sigDefault
        badSig[100] ^= 0x01
        XCTAssertFalse(key.publicKey.isValidSignature(badSig, for: msg))
        XCTAssertFalse(key.publicKey.isValidSignature(Data(sigDefault.prefix(100)), for: msg))
    }

    func testMLDSA65RejectsMalformedKeysAndNonCanonicalHints() throws {
        let valid = try MLDSA65.PrivateKey()

        // Public key length
        XCTAssertThrowsError(try MLDSA65.PublicKey(rawRepresentation: Data(repeating: 0, count: 1951))) { err in
            XCTAssertEqual(err as? SwiftPQCError, .invalidPublicKeyLength(expected: 1952, actual: 1951))
        }

        // Seed length
        XCTAssertThrowsError(try MLDSA65.PrivateKey(seedRepresentation: Data(repeating: 0, count: 64))) { err in
            XCTAssertEqual(err as? SwiftPQCError, .invalidSeedLength(expected: 32, actual: 64))
        }

        // Seed with mismatched public key
        let other = try MLDSA65.PrivateKey()
        let seed = try XCTUnwrap(valid.seedRepresentation)
        XCTAssertThrowsError(try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: other.publicKey)) { err in
            XCTAssertEqual(err as? SwiftPQCError, .keyMismatch)
        }

        // Expanded private key tampering (tr byte flip and t0 byte flip)
        var tamperedTr = valid.expandedRepresentation
        tamperedTr[64] ^= 0x01
        XCTAssertThrowsError(try MLDSA65.PrivateKey(expandedRepresentation: tamperedTr)) { err in
            XCTAssertEqual(err as? SwiftPQCError, .invalidPrivateKey)
        }
        var tamperedT0 = valid.expandedRepresentation
        tamperedT0[4031] ^= 0x01
        XCTAssertThrowsError(try MLDSA65.PrivateKey(expandedRepresentation: tamperedT0)) { err in
            XCTAssertEqual(err as? SwiftPQCError, .invalidPrivateKey)
        }

        // Non-canonical hint encoding (duplicate/unsorted hint indices) must be rejected
        let d = Dilithium(.ML_DSA_65)
        var nonCanonicalHint = [UInt8](repeating: 0, count: d.omega + d.k)
        nonCanonicalHint[0] = 10
        nonCanonicalHint[1] = 10 // duplicate index -> violates strictly increasing order
        for i in 0 ..< d.k { nonCanonicalHint[d.omega + i] = 2 }
        XCTAssertNil(d.HintBitUnpack(nonCanonicalHint))
    }

    // MARK: - Redaction, Division-Free Compress, Constant-Time Helpers, Concurrency

    func testSensitiveTypesRedactDescriptions() throws {
        let kemKey = try MLKEM768.PrivateKey()
        let enc = try kemKey.publicKey.encapsulate()
        let dsaKey = try MLDSA65.PrivateKey()

        XCTAssertTrue(String(describing: kemKey).contains("<redacted>"))
        XCTAssertTrue(String(reflecting: kemKey).contains("<redacted>"))
        XCTAssertTrue(String(describing: enc.sharedSecret).contains("<redacted>"))
        XCTAssertTrue(String(reflecting: enc.sharedSecret).contains("<redacted>"))
        XCTAssertTrue(String(describing: dsaKey).contains("<redacted>"))
        XCTAssertTrue(String(reflecting: dsaKey).contains("<redacted>"))
    }

    func testDivisionFreeKyberCompressMatchesReferenceExhaustively() {
        for d in 1 ..< 12 {
            let mask = (1 << d) - 1
            for x in 0 ..< Kyber.Q {
                let (q, r) = (x << d).quotientAndRemainder(dividingBy: Kyber.Q)
                let expected = (r >= 1665 ? q + 1 : q) & mask
                let actual = Kyber.Compress(x, d)
                XCTAssertEqual(actual, expected, "Compress mismatch at d=\(d), x=\(x)")
            }
        }
    }

    func testConstantTimeHelpers() {
        let a: [UInt8] = [1, 2, 3, 4]
        let b: [UInt8] = [1, 2, 3, 4]
        let c: [UInt8] = [1, 2, 3, 5]

        XCTAssertEqual(ConstantTime.equalMask(a, b), 0xFF)
        XCTAssertEqual(ConstantTime.equalMask(a, c), 0x00)
        XCTAssertTrue(ConstantTime.equal(a, b))
        XCTAssertFalse(ConstantTime.equal(a, c))
        XCTAssertEqual(ConstantTime.select(mask: 0xFF, ifTrue: a, ifFalse: c), a)
        XCTAssertEqual(ConstantTime.select(mask: 0x00, ifTrue: a, ifFalse: c), c)

        var secret: [UInt8] = [0xAA, 0xBB, 0xCC, 0xDD]
        ConstantTime.wipe(&secret)
        XCTAssertEqual(secret, [0, 0, 0, 0])
    }

    func testConcurrentOperationsAreThreadSafe() async throws {
        let kemPriv = try MLKEM768.PrivateKey()
        let kemPub = kemPriv.publicKey
        let dsaPriv = try MLDSA65.PrivateKey()
        let dsaPub = dsaPriv.publicKey

        try await withThrowingTaskGroup(of: Void.self) { group in
            for i in 0 ..< 16 {
                group.addTask {
                    let enc = try kemPub.encapsulate()
                    let dec = try kemPriv.decapsulate(enc.encapsulated)
                    XCTAssertEqual(dec, enc.sharedSecret)

                    let msg = Data("concurrent-msg-\(i)".utf8)
                    let ctx = Data("ctx-\(i)".utf8)
                    let sig = try dsaPriv.signature(for: msg, context: ctx)
                    XCTAssertTrue(dsaPub.isValidSignature(sig, for: msg, context: ctx))
                }
            }
            try await group.waitForAll()
        }
    }
}
