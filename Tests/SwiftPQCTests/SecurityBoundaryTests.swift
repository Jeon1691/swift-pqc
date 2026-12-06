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
        nonCanonicalHint[1] = 10  // duplicate index -> violates strictly increasing order
        for i in 0..<d.k { nonCanonicalHint[d.omega + i] = 2 }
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
        for d in 1..<12 {
            let mask = (1 << d) - 1
            for x in 0..<Kyber.Q {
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

    // MARK: - Zeroization of Secret Intermediates

    func testSecureZeroClearsUnalignedTails() {
        // Cover lengths below, at, and between multiples of the 8-byte word store, and
        // offsets that make the bulk stores unaligned; bytes outside the range must survive.
        let guardByte: UInt8 = 0xA5
        let guardCount = 3
        for length in 0...19 {
            for offset in 0..<guardCount {
                var buffer = [UInt8](repeating: guardByte, count: length + 2 * guardCount)
                buffer.withUnsafeMutableBytes { raw in
                    ConstantTime.secureZero(raw.baseAddress! + offset, byteCount: length)
                }
                XCTAssertTrue(buffer[offset..<offset + length].allSatisfy { $0 == 0 })
                XCTAssertTrue(buffer[..<offset].allSatisfy { $0 == guardByte })
                XCTAssertTrue(buffer[(offset + length)...].allSatisfy { $0 == guardByte })
            }
        }
    }

    func testSecureZeroIgnoresNonPositiveByteCounts() {
        let guardByte: UInt8 = 0xA5
        var buffer = [UInt8](repeating: guardByte, count: 16)
        for byteCount in [0, -1, -8, Int.min] {
            buffer.withUnsafeMutableBytes { raw in
                ConstantTime.secureZero(raw.baseAddress!, byteCount: byteCount)
            }
            XCTAssertTrue(buffer.allSatisfy { $0 == guardByte }, "byteCount \(byteCount)")
        }
    }

    func testWipeHelpersZeroTheirTargets() {
        var ints: [Int] = [1, -2, Int.max, Int.min]
        ConstantTime.wipe(&ints)
        XCTAssertEqual(ints, [0, 0, 0, 0])

        var limbs: [UInt64] = [1, 0xDEAD_BEEF, UInt64.max]
        ConstantTime.wipe(&limbs)
        XCTAssertEqual(limbs, [0, 0, 0])

        var empty: [Int] = []
        ConstantTime.wipe(&empty)
        XCTAssertEqual(empty, [])

        let coefficientCount = 256
        let kyberCoefficients = (0..<coefficientCount).map { ($0 * 13 + 1) % Kyber.Q }
        var kyberPolynomial = KyberPolynomial(kyberCoefficients)
        kyberPolynomial.wipe()
        XCTAssertEqual(kyberPolynomial, KyberPolynomial())

        let kyberRank = 3
        var kyberVector = KyberVector(kyberRank)
        for i in 0..<kyberRank {
            kyberVector[i] = KyberPolynomial(kyberCoefficients.map { ($0 + i + 1) % Kyber.Q })
        }
        kyberVector.wipe()
        XCTAssertEqual(kyberVector, KyberVector(kyberRank))

        let dilithiumCoefficients = (0..<coefficientCount).map { $0 - coefficientCount / 2 }
        var dilithiumPolynomial = DilithiumPolynomial(dilithiumCoefficients)
        dilithiumPolynomial.wipe()
        XCTAssertEqual(dilithiumPolynomial, DilithiumPolynomial())

        let dilithiumLength = 5
        var dilithiumVector = DilithiumVector(dilithiumLength)
        for i in 0..<dilithiumLength {
            dilithiumVector[i] = DilithiumPolynomial(dilithiumCoefficients.map { $0 * (i + 1) })
        }
        dilithiumVector.wipe()
        XCTAssertEqual(dilithiumVector, DilithiumVector(dilithiumLength))
    }

    func testWipePreservesCopyOnWriteValueSemantics() {
        // Wiping a value whose storage is shared must zero only the wiped value, never another
        // holder's copy (which is why wipes are placed where the buffer is uniquely owned).
        var original: [Int] = [7, 8, 9]
        let sharedCopy = original
        ConstantTime.wipe(&original)
        XCTAssertEqual(original, [0, 0, 0])
        XCTAssertEqual(sharedCopy, [7, 8, 9])

        var polynomial = DilithiumPolynomial((0..<256).map { $0 })
        let polynomialCopy = polynomial
        polynomial.wipe()
        XCTAssertEqual(polynomial, DilithiumPolynomial())
        XCTAssertEqual(polynomialCopy.coef[255], 255)
    }

    func testSHA3ResetAndDigestClearKeccakState() throws {
        // More than one SHA3-256 rate block (136 bytes) so the permutation runs and fills the lanes.
        let input = [UInt8](repeating: 0xA5, count: 300)

        let sha3 = MessageDigest(.SHA3_256)
        let keccak = try XCTUnwrap(sha3.impl as? SHA3)
        sha3.update(input)
        XCTAssertTrue(keccak.lanes.contains { $0 != 0 })
        XCTAssertTrue(sha3.S.contains { $0 != 0 })

        sha3.reset()
        XCTAssertTrue(keccak.lanes.allSatisfy { $0 == 0 })
        XCTAssertTrue(keccak.state.allSatisfy { $0 == 0 })
        XCTAssertTrue(sha3.S.allSatisfy { $0 == 0 })
        XCTAssertTrue(sha3.buffer.allSatisfy { $0 == 0 })
        XCTAssertEqual(keccak.lanes.count, 25)
        XCTAssertEqual(keccak.state.count, 200)

        sha3.update(input)
        _ = sha3.digest()
        XCTAssertTrue(keccak.lanes.allSatisfy { $0 == 0 })
        XCTAssertTrue(sha3.S.allSatisfy { $0 == 0 })
    }

    func testSHAKEDigestClearsKeccakStateAndXOFRefillsInPlace() throws {
        let input = [UInt8](repeating: 0x5A, count: 300)

        let shake = SHAKE(.SHAKE256)
        let keccak = try XCTUnwrap(shake.shake.sha3.impl as? SHA3)
        shake.update(input)
        XCTAssertTrue(keccak.lanes.contains { $0 != 0 })
        let output = shake.digest(500)
        XCTAssertEqual(output.count, 500)
        // Known answer: SHA3-256(SHAKE256(0x5A * 300, 500 bytes)), from Python's hashlib.
        XCTAssertEqual(
            Kyber.H(output).map { String(format: "%02x", $0) }.joined(),
            "c5eab896cb01b06585a2073851f460ca7b0ee2e764119a1bf38e80c57b05ac10"
        )
        XCTAssertTrue(keccak.lanes.allSatisfy { $0 == 0 })
        XCTAssertTrue(shake.shake.sha3.S.allSatisfy { $0 == 0 })

        // XOF output must be identical whether read in one call or across several block refills.
        let seed = [UInt8](repeating: 0x3C, count: 34)
        let oneShot = XOF(.XOF128, seed).read(1_000)
        let chunked = XOF(.XOF128, seed)
        var pieces: [UInt8] = []
        for size in [1, 167, 168, 300, 364] {
            pieces += chunked.read(size)
        }
        XCTAssertEqual(pieces, oneShot)
        // Known answer: SHA3-256(SHAKE128(0x3C * 34, 1000 bytes)), from Python's hashlib.
        XCTAssertEqual(
            Kyber.H(oneShot).map { String(format: "%02x", $0) }.joined(),
            "c80aec886e19cca945def5fad4a80ac3eb82629da5a1b11c8a6c3af23cda56a7"
        )
    }

    func testConcurrentOperationsAreThreadSafe() async throws {
        let kemPriv = try MLKEM768.PrivateKey()
        let kemPub = kemPriv.publicKey
        let dsaPriv = try MLDSA65.PrivateKey()
        let dsaPub = dsaPriv.publicKey

        try await withThrowingTaskGroup(of: Void.self) { group in
            for i in 0..<16 {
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
