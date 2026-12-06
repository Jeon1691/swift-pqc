// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

import Foundation
import XCTest
import SwiftPQC

#if canImport(CryptoKit)
import CryptoKit

final class CryptoKitInteropTests: XCTestCase {

    /// CI sets `SWIFTPQC_REQUIRE_CRYPTOKIT_INTEROP=1` on a macOS 26 runner so an unavailable
    /// CryptoKit PQC runtime fails instead of silently skipping.
    private func skipUnlessInteropRequired(_ reason: String) throws {
        if ProcessInfo.processInfo.environment["SWIFTPQC_REQUIRE_CRYPTOKIT_INTEROP"] == "1" {
            XCTFail(reason)
        } else {
            throw XCTSkip(reason)
        }
    }

    func testMLKEM768BidirectionalInteropWithAppleCryptoKit() throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            try skipUnlessInteropRequired("Apple CryptoKit MLKEM768 requires macOS 26 / iOS 26 or newer")
            return
        }

        // 1. Seed parity: CryptoKit -> SwiftPQC
        let ckPrivate = try CryptoKit.MLKEM768.PrivateKey()
        let seed = ckPrivate.seedRepresentation
        let spqcPrivate = try SwiftPQC.MLKEM768.PrivateKey(seedRepresentation: seed)
        XCTAssertEqual(spqcPrivate.publicKey.rawRepresentation, ckPrivate.publicKey.rawRepresentation)

        // 2. SwiftPQC encapsulate -> CryptoKit decapsulate
        let spqcPubFromCK = try SwiftPQC.MLKEM768.PublicKey(rawRepresentation: ckPrivate.publicKey.rawRepresentation)
        let spqcEnc = try spqcPubFromCK.encapsulate()
        let ckSecret = try ckPrivate.decapsulate(spqcEnc.encapsulated)
        let ckSecretData = ckSecret.withUnsafeBytes { Data($0) }
        XCTAssertEqual(spqcEnc.sharedSecret.rawRepresentation, ckSecretData)

        // 3. CryptoKit encapsulate -> SwiftPQC decapsulate
        let ckPubFromSPQC = try CryptoKit.MLKEM768.PublicKey(rawRepresentation: spqcPrivate.publicKey.rawRepresentation)
        let ckEnc = try ckPubFromSPQC.encapsulate()
        let spqcSecret = try spqcPrivate.decapsulate(ckEnc.encapsulated)
        let ckEncSecretData = ckEnc.sharedSecret.withUnsafeBytes { Data($0) }
        XCTAssertEqual(spqcSecret.rawRepresentation, ckEncSecretData)

        // 4. Implicit rejection parity on corrupted ciphertext
        var corrupted = ckEnc.encapsulated
        corrupted[0] ^= 0xFF
        let spqcRej = try spqcPrivate.decapsulate(corrupted)
        let ckRej = try ckPrivate.decapsulate(corrupted)
        XCTAssertEqual(spqcRej.rawRepresentation, ckRej.withUnsafeBytes { Data($0) })
    }

    func testMLDSA65BidirectionalInteropWithAppleCryptoKit() throws {
        guard #available(macOS 26.0, iOS 26.0, *) else {
            try skipUnlessInteropRequired("Apple CryptoKit MLDSA65 requires macOS 26 / iOS 26 or newer")
            return
        }

        // 1. Seed parity: CryptoKit -> SwiftPQC
        let ckPrivate = try CryptoKit.MLDSA65.PrivateKey()
        let seed = ckPrivate.seedRepresentation
        let spqcPrivate = try SwiftPQC.MLDSA65.PrivateKey(seedRepresentation: seed)
        XCTAssertEqual(spqcPrivate.publicKey.rawRepresentation, ckPrivate.publicKey.rawRepresentation)

        let message = Data("Apple CryptoKit <-> SwiftPQC ML-DSA-65 interop".utf8)
        let context = Data("swiftpqc.interop.v0.1".utf8)

        // 2. CryptoKit sign -> SwiftPQC verify (empty & non-empty context)
        let ckSigEmpty = try ckPrivate.signature(for: message)
        XCTAssertTrue(spqcPrivate.publicKey.isValidSignature(ckSigEmpty, for: message))

        let ckSigCtx = try ckPrivate.signature(for: message, context: context)
        XCTAssertTrue(spqcPrivate.publicKey.isValidSignature(ckSigCtx, for: message, context: context))
        XCTAssertFalse(spqcPrivate.publicKey.isValidSignature(ckSigCtx, for: message))

        // 3. SwiftPQC sign -> CryptoKit verify (empty & non-empty context)
        let spqcSigEmpty = try spqcPrivate.signature(for: message)
        XCTAssertTrue(ckPrivate.publicKey.isValidSignature(spqcSigEmpty, for: message))

        let spqcSigCtx = try spqcPrivate.signature(for: message, context: context)
        XCTAssertTrue(ckPrivate.publicKey.isValidSignature(spqcSigCtx, for: message, context: context))
        XCTAssertFalse(ckPrivate.publicKey.isValidSignature(spqcSigCtx, for: message))
    }
}
#endif
