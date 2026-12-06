// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

import Foundation
import XCTest
@testable import SwiftPQC

final class MLDSA65ACVPTests: XCTestCase {

    func testACVPKeyGen() throws {
        let doc = try TestHelpers.loadVectorJSON(named: "ml-dsa-65-keygen.json")
        let groups = try XCTUnwrap(doc["testGroups"] as? [[String: Any]])
        var count = 0

        for group in groups {
            XCTAssertEqual(group["parameterSet"] as? String, "ML-DSA-65")
            let tests = try XCTUnwrap(group["tests"] as? [[String: Any]])
            for tc in tests {
                let seed = TestHelpers.hexToData(try XCTUnwrap(tc["seed"] as? String))
                let expectedPK = TestHelpers.hexToData(try XCTUnwrap(tc["pk"] as? String))
                let expectedSK = TestHelpers.hexToData(try XCTUnwrap(tc["sk"] as? String))

                let privateKey = try MLDSA65.PrivateKey(seedRepresentation: seed)
                XCTAssertEqual(
                    privateKey.publicKey.rawRepresentation, expectedPK, "tcId \(tc["tcId"] ?? "?") pk mismatch")
                XCTAssertEqual(privateKey.expandedRepresentation, expectedSK, "tcId \(tc["tcId"] ?? "?") sk mismatch")
                XCTAssertEqual(privateKey.seedRepresentation, seed)

                // Expanded key validation and public key reconstruction
                let restored = try MLDSA65.PrivateKey(expandedRepresentation: expectedSK)
                XCTAssertEqual(restored.publicKey.rawRepresentation, expectedPK)
                XCTAssertNil(restored.seedRepresentation)

                count += 1
            }
        }
        XCTAssertEqual(count, 25)
    }

    func testACVPSigGen() throws {
        let doc = try TestHelpers.loadVectorJSON(named: "ml-dsa-65-siggen.json")
        let groups = try XCTUnwrap(doc["testGroups"] as? [[String: Any]])
        var externalCount = 0
        var internalCount = 0

        for group in groups {
            XCTAssertEqual(group["parameterSet"] as? String, "ML-DSA-65")
            let iface = try XCTUnwrap(group["signatureInterface"] as? String)
            let deterministic = try XCTUnwrap(group["deterministic"] as? Bool)
            let tests = try XCTUnwrap(group["tests"] as? [[String: Any]])

            for tc in tests {
                let sk = TestHelpers.hexToData(try XCTUnwrap(tc["sk"] as? String))
                let message = TestHelpers.hexToBytes(try XCTUnwrap(tc["message"] as? String))
                let expectedSig = TestHelpers.hexToData(try XCTUnwrap(tc["signature"] as? String))
                let rnd: [UInt8]
                if deterministic {
                    rnd = [UInt8](repeating: 0, count: 32)
                } else {
                    rnd = TestHelpers.hexToBytes(try XCTUnwrap(tc["rnd"] as? String))
                }

                let privateKey = try MLDSA65.PrivateKey(expandedRepresentation: sk)
                let signature: Data
                if iface == "external" {
                    let context = TestHelpers.hexToBytes(try XCTUnwrap(tc["context"] as? String))
                    signature = try privateKey.signatureExternal(for: message, context: context, rnd: rnd)
                    XCTAssertTrue(
                        privateKey.publicKey.isValidSignature(signature, for: Data(message), context: Data(context)),
                        "ACVP generated external signature failed self-verification (tcId \(tc["tcId"] ?? "?"))"
                    )
                    externalCount += 1
                } else {
                    signature = try privateKey.signatureInternal(for: message, rnd: rnd)
                    internalCount += 1
                }
                XCTAssertEqual(signature, expectedSig, "SigGen tcId \(tc["tcId"] ?? "?") mismatch")
            }
        }

        XCTAssertEqual(externalCount, 30)
        XCTAssertEqual(internalCount, 30)
    }

    func testACVPSigVer() throws {
        let doc = try TestHelpers.loadVectorJSON(named: "ml-dsa-65-sigver.json")
        let groups = try XCTUnwrap(doc["testGroups"] as? [[String: Any]])
        var externalCount = 0
        var internalCount = 0

        for group in groups {
            XCTAssertEqual(group["parameterSet"] as? String, "ML-DSA-65")
            let iface = try XCTUnwrap(group["signatureInterface"] as? String)
            let tests = try XCTUnwrap(group["tests"] as? [[String: Any]])

            for tc in tests {
                let pkData = TestHelpers.hexToData(try XCTUnwrap(tc["pk"] as? String))
                let message = TestHelpers.hexToBytes(try XCTUnwrap(tc["message"] as? String))
                let signature = TestHelpers.hexToBytes(try XCTUnwrap(tc["signature"] as? String))
                let expectedPass = try XCTUnwrap(tc["testPassed"] as? Bool)

                let valid: Bool
                if let publicKey = try? MLDSA65.PublicKey(rawRepresentation: pkData) {
                    if iface == "external" {
                        let context = TestHelpers.hexToData(try XCTUnwrap(tc["context"] as? String))
                        valid = publicKey.isValidSignature(Data(signature), for: Data(message), context: context)
                        externalCount += 1
                    } else {
                        valid = publicKey.isValidInternalSignature(signature, for: message)
                        internalCount += 1
                    }
                } else {
                    valid = false
                    if iface == "external" { externalCount += 1 } else { internalCount += 1 }
                }
                XCTAssertEqual(valid, expectedPass, "SigVer tcId \(tc["tcId"] ?? "?") mismatch")
            }
        }

        XCTAssertEqual(externalCount, 15)
        XCTAssertEqual(internalCount, 15)
    }
}
