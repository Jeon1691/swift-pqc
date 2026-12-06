// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

import Foundation
import XCTest
@testable import SwiftPQC

final class MLKEM768ACVPTests: XCTestCase {

    func testACVPKeyGen() throws {
        let doc = try TestHelpers.loadVectorJSON(named: "ml-kem-768-keygen.json")
        let groups = try XCTUnwrap(doc["testGroups"] as? [[String: Any]])
        var count = 0

        for group in groups {
            XCTAssertEqual(group["parameterSet"] as? String, "ML-KEM-768")
            let tests = try XCTUnwrap(group["tests"] as? [[String: Any]])
            for tc in tests {
                let d = TestHelpers.hexToBytes(try XCTUnwrap(tc["d"] as? String))
                let z = TestHelpers.hexToBytes(try XCTUnwrap(tc["z"] as? String))
                let expectedEK = TestHelpers.hexToData(try XCTUnwrap(tc["ek"] as? String))
                let expectedDK = TestHelpers.hexToData(try XCTUnwrap(tc["dk"] as? String))

                let privateKey = try MLKEM768.PrivateKey(seedRepresentation: Data(d + z))
                XCTAssertEqual(
                    privateKey.publicKey.rawRepresentation, expectedEK, "tcId \(tc["tcId"] ?? "?") ek mismatch")
                XCTAssertEqual(privateKey.expandedRepresentation, expectedDK, "tcId \(tc["tcId"] ?? "?") dk mismatch")
                XCTAssertEqual(privateKey.seedRepresentation, Data(d + z))

                // Expanded roundtrip yields identical public key and omits seed
                let restored = try MLKEM768.PrivateKey(expandedRepresentation: expectedDK)
                XCTAssertEqual(restored.publicKey.rawRepresentation, expectedEK)
                XCTAssertNil(restored.seedRepresentation)

                count += 1
            }
        }
        XCTAssertEqual(count, 25)
    }

    func testACVPEncapDecapAndKeyChecks() throws {
        let doc = try TestHelpers.loadVectorJSON(named: "ml-kem-768-encapdecap.json")
        let groups = try XCTUnwrap(doc["testGroups"] as? [[String: Any]])

        var encapsCount = 0
        var decapsCount = 0
        var ekCheckCount = 0
        var dkCheckCount = 0

        for group in groups {
            XCTAssertEqual(group["parameterSet"] as? String, "ML-KEM-768")
            let fn = try XCTUnwrap(group["function"] as? String)
            let tests = try XCTUnwrap(group["tests"] as? [[String: Any]])

            switch fn {
            case "encapsulation":
                for tc in tests {
                    let ek = TestHelpers.hexToData(try XCTUnwrap(tc["ek"] as? String))
                    let m = TestHelpers.hexToBytes(try XCTUnwrap(tc["m"] as? String))
                    let expectedC = TestHelpers.hexToData(try XCTUnwrap(tc["c"] as? String))
                    let expectedK = TestHelpers.hexToData(try XCTUnwrap(tc["k"] as? String))

                    let publicKey = try MLKEM768.PublicKey(rawRepresentation: ek)
                    let result = try publicKey.encapsulateDeterministic(message: m)
                    XCTAssertEqual(result.encapsulated, expectedC, "encapsulation tcId \(tc["tcId"] ?? "?") c mismatch")
                    XCTAssertEqual(
                        result.sharedSecret.rawRepresentation, expectedK,
                        "encapsulation tcId \(tc["tcId"] ?? "?") k mismatch")
                    encapsCount += 1
                }

            case "decapsulation":
                for tc in tests {
                    let dk = TestHelpers.hexToData(try XCTUnwrap(tc["dk"] as? String))
                    let c = TestHelpers.hexToData(try XCTUnwrap(tc["c"] as? String))
                    let expectedK = TestHelpers.hexToData(try XCTUnwrap(tc["k"] as? String))

                    let privateKey = try MLKEM768.PrivateKey(expandedRepresentation: dk)
                    let sharedSecret = try privateKey.decapsulate(c)
                    XCTAssertEqual(
                        sharedSecret.rawRepresentation, expectedK, "decapsulation tcId \(tc["tcId"] ?? "?") k mismatch")
                    decapsCount += 1
                }

            case "encapsulationKeyCheck":
                for tc in tests {
                    let ek = TestHelpers.hexToData(try XCTUnwrap(tc["ek"] as? String))
                    let expectedPass = try XCTUnwrap(tc["testPassed"] as? Bool)

                    let parsed = (try? MLKEM768.PublicKey(rawRepresentation: ek)) != nil
                    XCTAssertEqual(parsed, expectedPass, "encapsulationKeyCheck tcId \(tc["tcId"] ?? "?") mismatch")
                    ekCheckCount += 1
                }

            case "decapsulationKeyCheck":
                for tc in tests {
                    let dk = TestHelpers.hexToData(try XCTUnwrap(tc["dk"] as? String))
                    let expectedPass = try XCTUnwrap(tc["testPassed"] as? Bool)

                    let parsed = (try? MLKEM768.PrivateKey(expandedRepresentation: dk)) != nil
                    XCTAssertEqual(parsed, expectedPass, "decapsulationKeyCheck tcId \(tc["tcId"] ?? "?") mismatch")
                    dkCheckCount += 1
                }

            default:
                XCTFail("Unexpected ACVP ML-KEM function: \(fn)")
            }
        }

        XCTAssertEqual(encapsCount, 25)
        XCTAssertEqual(decapsCount, 10)
        XCTAssertEqual(ekCheckCount, 10)
        XCTAssertEqual(dkCheckCount, 10)
    }
}
