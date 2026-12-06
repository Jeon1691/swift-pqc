// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

import Foundation
import XCTest
import SwiftPQC

final class PerformanceBenchmarkTests: XCTestCase {

    func testBaselineOperationTimings() throws {
        let kemKey = try MLKEM768.PrivateKey()
        let kemEnc = try kemKey.publicKey.encapsulate()
        let dsaKey = try MLDSA65.PrivateKey()
        let message = Data("SwiftPQC performance benchmark payload".utf8)
        let dsaSig = try dsaKey.signature(for: message)

        func measureMs(_ label: String, iterations: Int, _ body: () throws -> Void) rethrows {
            let start = Date()
            for _ in 0..<iterations {
                try body()
            }
            let elapsedMs = Date().timeIntervalSince(start) * 1000.0 / Double(iterations)
            let padded = label.padding(toLength: 24, withPad: " ", startingAt: 0)
            let formatted = String(format: "%.2f", elapsedMs)
            print("[SwiftPQC Benchmark] \(padded): \(formatted) ms/op (\(iterations) iters)")
        }

        try measureMs("ML-KEM-768 keyGen", iterations: 5) { _ = try MLKEM768.PrivateKey() }
        try measureMs("ML-KEM-768 encapsulate", iterations: 5) { _ = try kemKey.publicKey.encapsulate() }
        try measureMs("ML-KEM-768 decapsulate", iterations: 5) { _ = try kemKey.decapsulate(kemEnc.encapsulated) }
        try measureMs("ML-DSA-65 keyGen", iterations: 3) { _ = try MLDSA65.PrivateKey() }
        try measureMs("ML-DSA-65 sign", iterations: 3) { _ = try dsaKey.signature(for: message) }
        measureMs("ML-DSA-65 verify", iterations: 5) {
            XCTAssertTrue(dsaKey.publicKey.isValidSignature(dsaSig, for: message))
        }
    }
}
