// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

import Foundation
import XCTest
import SwiftPQC

#if os(macOS) || os(Linux)
final class OpenSSLInteropTests: XCTestCase {

    // Standard DER SubjectPublicKeyInfo (SPKI) 22-byte prefixes for OID 2.16.840.1.101.3.4.{4.2, 3.18}
    private static let mlKem768SPKIPrefix = TestHelpers.hexToData("308204b2300b0609608648016503040402038204a100")
    private static let mlDsa65SPKIPrefix = TestHelpers.hexToData("308207b2300b0609608648016503040312038207a100")

    /// CI sets `SWIFTPQC_REQUIRE_INTEROP=1` so a missing OpenSSL 3.5+ fails instead of silently skipping.
    private func skipUnlessInteropRequired(_ reason: String) throws {
        if ProcessInfo.processInfo.environment["SWIFTPQC_REQUIRE_INTEROP"] == "1" {
            XCTFail(reason)
        } else {
            throw XCTSkip(reason)
        }
    }

    private func openSSLCandidatePaths() -> [String] {
        let env = ProcessInfo.processInfo.environment
        var candidates: [String] = []
        if let explicit = env["SWIFTPQC_OPENSSL_BIN"], !explicit.isEmpty {
            candidates.append(explicit)
        }
        if let brewPrefix = env["HOMEBREW_PREFIX"], !brewPrefix.isEmpty {
            candidates.append(
                URL(fileURLWithPath: brewPrefix)
                    .appendingPathComponent("bin")
                    .appendingPathComponent("openssl")
                    .path
            )
        }
        let pathDirs = (env["PATH"] ?? "").split(separator: ":")
        for dir in pathDirs where !dir.isEmpty {
            candidates.append(
                URL(fileURLWithPath: String(dir))
                    .appendingPathComponent("openssl")
                    .path
            )
        }
        return candidates
    }

    private func isOpenSSL35OrNewer(at path: String) -> Bool {
        guard FileManager.default.isExecutableFile(atPath: path),
            let (status, output) = try? runProcess(path, args: ["version"]),
            status == 0
        else {
            return false
        }
        // Match "OpenSSL X.Y.Z ..." where (X, Y) >= (3, 5)
        let parts = output.split(separator: " ")
        guard parts.count >= 2 else { return false }
        let ver = parts[1].split(separator: ".").compactMap { Int($0.prefix(while: \.isNumber)) }
        guard ver.count >= 2 else { return false }
        return ver[0] > 3 || (ver[0] == 3 && ver[1] >= 5)
    }

    private func findOpenSSL35OrNewer() -> String? {
        var seen = Set<String>()
        for path in openSSLCandidatePaths() where seen.insert(path).inserted {
            if isOpenSSL35OrNewer(at: path) {
                return path
            }
        }
        return nil
    }

    private func runProcess(_ executable: String, args: [String]) throws -> (Int32, String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = args
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        process.waitUntilExit()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        let text = String(data: data, encoding: .utf8) ?? ""
        return (process.terminationStatus, text)
    }

    func testMLKEM768BidirectionalInteropWithOpenSSL() throws {
        guard let openssl = findOpenSSL35OrNewer() else {
            try skipUnlessInteropRequired("OpenSSL 3.5+ not installed; skipping OpenSSL interop test")
            return
        }

        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent(
            "swiftpqc-openssl-kem-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        // Direction 1: OpenSSL keygen -> SwiftPQC encapsulate -> OpenSSL decapsulate
        let osslPriv = tmpDir.appendingPathComponent("kem.pem").path
        let osslPubDer = tmpDir.appendingPathComponent("kem_pub.der").path
        let ctFromSwift = tmpDir.appendingPathComponent("ct_swift.bin").path
        let ssFromOssl = tmpDir.appendingPathComponent("ss_ossl.bin").path

        XCTAssertEqual(try runProcess(openssl, args: ["genpkey", "-algorithm", "ML-KEM-768", "-out", osslPriv]).0, 0)
        XCTAssertEqual(
            try runProcess(openssl, args: ["pkey", "-in", osslPriv, "-pubout", "-outform", "DER", "-out", osslPubDer])
                .0, 0)

        let pubDerData = try Data(contentsOf: URL(fileURLWithPath: osslPubDer))
        XCTAssertEqual(pubDerData.prefix(Self.mlKem768SPKIPrefix.count), Self.mlKem768SPKIPrefix)
        let rawEK = Data(pubDerData.dropFirst(Self.mlKem768SPKIPrefix.count))
        let swiftPub = try MLKEM768.PublicKey(rawRepresentation: rawEK)
        let encResult = try swiftPub.encapsulate()
        try encResult.encapsulated.write(to: URL(fileURLWithPath: ctFromSwift))

        XCTAssertEqual(
            try runProcess(
                openssl, args: ["pkeyutl", "-decap", "-inkey", osslPriv, "-in", ctFromSwift, "-out", ssFromOssl]
            ).0, 0)
        let osslSS = try Data(contentsOf: URL(fileURLWithPath: ssFromOssl))
        XCTAssertEqual(encResult.sharedSecret.rawRepresentation, osslSS)

        // Direction 2: SwiftPQC keygen -> OpenSSL encapsulate -> SwiftPQC decapsulate
        let swiftPriv = try MLKEM768.PrivateKey()
        let swiftPubDer = tmpDir.appendingPathComponent("swift_kem_pub.der").path
        let ctFromOssl = tmpDir.appendingPathComponent("ct_ossl.bin").path
        let ssExpected = tmpDir.appendingPathComponent("ss_expected.bin").path
        try (Self.mlKem768SPKIPrefix + swiftPriv.publicKey.rawRepresentation).write(
            to: URL(fileURLWithPath: swiftPubDer))

        XCTAssertEqual(
            try runProcess(
                openssl,
                args: [
                    "pkeyutl", "-encap", "-pubin", "-inkey", swiftPubDer, "-keyform", "DER", "-out", ctFromOssl,
                    "-secret", ssExpected,
                ]
            ).0,
            0
        )
        let decSS = try swiftPriv.decapsulate(try Data(contentsOf: URL(fileURLWithPath: ctFromOssl)))
        XCTAssertEqual(decSS.rawRepresentation, try Data(contentsOf: URL(fileURLWithPath: ssExpected)))
    }

    func testMLDSA65BidirectionalInteropWithOpenSSL() throws {
        guard let openssl = findOpenSSL35OrNewer() else {
            try skipUnlessInteropRequired("OpenSSL 3.5+ not installed; skipping OpenSSL interop test")
            return
        }

        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent(
            "swiftpqc-openssl-dsa-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let msgData = Data("OpenSSL 3.5+ <-> SwiftPQC ML-DSA-65 interop message".utf8)
        let ctxString = "swiftpqc-openssl-ctx"
        let ctxData = Data(ctxString.utf8)
        let msgPath = tmpDir.appendingPathComponent("msg.bin").path
        try msgData.write(to: URL(fileURLWithPath: msgPath))

        // Direction 1: OpenSSL keygen & sign (with context) -> SwiftPQC verify
        let osslPriv = tmpDir.appendingPathComponent("dsa.pem").path
        let osslPubDer = tmpDir.appendingPathComponent("dsa_pub.der").path
        let osslSigPath = tmpDir.appendingPathComponent("ossl.sig").path

        XCTAssertEqual(try runProcess(openssl, args: ["genpkey", "-algorithm", "ML-DSA-65", "-out", osslPriv]).0, 0)
        XCTAssertEqual(
            try runProcess(openssl, args: ["pkey", "-in", osslPriv, "-pubout", "-outform", "DER", "-out", osslPubDer])
                .0, 0)
        XCTAssertEqual(
            try runProcess(
                openssl,
                args: [
                    "pkeyutl", "-sign", "-inkey", osslPriv, "-in", msgPath, "-out", osslSigPath, "-rawin", "-pkeyopt",
                    "context-string:\(ctxString)",
                ]
            ).0,
            0
        )

        let pubDerData = try Data(contentsOf: URL(fileURLWithPath: osslPubDer))
        XCTAssertEqual(pubDerData.prefix(Self.mlDsa65SPKIPrefix.count), Self.mlDsa65SPKIPrefix)
        let swiftPubFromOssl = try MLDSA65.PublicKey(
            rawRepresentation: Data(pubDerData.dropFirst(Self.mlDsa65SPKIPrefix.count)))
        let osslSig = try Data(contentsOf: URL(fileURLWithPath: osslSigPath))
        XCTAssertTrue(swiftPubFromOssl.isValidSignature(osslSig, for: msgData, context: ctxData))
        XCTAssertFalse(swiftPubFromOssl.isValidSignature(osslSig, for: msgData))

        // Direction 2: SwiftPQC keygen & sign (with context) -> OpenSSL verify
        let swiftPriv = try MLDSA65.PrivateKey()
        let swiftSig = try swiftPriv.signature(for: msgData, context: ctxData)
        let swiftPubDer = tmpDir.appendingPathComponent("swift_dsa_pub.der").path
        let swiftSigPath = tmpDir.appendingPathComponent("swift.sig").path
        try (Self.mlDsa65SPKIPrefix + swiftPriv.publicKey.rawRepresentation).write(
            to: URL(fileURLWithPath: swiftPubDer))
        try swiftSig.write(to: URL(fileURLWithPath: swiftSigPath))

        let verifyResult = try runProcess(
            openssl,
            args: [
                "pkeyutl", "-verify", "-pubin", "-inkey", swiftPubDer, "-keyform", "DER", "-in", msgPath, "-sigfile",
                swiftSigPath, "-rawin", "-pkeyopt", "context-string:\(ctxString)",
            ]
        )
        XCTAssertEqual(verifyResult.0, 0, "OpenSSL verify failed: \(verifyResult.1)")
    }
}
#endif
