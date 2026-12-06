// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

import Foundation
import SwiftPQC

@main
struct SwiftPQCConsumer {
    static func main() throws {
        // 1. ML-KEM-768 key encapsulation
        let recipientPrivateKey = try MLKEM768.PrivateKey()
        let recipientPublicKey = try MLKEM768.PublicKey(
            rawRepresentation: recipientPrivateKey.publicKey.rawRepresentation
        )
        let encapsulation = try recipientPublicKey.encapsulate()
        let decapsulatedSecret = try recipientPrivateKey.decapsulate(encapsulation.encapsulated)
        precondition(encapsulation.sharedSecret == decapsulatedSecret, "ML-KEM-768 shared secret mismatch")

        // 2. ML-DSA-65 pure digital signature with optional context string
        let signingKey = try MLDSA65.PrivateKey()
        let verifyingKey = try MLDSA65.PublicKey(
            rawRepresentation: signingKey.publicKey.rawRepresentation
        )
        let message = Data("Synthetic SwiftPQC consumer smoke test".utf8)
        let context = Data("swiftpqc.consumer.example".utf8)
        let signature = try signingKey.signature(for: message, context: context)
        precondition(
            verifyingKey.isValidSignature(signature, for: message, context: context),
            "ML-DSA-65 signature verification failed"
        )

        print("SwiftPQCConsumer: ML-KEM-768 and ML-DSA-65 verified successfully.")
    }
}
