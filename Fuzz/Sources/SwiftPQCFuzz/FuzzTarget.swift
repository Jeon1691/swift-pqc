// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

import Foundation
import SwiftPQC

// Fixed synthetic keys derived from deterministic all-zero/pattern seeds for fast fuzzing
// of decapsulation and signature verification without regenerating keys on every iteration.
private let fixedKEMKey: MLKEM768.PrivateKey = {
    let seed = Data(repeating: 0x42, count: MLKEM768.seedByteCount)
    do {
        return try MLKEM768.PrivateKey(seedRepresentation: seed)
    } catch {
        preconditionFailure("Failed to derive synthetic ML-KEM-768 fuzz key: \(error)")
    }
}()

private let fixedDSAKey: MLDSA65.PrivateKey = {
    let seed = Data(repeating: 0x24, count: MLDSA65.seedByteCount)
    do {
        return try MLDSA65.PrivateKey(seedRepresentation: seed)
    } catch {
        preconditionFailure("Failed to derive synthetic ML-DSA-65 fuzz key: \(error)")
    }
}()

// Low nibble of the first input byte selects the entry point under test.
private let selectorMask: UInt8 = 0x0F

@_cdecl("LLVMFuzzerTestOneInput")
public func fuzzOneInput(_ start: UnsafePointer<UInt8>, _ count: Int) -> CInt {
    guard count > 0 else {
        return 0
    }
    let buffer = UnsafeBufferPointer(start: start, count: count)
    let selector = buffer[0] & selectorMask
    let payload = Data(buffer.dropFirst())

    switch selector {
    case 0:
        if let pub = try? MLKEM768.PublicKey(rawRepresentation: payload) {
            _ = try? pub.encapsulate()
        }
    case 1:
        _ = try? MLKEM768.PrivateKey(seedRepresentation: payload)
    case 2:
        _ = try? MLKEM768.PrivateKey(expandedRepresentation: payload)
    case 3:
        _ = try? fixedKEMKey.decapsulate(payload)
    case 4:
        _ = try? MLDSA65.PublicKey(rawRepresentation: payload)
    case 5:
        _ = try? MLDSA65.PrivateKey(seedRepresentation: payload)
    case 6:
        _ = try? MLDSA65.PrivateKey(expandedRepresentation: payload)
    case 8:
        // Decapsulation with a private key parsed from the input, then a ciphertext from the rest.
        let keyLen = min(payload.count, MLKEM768.expandedPrivateKeyByteCount)
        if let key = try? MLKEM768.PrivateKey(expandedRepresentation: payload.prefix(keyLen)) {
            _ = try? key.decapsulate(payload.dropFirst(keyLen))
        }
    case 9:
        // Signing with an expanded secret key parsed from the input; the rest is `ctxLen || ctx || message`.
        let keyLen = min(payload.count, MLDSA65.expandedPrivateKeyByteCount)
        if let key = try? MLDSA65.PrivateKey(expandedRepresentation: payload.prefix(keyLen)) {
            let rest = payload.dropFirst(keyLen)
            if let first = rest.first {
                let ctxLen = min(Int(first), rest.count - 1)
                let ctx = Data(rest.dropFirst().prefix(ctxLen))
                let msg = Data(rest.dropFirst(1 + ctxLen))
                _ = try? key.signature(for: msg, context: ctx)
            } else {
                _ = try? key.signature(for: Data())
            }
        }
    default:
        let sigLen = min(payload.count, MLDSA65.signatureByteCount)
        let sig = Data(payload.prefix(sigLen))
        let rest = payload.dropFirst(sigLen)
        if let first = rest.first {
            let ctxLen = min(Int(first) + 1, rest.count - 1)
            let ctx = Data(rest.dropFirst().prefix(ctxLen))
            let msg = Data(rest.dropFirst(1 + ctxLen))
            _ = fixedDSAKey.publicKey.isValidSignature(sig, for: msg, context: ctx)
        } else {
            _ = fixedDSAKey.publicKey.isValidSignature(sig, for: Data())
        }
    }
    return 0
}
