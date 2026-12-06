// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

import Foundation

/// Immutable heap container for sensitive byte material that performs best-effort
/// zeroization on deallocation and avoids duplicating secret bytes across value copies.
final class SecretBox: @unchecked Sendable {
    private var storage: [UInt8]

    init(taking bytes: inout [UInt8]) {
        self.storage = bytes
        ConstantTime.wipe(&bytes)
    }

    init(copying bytes: [UInt8]) {
        self.storage = bytes
    }

    deinit {
        ConstantTime.wipe(&storage)
    }

    var count: Int {
        storage.count
    }

    var bytes: [UInt8] {
        storage
    }

    func copyData() -> Data {
        Data(storage)
    }

    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try storage.withUnsafeBytes(body)
    }

    func constantTimeEqual(_ other: SecretBox) -> Bool {
        ConstantTime.equal(storage, other.storage)
    }
}

/// A sensitive 32-byte shared secret established by a Key Encapsulation Mechanism.
///
/// Mirrors the access ergonomics of `CryptoKit.SymmetricKey` (`withUnsafeBytes`, `byteCount`)
/// while remaining independent of `CryptoKit`. Equality uses constant-time comparison and
/// textual descriptions always redact secret bytes.
public struct SharedSecret: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    private let box: SecretBox

    init(taking bytes: inout [UInt8]) {
        self.box = SecretBox(taking: &bytes)
    }

    /// The number of bytes in the shared secret (32 for ML-KEM-768).
    public var byteCount: Int {
        box.count
    }

    /// Returns a `Data` copy of the shared secret bytes.
    ///
    /// Prefer `withUnsafeBytes` when deriving symmetric keys to minimize copies of secret material.
    public var rawRepresentation: Data {
        box.copyData()
    }

    /// Invokes a closure with a read-only pointer to the shared secret bytes.
    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try box.withUnsafeBytes(body)
    }

    public static func == (lhs: SharedSecret, rhs: SharedSecret) -> Bool {
        lhs.box.constantTimeEqual(rhs.box)
    }

    public var description: String {
        "SharedSecret(<redacted>, \(byteCount) bytes)"
    }

    public var debugDescription: String {
        description
    }
}
