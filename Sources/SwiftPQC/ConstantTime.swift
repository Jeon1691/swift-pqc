// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

/// Best-effort constant-time helpers and memory wiping utilities in pure Swift.
///
/// See `docs/security.md` for pure-Swift compiler optimization and ARC/CoW limitations.
enum ConstantTime {

    /// Shift that moves an `Int`'s sign bit into every bit position.
    private static let signShift = Int.bitWidth - 1

    /// Returns `-1` (all bits set) when `x < 0`, else `0`, without branching.
    @inline(__always)
    static func signMask(_ x: Int) -> Int {
        x >> signShift
    }

    /// Returns `1` when `x != 0`, else `0`, without branching.
    @inline(__always)
    static func isNonZero(_ x: Int) -> Int {
        Int(bitPattern: UInt(bitPattern: x | (0 &- x)) >> UInt(signShift))
    }

    /// Returns `0xFF` when `a` and `b` have equal length and identical bytes, else `0x00`.
    @inline(never)
    static func equalMask(_ a: [UInt8], _ b: [UInt8]) -> UInt8 {
        guard a.count == b.count else {
            return 0x00
        }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= a[i] ^ b[i]
        }
        diff |= diff >> 4
        diff |= diff >> 2
        diff |= diff >> 1
        let isZero: UInt8 = (diff & 1) ^ 1
        return 0 &- isZero
    }

    /// Constant-time byte array equality check.
    @inline(never)
    static func equal(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        return equalMask(a, b) == 0xFF
    }

    /// Branchless byte-wise selection using a full-byte mask (`0xFF` selects `a`, `0x00` selects `b`).
    @inline(never)
    static func select(mask: UInt8, ifTrue a: [UInt8], ifFalse b: [UInt8]) -> [UInt8] {
        precondition(a.count == b.count)
        let invMask: UInt8 = ~mask
        var out = [UInt8](repeating: 0, count: a.count)
        for i in 0..<a.count {
            out[i] = (a[i] & mask) | (b[i] & invMask)
        }
        return out
    }

    /// Branchless byte-wise selection for equal-length arrays.
    @inline(never)
    static func select(_ condition: Bool, ifTrue a: [UInt8], ifFalse b: [UInt8]) -> [UInt8] {
        let bit: UInt8 = condition ? 1 : 0
        return select(mask: 0 &- bit, ifTrue: a, ifFalse: b)
    }

    /// Best-effort zeroization of a mutable byte buffer.
    @inline(never)
    static func wipe(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            for i in 0..<raw.count {
                base.storeBytes(of: UInt8(0), toByteOffset: i, as: UInt8.self)
            }
            optimizationBarrier(base, raw.count)
        }
    }

    @inline(never)
    private static func optimizationBarrier(_ ptr: UnsafeMutableRawPointer, _ count: Int) {
        // Opaque non-inlined function call to discourage dead-store elimination
        // of the preceding zero-fill loop in pure Swift without C headers.
        _ = (ptr, count)
    }
}
