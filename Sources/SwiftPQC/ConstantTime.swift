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
    ///
    /// Only reaches the original storage when `bytes` is uniquely referenced; a shared
    /// copy-on-write buffer is copied first and only the copy is zeroed.
    @inline(never)
    static func wipe(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            secureZero(base, byteCount: raw.count)
        }
    }

    /// Best-effort zeroization of a mutable `Int` buffer (for example polynomial coefficients).
    ///
    /// Like the byte overload, this only reaches the original storage when `ints` is uniquely
    /// referenced; a shared copy-on-write buffer is copied first and only the copy is zeroed.
    @inline(never)
    static func wipe(_ ints: inout [Int]) {
        zeroize(&ints)
    }

    /// Best-effort zeroization of a mutable `UInt64` buffer (for example Keccak lanes).
    @inline(never)
    static func wipe(_ limbs: inout [UInt64]) {
        zeroize(&limbs)
    }

    @inline(never)
    private static func zeroize<T: FixedWidthInteger>(_ values: inout [T]) {
        values.withUnsafeMutableBufferPointer { buffer in
            guard let base = buffer.baseAddress else { return }
            secureZero(UnsafeMutableRawPointer(base), byteCount: buffer.count * MemoryLayout<T>.stride)
        }
    }

    /// Writes zeros over `byteCount` bytes at `base`; every wipe funnels through here.
    ///
    /// Pure Swift has no `volatile` store or `memset_s`, and an empty "barrier" function is
    /// removed by whole-module optimization (it was absent from optimized binaries). Instead
    /// this function is excluded from optimization: `@_optimize(none)` makes the compiler emit
    /// the stores as written and mark the function `optnone noinline` in LLVM IR, which keeps the
    /// optimizer from treating the call or its stores as dead. This is observed behavior of the
    /// toolchains CI runs, not a language guarantee: `scripts/check-wipe-barrier.py` verifies it
    /// in `-O` and `-Osize` IR on every CI run. A negative `byteCount` writes nothing.
    @inline(never)
    @_optimize(none)
    static func secureZero(_ base: UnsafeMutableRawPointer, byteCount: Int) {
        // Width of the stores used for the bulk of the buffer; a local so the optnone body
        // does not call a static accessor on every iteration.
        let wordSize = MemoryLayout<UInt64>.size
        var offset = 0
        while byteCount - offset >= wordSize {
            base.storeBytes(of: UInt64(0), toByteOffset: offset, as: UInt64.self)
            offset += wordSize
        }
        while offset < byteCount {
            base.storeBytes(of: UInt8(0), toByteOffset: offset, as: UInt8.self)
            offset += 1
        }
    }
}
