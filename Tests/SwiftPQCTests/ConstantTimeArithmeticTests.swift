// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

import XCTest
@testable import SwiftPQC

/// Bit-exact equivalence checks between the branch-free / division-free arithmetic in the
/// vendored ML-KEM and ML-DSA code and the original upstream (FIPS-text) formulations,
/// which are kept here as reference implementations.
final class ConstantTimeArithmeticTests: XCTestCase {

    // MARK: - Reference implementations (original upstream code, branching / dividing)

    private static func referenceKyberDecompress(_ y: Int, _ d: Int) -> Int {
        let yQ = (y * Kyber.Q) >> (d - 1)
        return yQ & 1 == 1 ? (yQ >> 1) + 1 : yQ >> 1
    }

    /// FIPS 204 section 2.3 `r mod± a`.
    private static func referenceModPM(_ r: Int, _ a: Int) -> Int {
        let t = r % a
        if t > a / 2 {
            return t - a
        } else if t < -a / 2 {
            return t + a
        }
        return t
    }

    /// FIPS 204 Algorithm 35.
    private static func referencePower2Round(_ rp: Int) -> (r1: Int, r0: Int) {
        let r0 = referenceModPM(rp, 1 << Dilithium.D)
        return ((rp - r0) >> Dilithium.D, r0)
    }

    /// FIPS 204 Algorithm 36.
    private static func referenceDecompose(_ rp: Int, gamma2: Int) -> (r1: Int, r0: Int) {
        var r0 = referenceModPM(rp, gamma2 << 1)
        if rp - r0 == Dilithium.Q - 1 {
            r0 -= 1
            return (0, r0)
        }
        return ((rp - r0) / (gamma2 << 1), r0)
    }

    /// FIPS 204 `r mod± q`, as in the original upstream `modPMQ`.
    private static func referenceModPMQ(_ r: Int) -> Int {
        let t = r % Dilithium.Q
        if t > Dilithium.Q2 {
            return t - Dilithium.Q
        } else if t < -Dilithium.Q2 {
            return t + Dilithium.Q
        }
        return t
    }

    /// Deterministic SplitMix64 generator so sampled-test failures are reproducible.
    private struct SplitMix64: RandomNumberGenerator {
        private var state: UInt64
        init(seed: UInt64) { state = seed }
        mutating func next() -> UInt64 {
            // Constants from Steele, Lea & Flood, "Fast Splittable Pseudorandom Number Generators".
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
    }

    // MARK: - ML-KEM

    func testKyberDecompressMatchesReferenceExhaustively() {
        for d in 1..<12 {
            for y in 0..<(1 << d) {
                let expected = Self.referenceKyberDecompress(y, d)
                XCTAssertEqual(Kyber.Decompress(y, d), expected, "Decompress mismatch at d=\(d), y=\(y)")
            }
        }
    }

    func testKyberModularHelpersMatchReference() {
        var addMismatches = 0
        var subMismatches = 0
        for a in 0..<Kyber.Q {
            for b in 0..<Kyber.Q {
                if Kyber.addModQ(a, b) != (a + b) % Kyber.Q { addMismatches += 1 }
                if Kyber.subModQ(a, b) != (a - b + Kyber.Q) % Kyber.Q { subMismatches += 1 }
            }
        }
        XCTAssertEqual(addMismatches, 0, "addModQ mismatches over all Q^2 pairs")
        XCTAssertEqual(subMismatches, 0, "subModQ mismatches over all Q^2 pairs")
        let qSquared = Kyber.Q * Kyber.Q
        var mismatches = 0
        var firstMismatch: Int?
        for x in 0..<qSquared where Kyber.reduceModQ(x) != x % Kyber.Q {
            mismatches += 1
            if firstMismatch == nil { firstMismatch = x }
        }
        XCTAssertEqual(mismatches, 0, "reduceModQ mismatch, first at x=\(String(describing: firstMismatch))")
    }

    // MARK: - ML-DSA

    func testDilithiumPower2RoundMatchesReferenceExhaustively() {
        var mismatches = 0
        var firstMismatch: Int?
        for rp in 0..<Dilithium.Q where Dilithium.Power2Round(rp) != Self.referencePower2Round(rp) {
            mismatches += 1
            if firstMismatch == nil { firstMismatch = rp }
        }
        XCTAssertEqual(mismatches, 0, "Power2Round mismatch, first at r=\(String(describing: firstMismatch))")
    }

    func testDilithiumDecomposeMatchesReferenceExhaustively() {
        for kind in [DilithiumKind.ML_DSA_44, .ML_DSA_65, .ML_DSA_87] {
            let dilithium = Dilithium(kind)
            var mismatches = 0
            var firstMismatch: Int?
            for rp in 0..<Dilithium.Q
            where dilithium.Decompose(rp) != Self.referenceDecompose(rp, gamma2: dilithium.gamma2) {
                mismatches += 1
                if firstMismatch == nil { firstMismatch = rp }
            }
            XCTAssertEqual(
                mismatches, 0,
                "Decompose mismatch for \(kind), first at r=\(String(describing: firstMismatch))"
            )
        }
    }

    func testDilithiumDecomposeReducesOutOfRangeInputs() {
        let dilithium = Dilithium(.ML_DSA_65)
        // Signing calls Decompose on w - c*s2, which can leave [0, Q).
        for r in [-Dilithium.Q + 1, -1, Dilithium.Q, 2 * Dilithium.Q - 1] {
            let rp = Dilithium.modQ(r)
            XCTAssertTrue(
                dilithium.Decompose(r) == Self.referenceDecompose(rp, gamma2: dilithium.gamma2),
                "Decompose mismatch at r=\(r)"
            )
        }
    }

    func testDilithiumMakeHintMatchesReference() {
        let sampleCountPerKind = 100_000
        let seed: UInt64 = 0x5357_4946_5450_5143  // arbitrary fixed seed for reproducibility
        var rng = SplitMix64(seed: seed)
        for kind in [DilithiumKind.ML_DSA_44, .ML_DSA_65, .ML_DSA_87] {
            let dilithium = Dilithium(kind)
            var mismatches = 0
            for _ in 0..<sampleCountPerKind {
                let r = Int.random(in: 0..<Dilithium.Q, using: &rng)
                let z = Int.random(in: -dilithium.gamma2...dilithium.gamma2, using: &rng)
                let highR = Self.referenceDecompose(r, gamma2: dilithium.gamma2).r1
                let highRZ = Self.referenceDecompose(Dilithium.modQ(r + z), gamma2: dilithium.gamma2).r1
                if dilithium.MakeHint(z, r) != (highR != highRZ ? 1 : 0) { mismatches += 1 }
            }
            XCTAssertEqual(mismatches, 0, "MakeHint mismatches for \(kind) (seed \(seed))")
        }
    }

    func testDilithiumDecomposeConstantsMatchParameterSets() {
        let preScale = 1 << Dilithium.decomposePreShift
        XCTAssertEqual((2 * Dilithium.gamma2Q32) % preScale, 0)
        XCTAssertEqual((2 * Dilithium.gamma2Q88) % preScale, 0)
        XCTAssertEqual(Dilithium.decomposeQ32MaxHigh, 15)
        XCTAssertEqual(Dilithium.decomposeQ88MaxHigh, 43)
        XCTAssertEqual(Dilithium(.ML_DSA_44).gamma2, Dilithium.gamma2Q88)
        XCTAssertEqual(Dilithium(.ML_DSA_65).gamma2, Dilithium.gamma2Q32)
        XCTAssertEqual(Dilithium(.ML_DSA_87).gamma2, Dilithium.gamma2Q32)
    }

    func testDilithiumModQAndModPMQMatchReferenceOnSignedInputs() {
        var modQMismatches = 0
        var modPMQMismatches = 0
        // Every residue class, including negative inputs produced by NTT butterflies.
        for r in -Dilithium.Q..<Dilithium.Q {
            let expected = ((r % Dilithium.Q) + Dilithium.Q) % Dilithium.Q
            if Dilithium.modQ(r) != expected { modQMismatches += 1 }
            if Dilithium.modPMQ(r) != Self.referenceModPMQ(r) { modPMQMismatches += 1 }
        }
        // Products near the asserted (-Q^2, Q^2) bound.
        let bound = Dilithium.Q * Dilithium.Q - 1
        for r in [-bound, bound, -bound / 3, bound / 7] {
            let expected = ((r % Dilithium.Q) + Dilithium.Q) % Dilithium.Q
            if Dilithium.modQ(r) != expected { modQMismatches += 1 }
            if Dilithium.modPMQ(r) != Self.referenceModPMQ(r) { modPMQMismatches += 1 }
        }
        XCTAssertEqual(modQMismatches, 0)
        XCTAssertEqual(modPMQMismatches, 0)
    }

    func testConstantTimeIntegerHelpers() {
        for x in [Int.min, -Dilithium.Q, -1] {
            XCTAssertEqual(ConstantTime.signMask(x), -1)
        }
        for x in [0, 1, Dilithium.Q, Int.max] {
            XCTAssertEqual(ConstantTime.signMask(x), 0)
        }
        XCTAssertEqual(ConstantTime.isNonZero(0), 0)
        for x in [Int.min, -1, 1, 43, Int.max] {
            XCTAssertEqual(ConstantTime.isNonZero(x), 1)
        }
    }

    func testDilithiumBarrettMultiplierIsCeilingOfTwoTo70OverQ() {
        // M * Q = 2^70 + e with 0 <= e < Q, i.e. M = ceil(2^70 / Q).
        let product = Dilithium.barrettMultiplier.multipliedFullWidth(by: UInt64(Dilithium.Q))
        XCTAssertEqual(product.high, 1 << (Dilithium.barrettShift - UInt64.bitWidth))
        XCTAssertLessThan(product.low, UInt64(Dilithium.Q))
        // Every lifted input stays below 2^47, the bound the exactness argument needs.
        XCTAssertLessThan(2 * Dilithium.barrettBias, 1 << Dilithium.barrettInputBits)
        XCTAssertEqual(Dilithium.barrettShift, 70)
    }

    func testDilithiumModQMatchesReferenceAcrossFullDomain() {
        var mismatches = 0
        let bound = Dilithium.Q * Dilithium.Q - 1
        // Both domain ends: x = Q^2 - 1 lifts to u = 2 * Q^2 - 1, the largest error term.
        for r in [-bound, -bound + 1, bound - 1, bound] {
            if Dilithium.modQ(r) != ((r % Dilithium.Q) + Dilithium.Q) % Dilithium.Q { mismatches += 1 }
            if Dilithium.modPMQ(r) != Self.referenceModPMQ(r) { mismatches += 1 }
        }
        // Residue-class boundaries around multiples of Q at the ends of the domain.
        for k in [-(Dilithium.Q - 1), -1, 0, 1, Dilithium.Q - 1] {
            for delta in -2...2 {
                let r = k * Dilithium.Q + delta
                guard -bound <= r && r <= bound else { continue }
                if Dilithium.modQ(r) != ((r % Dilithium.Q) + Dilithium.Q) % Dilithium.Q { mismatches += 1 }
                if Dilithium.modPMQ(r) != Self.referenceModPMQ(r) { mismatches += 1 }
            }
        }
        let sampleCount = 200_000
        let seed: UInt64 = 0x5EED_0F_B4  // arbitrary fixed seed for reproducibility
        var rng = SplitMix64(seed: seed)
        for _ in 0..<sampleCount {
            let r = Int.random(in: -bound...bound, using: &rng)
            if Dilithium.modQ(r) != ((r % Dilithium.Q) + Dilithium.Q) % Dilithium.Q { mismatches += 1 }
            if Dilithium.modPMQ(r) != Self.referenceModPMQ(r) { mismatches += 1 }
        }
        XCTAssertEqual(mismatches, 0)
    }

    func testDilithiumCoeffFromHalfByteMatchesReferenceExhaustively() {
        for parameterSet in [Dilithium(.ML_DSA_44), Dilithium(.ML_DSA_65)] {
            for b in 0..<16 {
                let expected: Int
                if parameterSet.eta == 2 && b < 15 {
                    expected = 2 - b % 5
                } else if parameterSet.eta == 4 && b < 9 {
                    expected = 4 - b
                } else {
                    expected = Dilithium.BLANK
                }
                XCTAssertEqual(parameterSet.CoeffFromHalfByte(Byte(b)), expected, "eta \(parameterSet.eta) b \(b)")
            }
        }
    }

    func testKyberByteEncodeMatchesReference() {
        let samplesPerWidth = 20
        let seed: UInt64 = 0xB17E_E9C0  // arbitrary fixed seed for reproducibility
        var rng = SplitMix64(seed: seed)
        for d in 1...12 {
            for _ in 0..<samplesPerWidth {
                let coefficients = (0..<256).map { _ in Int.random(in: 0..<(1 << d), using: &rng) }
                var expected = Bytes(repeating: 0, count: d << 5)
                var id = 0
                for i in 0..<256 {
                    for j in 0..<d where coefficients[i] & (1 << j) != 0 {
                        expected[(id + j) >> 3] |= Byte(1) << ((id + j) & 0x7)
                    }
                    id += d
                }
                XCTAssertEqual(Kyber.ByteEncode(coefficients, d), expected, "d \(d)")
                let decoded = d == 12 ? coefficients.map { Kyber.reduceModQ($0) } : coefficients
                XCTAssertEqual(Kyber.ByteDecode(expected, d), decoded)
            }
        }
    }
}
