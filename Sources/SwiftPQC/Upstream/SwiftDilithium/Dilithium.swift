//
//  Dilithium.swift
//  SwiftDilithium
//
//  Created by Leif Ibsen on 01/11/2023.
//

struct Dilithium: Sendable {
    

    // MARK: Static Methods

    /// Generates a secret key and a public key along with the 32-byte seed (xi)
    static func GenerateKeyPair(kind: DilithiumKind) -> (sk: DilithiumSecretKey, pk: DilithiumPublicKey, seed: Bytes) {
        let seed = Dilithium.randomBytes(32)
        do {
            let (sk, pk) = try DeriveKeyPair(kind: kind, seed: seed)
            return (sk, pk, seed)
        } catch {
            fatalError("GenerateKeyPair inconsistency")
        }
    }

    /// Derives a secret key and a public key deterministically from a 32-byte seed (xi)
    static func DeriveKeyPair(kind: DilithiumKind, seed: Bytes) throws -> (sk: DilithiumSecretKey, pk: DilithiumPublicKey) {
        guard seed.count == 32 else {
            throw DilithiumException.seedSize(value: seed.count)
        }
        let dilithium = Dilithium(kind)
        let (pkBytes, skBytes, aHat) = dilithium.KeyGenInternalExpanded(seed)
        let sk = DilithiumSecretKey(skBytes, pkBytes, dilithium, aHat: aHat)
        return (sk, sk.publicKey)
    }

    static func randomBytes(_ n: Int) -> Bytes {
        var rng = SystemRandomNumberGenerator()
        var bytes = Bytes(repeating: 0, count: n)
        for i in 0 ..< n {
            bytes[i] = UInt8.random(in: 0 ... 255, using: &rng)
        }
        return bytes
    }

    static let BLANK = Int.max
    static let Q = 8380417    // modulus
    static let Q2 = 4190208   // Q / 2
    static let D = 13         // dropped bits from t
    static let N = 256        // polynomial size

    let tau: Int
    let entr: Int
    let lambda: Int
    let gamma1: Int
    let gamma2: Int
    let k: Int
    let l: Int
    let eta: Int
    let beta: Int
    let omega: Int
    let sigSize: Int
    let pkSize: Int
    let skSize: Int

    init(_ kind: DilithiumKind) {
        let param = DilithiumParameters.paramsFromKind(kind)
        self.tau = param.tau
        self.entr = param.entr
        self.lambda = param.lambda
        self.gamma1 = param.gamma1
        self.gamma2 = param.gamma2
        self.k = param.k
        self.l = param.l
        self.eta = param.eta
        self.beta = param.beta
        self.omega = param.omega
        self.sigSize = param.sigSize
        self.pkSize = param.pkSize
        self.skSize = param.skSize
    }

    static func bitlen(_ x: Int) -> Int {
        assert(x > 0)
        return 64 - x.leadingZeroBitCount
    }
    
    static func mod(_ x: Int, _ m: Int) -> Int {
        assert(m > 0)
        let t = x % m
        return t < 0 ? t + m : t
    }

    // x mod Q in [0, Q) for |x| < Q^2, without a division instruction in any build mode
    // (`%` compiles to hardware division at `-Onone`). Exact Barrett reduction: shifting x by
    // the multiple-of-Q bias makes it non-negative and below 2^47, and the full-width product
    // with ceil(2^70 / Q) shifted right by 70 is exactly floor(u / Q) for every such u
    // (Granlund-Montgomery: u * (M * Q - 2^70) < 2^47 * Q < 2^70). At `-Onone`
    // `multipliedFullWidth` is an out-of-line standard-library call, a single 64x64->128
    // multiply (`umulh` on arm64, `mul` on x86_64).
    static func modQ(_ x: Int) -> Int {
        assert(-(Dilithium.Q * Dilithium.Q) < x && x < Dilithium.Q * Dilithium.Q)
        let u = UInt64(truncatingIfNeeded: x &+ Dilithium.barrettBias)
        let quotient = u.multipliedFullWidth(by: Dilithium.barrettMultiplier).high
            >> (Dilithium.barrettShift - UInt64.bitWidth)
        return Int(truncatingIfNeeded: u &- quotient &* UInt64(Dilithium.Q))
    }

    // r mod± Q in [-(Q - 1) / 2, (Q - 1) / 2]. Used by `checkNorm` on secret-dependent
    // values (r0, c*t0) during signing, so the correction is a sign mask, not a branch.
    // Division-free via `modQ` (t in [0, Q)), so only the upper correction can apply.
    static func modPMQ(_ r: Int) -> Int {
        var t = Dilithium.modQ(r)
        t -= ConstantTime.signMask(Dilithium.Q2 - t) & Dilithium.Q
        return t
    }

    // [FIPS 204] - Algorithm 1
    func KeyGen() -> (pk: Bytes, sk: Bytes) {
        var xi = Dilithium.randomBytes(32)
        defer { ConstantTime.wipe(&xi) }
        return KeyGenInternal(xi)
    }
    
    // [FIPS 204] - Algorithm 2
    func Sign(_ sk: Bytes, _ M: Bytes, _ ctx: Bytes, _ randomize: Bool, _ aHat: DilithiumMatrix) -> Bytes {
        assert(sk.count == 128 + 32 * ((self.l + self.k) * Dilithium.bitlen(self.eta << 1) + self.k * Dilithium.D))
        assert(ctx.count < 256)
        let M1: Bytes = [0] + [Byte(ctx.count)] + ctx + M
        var rnd = randomize ? Dilithium.randomBytes(32) : Bytes(repeating: 0, count: 32)
        defer { ConstantTime.wipe(&rnd) }
        return SignInternal(sk, M1, rnd, aHat)
    }

    // [FIPS 204] - Algorithm 3
    func Verify(_ pk: Bytes, _ M: Bytes, _ sigma: Bytes, _ ctx: Bytes, _ aHat: DilithiumMatrix) -> Bool {
        assert(pk.count == 32 + 32 * self.k * (Dilithium.bitlen(Dilithium.Q - 1) - Dilithium.D))
        assert(ctx.count < 256)
        let M1: Bytes = [0] + [Byte(ctx.count)] + ctx + M
        return VerifyInternal(pk, M1, sigma, aHat)
    }

    // [FIPS 204] - Algorithm 6
    func KeyGenInternal(_ xi: Bytes) -> (pk: Bytes, sk: Bytes) {
        let (pk, sk, _) = KeyGenInternalExpanded(xi)
        return (pk, sk)
    }

    func KeyGenInternalExpanded(_ xi: Bytes) -> (pk: Bytes, sk: Bytes, aHat: DilithiumMatrix) {
        assert(xi.count == 32)
        var hInput = xi + [Byte(self.k), Byte(self.l)]
        let H = XOF(.XOF256, hInput)
        ConstantTime.wipe(&hInput)
        let rho = H.read(32)
        var rho1 = H.read(64)
        var K = H.read(32)
        let aHat = ExpandA(rho)
        var (s1, s2) = ExpandS(rho1)
        var s1Hat = s1.NTT()
        var t = (aHat * s1Hat).INTT() + s2
        let t1: DilithiumVector
        var t0: DilithiumVector
        (t1, t0) = Dilithium.Power2Round(t)
        defer {
            ConstantTime.wipe(&rho1)
            ConstantTime.wipe(&K)
            s1.wipe()
            s2.wipe()
            s1Hat.wipe()
            t.wipe()
            t0.wipe()
        }
        let pk = pkEncode(rho, t1)
        let tr = XOF(.XOF256, pk).read(64)
        let sk = skEncode(rho, K, tr, s1, s2, t0)
        return (pk, sk, aHat)
    }

    /// Validates an expanded FIPS 204 secret key and reconstructs its matching public key and expanded matrix A.
    func validateAndDerivePublicKey(_ sk: Bytes) -> (pk: Bytes, aHat: DilithiumMatrix)? {
        guard sk.count == self.skSize else {
            return nil
        }
        let rho: Bytes
        let tr: Bytes
        var K: Bytes
        var s1: DilithiumVector
        var s2: DilithiumVector
        var t0: DilithiumVector
        (rho, K, tr, s1, s2, t0) = skDecode(sk)
        defer {
            ConstantTime.wipe(&K)
            s1.wipe()
            s2.wipe()
            t0.wipe()
        }
        if s1.checkNorm(self.eta + 1) || s2.checkNorm(self.eta + 1) {
            return nil
        }
        let aHat = ExpandA(rho)
        var s1Hat = s1.NTT()
        var t = (aHat * s1Hat).INTT() + s2
        let t1: DilithiumVector
        var t0Derived: DilithiumVector
        (t1, t0Derived) = Dilithium.Power2Round(t)
        defer {
            s1Hat.wipe()
            t.wipe()
            t0Derived.wipe()
        }
        guard t0Derived == t0 else {
            return nil
        }
        let pk = pkEncode(rho, t1)
        let trDerived = XOF(.XOF256, pk).read(64)
        guard ConstantTime.equal(trDerived, tr) else {
            return nil
        }
        return (pk, aHat)
    }

    // [FIPS 204] - Algorithm 7
    func SignInternal(_ sk: Bytes, _ M: Bytes, _ rnd: Bytes, _ aHat: DilithiumMatrix) -> Bytes {
        assert(sk.count == 128 + 32 * ((self.l + self.k) * Dilithium.bitlen(self.eta << 1) + self.k * Dilithium.D))
        var K: Bytes
        let tr: Bytes
        var s1: DilithiumVector
        var s2: DilithiumVector
        var t0: DilithiumVector
        (_, K, tr, s1, s2, t0) = skDecode(sk)
        var s1Hat = s1.NTT()
        var s2Hat = s2.NTT()
        var t0Hat = t0.NTT()
        var my = XOF(.XOF256, tr + M).read(64)
        // rho' = H(K || rnd || mu), assembled in pre-sized storage so no partial copy of K
        // is left behind by an intermediate concatenation.
        var rho1Input: Bytes = []
        rho1Input.reserveCapacity(K.count + rnd.count + my.count)
        rho1Input += K
        rho1Input += rnd
        rho1Input += my
        var rho1 = XOF(.XOF256, rho1Input).read(64)
        defer {
            ConstantTime.wipe(&K)
            s1.wipe()
            s2.wipe()
            t0.wipe()
            s1Hat.wipe()
            s2Hat.wipe()
            t0Hat.wipe()
            ConstantTime.wipe(&my)
            ConstantTime.wipe(&rho1Input)
            ConstantTime.wipe(&rho1)
        }
        var kappa = 0
        var z = DilithiumVector(self.l)
        var h = DilithiumVector(self.k)
        var cTilde: Bytes = []
        var zhBlank = true
        // z and h start as fresh zero vectors; only wipe them once they hold a candidate.
        var hHoldsCandidate = false
        while zhBlank {
            var y = ExpandMask(rho1, kappa)
            var yHat = y.NTT()
            var w = (aHat * yHat).INTT()
            var w1 = HighBits(w)
            var challengeInput = my + w1Encode(w1)
            // A rejected attempt's challenge depends on its w1 (and so on y); wipe it on retry.
            ConstantTime.wipe(&cTilde)
            cTilde = XOF(.XOF256, challengeInput).read(self.lambda >> 2)
            var c = SampleInBall(cTilde)
            var cHat = c.NTT()
            var cs1 = (cHat * s1Hat).INTT()
            var cs2 = (cHat * s2Hat).INTT()
            // A rejected z would leak information about s1, so wipe it before it is replaced.
            if kappa > 0 {
                z.wipe()
            }
            z = y + cs1
            var wMinusCs2 = w - cs2
            var r0 = LowBits(wMinusCs2)
            if z.checkNorm(self.gamma1 - self.beta) || r0.checkNorm(self.gamma2 - self.beta) {
                zhBlank = true
            } else {
                var ct0 = (cHat * t0Hat).INTT()
                var minusCt0 = -ct0
                var hintInput = wMinusCs2 + ct0
                if hHoldsCandidate {
                    h.wipe()
                }
                h = MakeHint(minusCt0, hintInput)
                hHoldsCandidate = true
                if ct0.checkNorm(self.gamma2) || h.OneCount() > self.omega {
                    zhBlank = true
                } else {
                    zhBlank = false
                }
                ct0.wipe()
                minusCt0.wipe()
                hintInput.wipe()
            }
            y.wipe()
            yHat.wipe()
            w.wipe()
            w1.wipe()
            ConstantTime.wipe(&challengeInput)
            c.wipe()
            cHat.wipe()
            cs1.wipe()
            cs2.wipe()
            wMinusCs2.wipe()
            r0.wipe()
            kappa += self.l
        }
        return sigEncode(cTilde, z.modPMQ(), h)
    }

    // [FIPS 204] - Algorithm 8
    func VerifyInternal(_ pk: Bytes, _ M: Bytes, _ sigma: Bytes, _ aHat: DilithiumMatrix) -> Bool {
        guard pk.count == self.pkSize && sigma.count == self.sigSize else {
            return false
        }
        let (_, t1) = pkDecode(pk)
        let (cTilde, z, _h) = sigDecode(sigma)
        guard let h = _h else {
            return false
        }
        let tr = XOF(.XOF256, pk).read(64)
        let my = XOF(.XOF256, tr + M).read(64)
        let c = SampleInBall(cTilde)
        let wApprox = (aHat * z.NTT() - c.NTT() * (t1 * (1 << Dilithium.D)).NTT()).INTT()
        let w1 = UseHint(h, wApprox)
        let cTilde1 = XOF(.XOF256, my + w1Encode(w1)).read(self.lambda >> 2)
        return !z.checkNorm(self.gamma1 - self.beta) && cTilde == cTilde1
    }

    // [FIPS 204] - Algorithm 14
    static func CoeffFromThreeBytes(_ b: Bytes) -> Int {
        assert(b.count == 3)
        let b0 = Int(b[0])
        let b1 = Int(b[1])
        let b2 = Int((b[2] << 1) >> 1)
        let z = b2 << 16 + b1 << 8 + b0
        return z < Dilithium.Q ? z : BLANK
    }
    
    // [FIPS 204] - Algorithm 15
    func CoeffFromHalfByte(_ b: Byte) -> Int {
        assert(0 <= b && b < 16)
        let b_ = Int(b)
        if self.eta == 2 && b < 15 {
            // b mod 5 without a division on the secret nibble: floor(b / 5) is exactly
            // (205 * b) >> 10 for 0 <= b < 15 (as in the pq-crystals reference `rej_eta`).
            let quotient = (b_ * Dilithium.halfByteDiv5Multiplier) >> Dilithium.halfByteDiv5Shift
            return 2 - (b_ - quotient * 5)
        } else if self.eta == 4 && b < 9 {
            return 4 - b_
        } else {
            return Dilithium.BLANK
        }
    }
    
    // [FIPS 204] - Algorithm 16
    static func SimpleBitPack(_ w: DilithiumPolynomial, _ b: Int) -> Bytes {
        assert(b > 0)
        var z = Bytes(repeating: 0, count: Dilithium.bitlen(b) << 5)
        var zi = 0
        var bitNo = 0
        let bl = Dilithium.bitlen(b)
        let mask = bl == 63 ? 0x7fffffffffffffff : 1 << bl - 1
        for i in 0 ..< 256 {
            assert(0 <= w.coef[i] && w.coef[i] <= b)
            var x = w.coef[i] & mask
            var remaining = bl
            while remaining > 0 {
                z[zi] |= Byte(x & 0xff) << bitNo
                if remaining + bitNo < 8 {
                    bitNo += remaining
                    remaining = 0
                } else if remaining + bitNo > 8 {
                    x >>= (8 - bitNo)
                    remaining -= (8 - bitNo)
                    bitNo = 0
                    zi += 1
                } else {
                    remaining = 0
                    bitNo = 0
                    zi += 1
                }
            }
        }
        return z
    }

    // [FIPS 204] - Algorithm 17
    static func BitPack(_ w: DilithiumPolynomial, _ a: Int, _ b: Int) -> Bytes {
        assert(a > 0)
        assert(b > 0)
        let bl = Dilithium.bitlen(a + b)
        let mask = 1 << bl - 1
        var z = Bytes(repeating: 0, count: bl << 5)
        var zi = 0
        var bitNo = 0
        for i in 0 ..< 256 {
            assert(-a <= w.coef[i] && w.coef[i] <= b)
            var x = (b - w.coef[i]) & mask
            var remaining = bl
            while remaining > 0 {
                z[zi] |= Byte(x & 0xff) << bitNo
                if remaining + bitNo < 8 {
                    bitNo += remaining
                    remaining = 0
                } else if remaining + bitNo > 8 {
                    x >>= (8 - bitNo)
                    remaining -= (8 - bitNo)
                    bitNo = 0
                    zi += 1
                } else {
                    remaining = 0
                    bitNo = 0
                    zi += 1
                }
            }
        }
        return z
    }

    // [FIPS 204] - Algorithm 18
    static func SimpleBitUnpack(_ ny: Bytes, _ b: Int) -> DilithiumPolynomial {
        assert(ny.count == Dilithium.bitlen(b) * 32)
        assert(b > 0)
        let c = Dilithium.bitlen(b)
        var w = [Int](repeating: 0, count: 256)
        var nyi = 0
        var bitNo = 0
        for i in 0 ..< 256 {
            var x = 0
            for j in 0 ..< c {
                if bitNo == 8 {
                    bitNo = 0
                    nyi += 1
                }
                let bit = Int(ny[nyi] >> bitNo) & 1
                x |= bit << j
                bitNo += 1
            }
            w[i] = x
            assert(0 <= w[i] && w[i] <= (c == 63 ? 0x7fffffffffffffff : 1 << c - 1))
        }
        return DilithiumPolynomial(w)
    }

    // [FIPS 204] - Algorithm 19
    static func BitUnpack(_ ny: Bytes, _ a: Int, _ b: Int) -> DilithiumPolynomial {
        assert(ny.count == 32 * Dilithium.bitlen(a + b))
        assert(a > 0)
        assert(b > 0)
        let c = Dilithium.bitlen(a + b)
        var w = [Int](repeating: 0, count: 256)
        var nyi = 0
        var bitNo = 0
        for i in 0 ..< 256 {
            var x = 0
            for j in 0 ..< c {
                if bitNo == 8 {
                    bitNo = 0
                    nyi += 1
                }
                let bit = Int(ny[nyi] >> bitNo) & 1
                x |= bit << j
                bitNo += 1
            }
            w[i] = b - x
            assert((b - (1 << c) + 1) <= w[i] && w[i] <= b)
        }
        return DilithiumPolynomial(w)
    }

    // [FIPS 204] - Algorithm 20
    func HintBitPack(_ h: DilithiumVector) -> Bytes {
        assert(h.n == self.k)
        var y = Bytes(repeating: 0, count: self.k + self.omega)
        var index = 0
        for i in 0 ..< self.k {
            for j in 0 ..< 256 {
                if h.polynomial[i].coef[j] != 0 {
                    y[index] = Byte(j)
                    index += 1
                }
            }
            y[self.omega + i] = Byte(index)
        }
        return y
    }

    // [FIPS 204] - Algorithm 21
    func HintBitUnpack(_ y: Bytes) -> DilithiumVector? {
        assert(y.count == self.omega + self.k)
        var h = DilithiumVector(self.k)
        var index = 0
        for i in 0 ..< self.k {
            if y[self.omega + i] < index || y[self.omega + i] > self.omega {
                return nil
            }
            let first = index
            while index < y[self.omega + i] {
                if index > first && y[index - 1] >= y[index] {
                    return nil
                }
                h.polynomial[i].coef[Int(y[index])] = 1
                index += 1
            }
        }
        for i in index ..< self.omega {
            if y[i] != 0 {
                return nil
            }
        }
        return h
    }
    
    // [FIPS 204] - Algorithm 22
    func pkEncode(_ rho: Bytes, _ t1: DilithiumVector) -> Bytes {
        assert(rho.count == 32)
        assert(t1.n == self.k)
        var pk = rho
        for i in 0 ..< self.k {
            pk += Dilithium.SimpleBitPack(t1.polynomial[i], 1 << (Dilithium.bitlen(Dilithium.Q - 1) - Dilithium.D) - 1)
        }
        return pk
    }

    // [FIPS 204] - Algorithm 23
    func pkDecode(_ pk: Bytes) -> (rho: Bytes, t1: DilithiumVector) {
        assert(pk.count == 32 + 32 * self.k * (Dilithium.bitlen(Dilithium.Q - 1) - Dilithium.D))
        var pkSlice = pk.sliced()
        let rho = pkSlice.next(32)
        var t1 = DilithiumVector(self.k)
        let l = (Dilithium.bitlen(Dilithium.Q - 1) - Dilithium.D) << 5
        for i in 0 ..< self.k {
            t1.polynomial[i] = Dilithium.SimpleBitUnpack(pkSlice.next(l), 1 << (Dilithium.bitlen(Dilithium.Q - 1) - Dilithium.D) - 1)
        }
        return (rho, t1)
    }
    
    // [FIPS 204] - Algorithm 24
    func skEncode(_ rho: Bytes, _ K: Bytes, _ tr: Bytes, _ s1: DilithiumVector, _ s2: DilithiumVector, _ t0: DilithiumVector) -> Bytes {
        assert(rho.count == 32)
        assert(K.count == 32)
        assert(tr.count == 64)
        assert(s1.n == self.l)
        assert(s2.n == self.k)
        let bitPackLength = 1 << (Dilithium.D - 1)
        // Pre-size sk so appends never reallocate (and abandon partial copies of the secret
        // key), and wipe each packed secret polynomial once it has been appended.
        var sk: Bytes = []
        sk.reserveCapacity(self.skSize)
        sk += rho
        sk += K
        sk += tr
        for i in 0 ..< self.l {
            var chunk = Dilithium.BitPack(s1.polynomial[i], self.eta, self.eta)
            sk += chunk
            ConstantTime.wipe(&chunk)
        }
        for i in 0 ..< self.k {
            var chunk = Dilithium.BitPack(s2.polynomial[i], self.eta, self.eta)
            sk += chunk
            ConstantTime.wipe(&chunk)
        }
        for i in 0 ..< self.k {
            var chunk = Dilithium.BitPack(t0.polynomial[i], bitPackLength - 1, bitPackLength)
            sk += chunk
            ConstantTime.wipe(&chunk)
        }
        return sk
    }

    // [FIPS 204] - Algorithm 25
    func skDecode(_ sk: Bytes) -> (rho: Bytes, K: Bytes, tr: Bytes, s1: DilithiumVector, s2: DilithiumVector, t0: DilithiumVector) {
        assert(sk.count == 128 + 32 * ((self.l + self.k) * Dilithium.bitlen(2 * self.eta) + self.k * Dilithium.D))
        let bitPackLength = 1 << (Dilithium.D - 1)
        var skSlice = sk.sliced()
        let rho = skSlice.next(32)
        let K = skSlice.next(32)
        let tr = skSlice.next(64)
        let l1 = (Dilithium.bitlen(2 * self.eta)) << 5
        var s1 = DilithiumVector(self.l)
        for i in 0 ..< self.l {
            var chunk = skSlice.next(l1)
            s1.polynomial[i] = Dilithium.BitUnpack(chunk, self.eta, self.eta)
            ConstantTime.wipe(&chunk)
        }
        var s2 = DilithiumVector(self.k)
        for i in 0 ..< self.k {
            var chunk = skSlice.next(l1)
            s2.polynomial[i] = Dilithium.BitUnpack(chunk, self.eta, self.eta)
            ConstantTime.wipe(&chunk)
        }
        let l2 = Dilithium.D << 5
        var t0 = DilithiumVector(self.k)
        for i in 0 ..< self.k {
            var chunk = skSlice.next(l2)
            t0.polynomial[i] = Dilithium.BitUnpack(chunk, bitPackLength - 1, bitPackLength)
            ConstantTime.wipe(&chunk)
        }
        return (rho, K, tr, s1, s2, t0)
    }

    // [FIPS 204] - Algorithm 26
    func sigEncode(_ cTilde: Bytes, _ z: DilithiumVector, _ h: DilithiumVector) -> Bytes {
        assert(cTilde.count == self.lambda / 4)
        assert(z.n == self.l)
        assert(h.n == self.k)
        var sigma = cTilde
        for i in 0 ..< self.l {
            sigma += Dilithium.BitPack(z.polynomial[i], self.gamma1 - 1, self.gamma1)
        }
        sigma += HintBitPack(h)
        return sigma
    }

    // [FIPS 204] - Algorithm 27
    func sigDecode(_ sigma: Bytes) -> (c: Bytes, z: DilithiumVector, h: DilithiumVector?) {
        assert(sigma.count == self.lambda / 4 + 32 * self.l * (1 + Dilithium.bitlen(self.gamma1 - 1)) + self.omega + self.k)
        var sigmaSlice = sigma.sliced()
        let cTilde = sigmaSlice.next(self.lambda >> 2)
        var z = DilithiumVector(self.l)
        let l = (1 + Dilithium.bitlen(self.gamma1 - 1)) << 5
        for i in 0 ..< self.l {
            z.polynomial[i] = Dilithium.BitUnpack(sigmaSlice.next(l), self.gamma1 - 1, self.gamma1)
        }
        let h = HintBitUnpack(sigmaSlice.next(self.omega + self.k))
        return (cTilde, z, h)
    }

    // [FIPS 204] - Algorithm 28
    func w1Encode(_  w1: DilithiumVector) -> Bytes {
        assert(w1.n == self.k)
        var w1Hat: Bytes = []
        let l = (Dilithium.Q - 1) / (self.gamma2 << 1) - 1
        for i in 0 ..< self.k {
            w1Hat += Dilithium.SimpleBitPack(w1.polynomial[i], l)
        }
        return w1Hat
    }

    // [FIPS 204] - Algorithm 29
    func SampleInBall(_ rho: Bytes) -> DilithiumPolynomial {
        // lambda / 4 bytes, as a shift so this routine stays division-free in Debug builds.
        assert(rho.count == self.lambda >> 2)
        let xof = XOF(.XOF256, rho)
        let signs = xof.read(8)
        var sign = UInt(0)
        for i in 0 ..< 8 {
            sign |= (UInt(signs[i]) << (i * 8))
        }
        var c = [Int](repeating: 0, count: 256)
        for i in 256 - self.tau ..< 256 {
            var j = 0
            while true {
                let x = xof.read(1)
                if x[0] <= i {
                    j = Int(x[0])
                    break
                }
            }
            c[i] = c[j]
            // +1 or -1 from the sign bit without a branch.
            c[j] = 1 - 2 * Int(sign & 1)
            sign >>= 1
        }
        return DilithiumPolynomial(c)
    }
    
    // [FIPS 204] - Algorithm 30
    static func RejNTTPoly(_ rho: Bytes) -> DilithiumPolynomial {
        assert(rho.count == 34)
        var aHat = DilithiumPolynomial()
        let xof = XOF(.XOF128, rho)
        var j = 0
        while j < 256 {
            aHat.coef[j] = Dilithium.CoeffFromThreeBytes(xof.read(3))
            if aHat.coef[j] != Dilithium.BLANK {
                j += 1
            }
        }
        return aHat
    }

    // [FIPS 204] - Algorithm 31
    func RejBoundedPoly(_ rho: Bytes) -> DilithiumPolynomial {
        assert(rho.count == 66)
        var a = [Int](repeating: 0, count: 256)
        let xof = XOF(.XOF256, rho)
        // Reuse one secret output byte buffer instead of allocating (and abandoning) one per read.
        var z = Bytes(repeating: 0, count: 1)
        defer { ConstantTime.wipe(&z) }
        var j = 0
        while j < 256 {
            xof.read(&z)
            let z0 = CoeffFromHalfByte(z[0] & 0xf)
            let z1 = CoeffFromHalfByte(z[0] >> 4)
            if z0 != Dilithium.BLANK {
                a[j] = z0
                j += 1
            }
            if z1 != Dilithium.BLANK && j < 256 {
                a[j] = z1
                j += 1
            }
        }
        return DilithiumPolynomial(a)
    }
    
    // [FIPS 204] - Algorithm 32
    func ExpandA(_ rho: Bytes) -> DilithiumMatrix {
        assert(rho.count == 32)
        var A = DilithiumMatrix(self.k, self.l)
        for r in 0 ..< self.k {
            for s in 0 ..< self.l {
                let rho1 = rho + [Byte(s)] + [Byte(r)]
                A.vector[r].polynomial[s] = Dilithium.RejNTTPoly(rho1)
            }
        }
        return A
    }

    // [FIPS 204] - Algorithm 33
    func ExpandS(_ rho: Bytes) -> (s1: DilithiumVector, s2: DilithiumVector) {
        assert(rho.count == 64)
        var s1 = DilithiumVector(self.l)
        for r in 0 ..< self.l {
            var seed = rho + [Byte(r), 0]
            s1.polynomial[r] = RejBoundedPoly(seed)
            ConstantTime.wipe(&seed)
        }
        var s2 = DilithiumVector(self.k)
        for r in 0 ..< self.k {
            var seed = rho + [Byte(r + self.l), 0]
            s2.polynomial[r] = RejBoundedPoly(seed)
            ConstantTime.wipe(&seed)
        }
        return (s1, s2)
    }
    
    // [FIPS 204] - Algorithm 34
    func ExpandMask(_ rho: Bytes, _ my: Int) -> DilithiumVector {
        assert(rho.count == 64)
        assert(my >= 0)
        var y = DilithiumVector(self.l)
        let c = 1 + Dilithium.bitlen(self.gamma1 - 1)
        for r in 0 ..< self.l {
            var seed = rho + [Byte((my + r) & 0xff), Byte((my + r) >> 8)]
            var v = XOF(.XOF256, seed).read(c << 5)
            y.polynomial[r] = Dilithium.BitUnpack(v, self.gamma1 - 1, self.gamma1)
            ConstantTime.wipe(&seed)
            ConstantTime.wipe(&v)
        }
        return y
    }

    // [FIPS 204] - Algorithm 35
    // Branch-free: r1 = floor((r+ + 2^(d-1) - 1) / 2^d) and r0 = r+ - r1 * 2^d, which is
    // r+ mod± 2^d in (-2^(d-1), 2^(d-1)] (pq-crystals reference `power2round`).
    // t0 is part of the secret key, so the upstream compare-and-branch is avoided.
    static func Power2Round(_ r: Int) -> (r1: Int, r0: Int) {
        let rp = Dilithium.modQ(r)
        let r1 = (rp + (1 << (Dilithium.D - 1)) - 1) >> Dilithium.D
        return (r1, rp - (r1 << Dilithium.D))
    }
    
    // DilithiumPolynomial version
    static func Power2Round(_ r: DilithiumPolynomial) -> (p1: DilithiumPolynomial, p0: DilithiumPolynomial) {
        var p1 = DilithiumPolynomial()
        var p0 = DilithiumPolynomial()
        for i in 0 ..< 256 {
            (p1.coef[i], p0.coef[i]) = Dilithium.Power2Round(r.coef[i])
        }
        return (p1, p0)
    }

    static func Power2Round(_ r: DilithiumVector) -> (v1: DilithiumVector, v0: DilithiumVector) {
        var v1 = DilithiumVector(r.n)
        var v0 = DilithiumVector(r.n)
        for i in 0 ..< r.n {
            (v1.polynomial[i], v0.polynomial[i]) = Dilithium.Power2Round(r.polynomial[i])
        }
        return (v1, v0)
    }

    // Decompose constants from the pq-crystals reference implementation (`ref/rounding.c`,
    // `decompose`). They replace a run-time division by 2 * gamma2 and secret-dependent
    // branches with multiply-shift arithmetic; equivalence with the FIPS 204 definition
    // is checked exhaustively over all r+ in 0..<Q in ConstantTimeArithmeticTests.

    /// gamma2 = (Q - 1) / 88 (ML-DSA-44), giving m = (Q - 1) / (2 * gamma2) = 44 high-bit values.
    static let gamma2Q88 = (Dilithium.Q - 1) / 88
    /// gamma2 = (Q - 1) / 32 (ML-DSA-65 and ML-DSA-87), giving m = 16 high-bit values.
    static let gamma2Q32 = (Dilithium.Q - 1) / 32
    /// First step for both parameter sets: ceil(r+ / 2^7), since 2 * gamma2 is a multiple of 2^7.
    static let decomposePreShift = 7
    static let decomposePreBias = (1 << decomposePreShift) - 1
    /// Barrett-style multiplier and shift approximating division by (2 * gamma2) / 2^7 = 4092.
    static let decomposeQ32Multiplier = 1025
    static let decomposeQ32Shift = 22
    /// Barrett-style multiplier and shift approximating division by (2 * gamma2) / 2^7 = 1488.
    static let decomposeQ88Multiplier = 11275
    static let decomposeQ88Shift = 24
    /// Exact Barrett reduction constants for `modQ` (see its comment): Q^2 is a multiple of Q
    /// that lifts every input |x| < Q^2 into [0, 2 * Q^2).
    static let barrettBias = Dilithium.Q * Dilithium.Q
    /// Lifted inputs are below 2 * Q^2 < 2^47.
    static let barrettInputBits = 47
    /// Input bits + bits of Q (23): the shift that makes the reciprocal exact.
    static let barrettShift = barrettInputBits + (Int.bitWidth - Dilithium.Q.leadingZeroBitCount)
    /// ceil(2^70 / Q); `ConstantTimeArithmeticTests` checks M * Q - 2^70 is in [0, Q).
    static let barrettMultiplier: UInt64 = 140_875_044_847_699
    /// floor(b / 5) == (b * 205) >> 10 for 0 <= b < 15 (pq-crystals `rej_eta`).
    static let halfByteDiv5Multiplier = 205
    static let halfByteDiv5Shift = 10
    /// Largest valid r1 (m - 1); the wrap-around value m maps back to 0 (FIPS 204 Algorithm 36).
    static let decomposeQ32MaxHigh = (Dilithium.Q - 1) / (2 * gamma2Q32) - 1
    static let decomposeQ88MaxHigh = (Dilithium.Q - 1) / (2 * gamma2Q88) - 1

    // [FIPS 204] - Algorithm 36
    func Decompose(_ r: Int) -> (r1: Int, r0: Int) {
        let rp = Dilithium.modQ(r)
        var r1 = (rp + Dilithium.decomposePreBias) >> Dilithium.decomposePreShift
        switch self.gamma2 {  // public parameter-set constant, not secret data
        case Dilithium.gamma2Q32:
            r1 = (r1 * Dilithium.decomposeQ32Multiplier + (1 << (Dilithium.decomposeQ32Shift - 1)))
                >> Dilithium.decomposeQ32Shift
            // m = 16 is a power of two, so masking maps the wrap-around value 16 to 0.
            r1 &= Dilithium.decomposeQ32MaxHigh
        case Dilithium.gamma2Q88:
            r1 = (r1 * Dilithium.decomposeQ88Multiplier + (1 << (Dilithium.decomposeQ88Shift - 1)))
                >> Dilithium.decomposeQ88Shift
            // Map the wrap-around value 44 to 0 without branching.
            r1 ^= ConstantTime.signMask(Dilithium.decomposeQ88MaxHigh - r1) & r1
        default:
            preconditionFailure("Unsupported ML-DSA gamma2")
        }
        var r0 = rp - r1 * (self.gamma2 << 1)
        // Centre r0: when r0 > (Q - 1) / 2 (the wrap-around case), subtract Q.
        r0 -= ConstantTime.signMask(Dilithium.Q2 - r0) & Dilithium.Q
        return (r1, r0)
    }
    
    // [FIPS 204] - Algorithm 37
    func HighBits(_ r: Int) -> Int {
        return Decompose(r).r1
    }
    
    // DilithiumPolynomial version
    func HighBits(_ r: DilithiumPolynomial) -> DilithiumPolynomial {
        var x = [Int](repeating: 0, count: 256)
        for i in 0 ..< 256 {
            x[i] = HighBits(r.coef[i])
        }
        return DilithiumPolynomial(x)
    }

    // DilithiumVector version
    func HighBits(_ r: DilithiumVector) -> DilithiumVector {
        var x = DilithiumVector(r.n)
        for i in 0 ..< x.n {
            x.polynomial[i] = HighBits(r.polynomial[i])
        }
        return x
    }

    // [FIPS 204] - Algorithm 38
    func LowBits(_ r: Int) -> Int {
        return Decompose(r).r0
    }
    
    // DilithiumPolynomial version
    func LowBits(_ r: DilithiumPolynomial) -> DilithiumPolynomial {
        var x = [Int](repeating: 0, count: 256)
        for i in 0 ..< 256 {
            x[i] = LowBits(r.coef[i])
        }
        return DilithiumPolynomial(x)
    }

    // DilithiumVector version
    func LowBits(_ r: DilithiumVector) -> DilithiumVector {
        var x = DilithiumVector(r.n)
        for i in 0 ..< x.n {
            x.polynomial[i] = LowBits(r.polynomial[i])
        }
        return x
    }

    // [FIPS 204] - Algorithm 39
    func MakeHint(_ z: Int, _ r: Int) -> Int {
        return ConstantTime.isNonZero(HighBits(r) ^ HighBits(r + z))
    }

    // DilithiumPolynomial version
    func MakeHint(_ h: DilithiumPolynomial, _ r: DilithiumPolynomial) -> DilithiumPolynomial {
        var x = [Int](repeating: 0, count: 256)
        for i in 0 ..< 256 {
            x[i] = MakeHint(h.coef[i], r.coef[i])
        }
        return DilithiumPolynomial(x)
    }
    
    // DilithiumVector version
    func MakeHint(_ h: DilithiumVector, _ r: DilithiumVector) -> DilithiumVector {
        var x = DilithiumVector(r.n)
        for i in 0 ..< r.n {
            x.polynomial[i] = MakeHint(h.polynomial[i], r.polynomial[i])
        }
        return x
    }

    // [FIPS 204] - Algorithm 40
    func UseHint(_ h: Int, _ r: Int) -> Int {
        assert(h == 0 || h == 1)
        let m = (Dilithium.Q - 1) / (self.gamma2 << 1)
        let (r1, r0) = Decompose(r)
        if h == 1 && r0 > 0 {
            return Dilithium.mod(r1 + 1, m)
        } else if h == 1 && r0 <= 0 {
            return Dilithium.mod(r1 - 1, m)
        } else {
            return r1
        }
    }

    // DilithiumPolynomial version
    func UseHint(_ h: DilithiumPolynomial, _ r: DilithiumPolynomial) -> DilithiumPolynomial {
        var x = [Int](repeating: 0, count: 256)
        for i in 0 ..< 256 {
            x[i] = UseHint(h.coef[i], r.coef[i])
        }
        return DilithiumPolynomial(x)
    }

    // DilithiumVector version
    func UseHint(_ h: DilithiumVector, _ r: DilithiumVector) -> DilithiumVector {
        var x = DilithiumVector(r.n)
        for i in 0 ..< r.n {
            x.polynomial[i] = UseHint(h.polynomial[i], r.polynomial[i])
        }
        return x
    }

}
