//
//  Kyber.swift
//  SwiftKyber
//
//  Created by Leif Ibsen on 09/10/2023.
//

struct Kyber: Sendable {
    

    // MARK: Static Methods

    /// Generates an encapsulation key and a decapsulation key along with the 64-byte seed (d || z)
    static func GenerateKeyPair(kind: KyberKind) -> (encap: KyberEncapsulationKey, decap: KyberDecapsulationKey, seed: Bytes) {
        let seed = Kyber.randomBytes(64)
        do {
            let (encap, decap) = try DeriveKeyPair(kind: kind, ikm: seed)
            return (encap, decap, seed)
        } catch {
            // Shouldn't happen
            fatalError("GenerateKeyPair inconsistency")
        }
    }
    
    /// Derives an encapsulation key and a decapsulation key based on keying material
    static func DeriveKeyPair(kind: KyberKind, ikm: Bytes) throws -> (encap: KyberEncapsulationKey, decap: KyberDecapsulationKey) {
        guard ikm.count == 64 else {
            throw KyberException.ikmSize
        }
        do {
            let kyber = Kyber(kind)
            var d = Bytes(ikm[0 ..< 32])
            var z = Bytes(ikm[32 ..< 64])
            defer {
                ConstantTime.wipe(&d)
                ConstantTime.wipe(&z)
            }
            let (encap, decap) = kyber.ML_KEMKeyGen_internal(d, z)
            return (try KyberEncapsulationKey(encap, kyber), try KyberDecapsulationKey(decap, kyber))
        } catch {
            // Shouldn't happen
            fatalError("DeriveKeyPair inconsistency")
        }
    }

    static func randomBytes(_ n: Int) -> Bytes {
        var rng = SystemRandomNumberGenerator()
        var bytes = Bytes(repeating: 0, count: n)
        for i in 0 ..< n {
            bytes[i] = UInt8.random(in: 0 ... 255, using: &rng)
        }
        return bytes
    }

    static let Q = 3329
    static let rhoSize = 32
    static let hSize = 32
    static let zSize = 32

    let k: Int
    let eta1: Int
    let eta2: Int
    let du: Int
    let dv: Int
    let ekSize: Int
    let dkSize: Int
    let ctSize: Int
    let kx384: Int
    let kx768: Int

    init(_ kind: KyberKind) {
        let param = KyberParameters.paramsFromKind(kind)
        self.k = param.k
        self.eta1 = param.eta1
        self.eta2 = param.eta2
        self.du = param.du
        self.dv = param.dv
        self.ekSize = param.ekSize
        self.dkSize = param.dkSize
        self.ctSize = param.ctSize
        self.kx384 = self.k * 384
        self.kx768 = self.k * 768
    }
    
    
    // Message digest helper functions (per-call local instances for thread safety)

    static func G(_ seed: Bytes) -> (Bytes, Bytes) {
        let sha512 = MessageDigest(.SHA3_512)
        sha512.update(seed)
        var x = sha512.digest()
        defer { ConstantTime.wipe(&x) }
        return (Bytes(x[0 ..< 32]), Bytes(x[32 ..< 64]))
    }
    
    static func H(_ seed: Bytes) -> Bytes {
        let sha256 = MessageDigest(.SHA3_256)
        sha256.update(seed)
        return sha256.digest()
    }
    
    static func J(_ seed: Bytes) -> Bytes {
        let shake256 = SHAKE(.SHAKE256)
        shake256.update(seed)
        return shake256.digest(32)
    }

    static func PRF(_ seed: Bytes, _ N: Byte, _ eta: Int) -> Bytes {
        assert(seed.count == 32)
        let shake256 = SHAKE(.SHAKE256)
        var input = seed + [N]
        defer { ConstantTime.wipe(&input) }
        shake256.update(input)
        return shake256.digest(eta << 6)
    }

    
    // Compression and decompression
    
    /// Division-free Compress_d(x) = round((2^d / q) * x) mod 2^d.
    /// Verified bit-exact across all x in 0..<3329 and d in 1..<12.
    static func Compress(_ x: Int, _ d: Int) -> Int {
        assert(0 <= x && x < Kyber.Q)
        assert(0 < d && d < 12)
        let numerator = (x << d) + 1664
        return ((numerator * 20_642_679) >> 36) & ((1 << d) - 1)
    }
    
    /// Branch-free Decompress_d(y) = round((q / 2^d) * y), computed as
    /// floor((q * y + 2^(d-1)) / 2^d). The upstream version branched on the low bit of
    /// q * y, which during decapsulation re-encryption is a secret-dependent branch on the
    /// decrypted message m' (the "clangover" timing class).
    /// Verified bit-exact across all y in 0..<2^d and d in 1..<12.
    static func Decompress(_ y: Int, _ d: Int) -> Int {
        assert(0 <= y && y < 1 << d)
        assert(0 < d && d < 12)
        return ((y * Kyber.Q) + (1 << (d - 1))) >> d
    }

    // [FIPS203] - Algorithm 5
    static func ByteEncode(_ F: [Int], _ d: Int) -> Bytes {
        assert(0 < d && d <= 12)
        assert(F.count == 256)
        var x = Bytes(repeating: 0, count: d << 5)
        var id = 0
        for i in 0 ..< 256 {
            for j in 0 ..< d {
                // Direct bit extraction: a `? 1 : 0` here compiles to a branch on secret
                // key / message bits in unoptimized builds.
                let bit = Byte(truncatingIfNeeded: (F[i] >> j) & 1)
                x[(id + j) >> 3] |= bit << ((id + j) & 0x7)
            }
            id += d
        }
        return x
    }

    // [FIPS203] - Algorithm 6
    static func ByteDecode(_ B: Bytes, _ d: Int) -> [Int] {
        assert(0 < d && d <= 12)
        assert(B.count == d * 32)
        var F = [Int](repeating: 0, count: 256)
        var id = 0
        for i in 0 ..< 256 {
            for j in 0 ..< d {
                F[i] |= (Int(B[(id + j) >> 3] >> ((id + j) & 0x7)) & 1) << j
            }
            id += d
        }
        if d == 12 {
            for i in 0 ..< 256 {
                F[i] = Kyber.reduceModQ(F[i])
            }
        }
        return F
    }

    // [FIPS203] - Algorithm 7
    static func SampleNTT(_ B: Bytes) -> KyberPolynomial {
        assert(B.count == 34)
        let xof = XOF(.XOF128, B)
        var a = [Int](repeating: 0, count: 256)
        var j = 0
        let bufferSize = 504 // 3 * SHAKE128 buffer size
        var xofBuffer = Bytes(repeating: 0, count: bufferSize)
        var xofIndex = bufferSize
        while j < 256 {
            if xofIndex == bufferSize {
                xof.read(&xofBuffer)
                xofIndex = 0
            }
            let b0 = Int(xofBuffer[xofIndex])
            let b1 = Int(xofBuffer[xofIndex + 1])
            let b2 = Int(xofBuffer[xofIndex + 2])
            xofIndex += 3
            let d1 = b0 + (b1 & 0xf) << 8
            let d2 = b1 >> 4 + b2 << 4
            if d1 < Kyber.Q {
                a[j] = d1
                j += 1
            }
            if d2 < Kyber.Q && j < 256 {
                a[j] = d2
                j += 1
            }
        }
        return KyberPolynomial(a)
    }

    // [FIPS203] - Algorithm 8
    static func SamplePolyCBD(_ B: Bytes, _ eta: Int) -> KyberPolynomial {
        assert(B.count == eta * 64)
        // Hamming weights use `nonzeroBitCount` (a branch-free, table-free bit count) rather
        // than a lookup table indexed by secret PRF output bits.
        var f = [Int](repeating: 0, count: 256)
        var x: Byte
        var y: Byte
        var bitNo = 0
        if eta == 2 {
            for i in 0 ..< 256 {
                let byteNo = bitNo >> 3
                switch bitNo & 0x7 {
                case 0:
                    x = B[byteNo] & 0x3
                    y = (B[byteNo] >> 2) & 0x3
                case 4:
                    x = (B[byteNo] >> 4) & 0x3
                    y = (B[byteNo] >> 6) & 0x3
                default:
                    fatalError("SamplePolyCBD inconsistency")
                }
                bitNo += 4
                f[i] = Kyber.subModQ(x.nonzeroBitCount, y.nonzeroBitCount)
            }
        } else {
            assert(eta == 3)
            for i in 0 ..< 256 {
                let byteNo = bitNo >> 3
                switch bitNo & 0x7 {
                case 0:
                    x = B[byteNo] & 0x7
                    y = (B[byteNo] >> 3) & 0x7
                case 2:
                    x = (B[byteNo] >> 2) & 0x7
                    y = (B[byteNo] >> 5) & 0x7
                case 4:
                    x = (B[byteNo] >> 4) & 0x7
                    y = (B[byteNo] >> 7) & 0x1 | ((B[byteNo + 1] & 0x3) << 1)
                case 6:
                    x = (B[byteNo] >> 6) & 0x3 | ((B[byteNo + 1] & 0x1) << 2)
                    y = (B[byteNo + 1] >> 1) & 0x7
                default:
                    fatalError("SamplePolyCBD inconsistency")
                }
                bitNo += 6
                f[i] = Kyber.subModQ(x.nonzeroBitCount, y.nonzeroBitCount)
            }
        }
        return KyberPolynomial(f)
    }

    /// SamplePolyCBD(PRF(seed, N), eta) that wipes the secret PRF output (SwiftPQC local patch).
    static func SamplePolyCBDFromPRF(_ seed: Bytes, _ N: Byte, _ eta: Int) -> KyberPolynomial {
        var prfOutput = Kyber.PRF(seed, N, eta)
        defer { ConstantTime.wipe(&prfOutput) }
        return Kyber.SamplePolyCBD(prfOutput, eta)
    }

    // [FIPS203] - Algorithm 13
    func K_PKEKeyGen(_ d: Bytes) -> (ekPKE: Bytes, dkPKE: Bytes) {
        assert(d.count == 32)
        var gInput = d + [Byte(self.k)]
        let rho: Bytes
        var sigma: Bytes
        (rho, sigma) = Kyber.G(gInput)
        ConstantTime.wipe(&gInput)
        defer { ConstantTime.wipe(&sigma) }
        var N = Byte(0)
        var Ahat = KyberMatrix(self.k)
        for i in 0 ..< self.k {
            for j in 0 ..< self.k {
                Ahat.vectors[i].polynomials[j] = Kyber.SampleNTT(rho + [Byte(j), Byte(i)])
            }
        }
        var s = KyberVector(self.k)
        for i in 0 ..< self.k {
            s.polynomials[i] = Kyber.SamplePolyCBDFromPRF(sigma, N, self.eta1)
            N += 1
        }
        var e = KyberVector(self.k)
        for i in 0 ..< self.k {
            e.polynomials[i] = Kyber.SamplePolyCBDFromPRF(sigma, N, self.eta1)
            N += 1
        }
        var sHat = s.NTT()
        var eHat = e.NTT()
        defer {
            s.wipe()
            e.wipe()
            sHat.wipe()
            eHat.wipe()
        }
        let tHat = Ahat * sHat + eHat
        let ekPKE = tHat.ByteEncode(12) + rho
        let dkPKE = sHat.ByteEncode(12)
        return (ekPKE, dkPKE)
    }
    
    //  [FIPS203] - Algorithm 14
    func K_PKEEncrypt(_ ekPKE: Bytes, _ m: Bytes, _ r: Bytes) -> Bytes {
        assert(ekPKE.count == self.kx384 + 32)
        assert(m.count == 32)
        assert(r.count == 32)
        var N = Byte(0)
        let tHat = KyberVector.ByteDecode(ekPKE, 12)
        let rho = ekPKE[self.kx384 ..< self.kx384 + 32]
        
        // A hat transposed
        var AhatT = KyberMatrix(self.k)
        for i in 0 ..< self.k {
            for j in 0 ..< self.k {
                AhatT.vectors[j].polynomials[i] = Kyber.SampleNTT(rho + [Byte(j), Byte(i)])
            }
        }
        var y = KyberVector(self.k)
        for i in 0 ..< self.k {
            y.polynomials[i] = Kyber.SamplePolyCBDFromPRF(r, N, self.eta1)
            N += 1
        }
        var e1 = KyberVector(self.k)
        for i in 0 ..< self.k {
            e1.polynomials[i] = Kyber.SamplePolyCBDFromPRF(r, N, self.eta2)
            N += 1
        }
        var e2 = Kyber.SamplePolyCBDFromPRF(r, N, self.eta2)
        var yHat = y.NTT()
        var u = (AhatT * yHat).INTT() + e1
        var mBits = KyberPolynomial.ByteDecode(m, 1)
        var my = mBits.Decompress(1)
        var v = (tHat * yHat).INTT() + e2 + my
        defer {
            y.wipe()
            e1.wipe()
            e2.wipe()
            yHat.wipe()
            u.wipe()
            mBits.wipe()
            my.wipe()
            v.wipe()
        }
        let c1 = u.Compress(self.du).ByteEncode(self.du)
        let c2 = v.Compress(self.dv).ByteEncode(self.dv)
        return c1 + c2
    }

    //  [FIPS203] - Algorithm 15
    func K_PKEDecrypt(_ dkPKE: Bytes, _ c: Bytes) -> Bytes {
        assert(dkPKE.count == self.kx384)
        assert(c.count == (self.du * self.k + self.dv) * 32)
        let c1 = Bytes(c[0 ..< self.du * self.k << 5])
        let c2 = Bytes(c[self.du * self.k << 5 ..< (self.du * self.k + self.dv) << 5])
        let u = KyberVector.ByteDecode(c1, self.du).Decompress(self.du)
        let v = KyberPolynomial.ByteDecode(c2, self.dv).Decompress(self.dv)
        var sHat = KyberVector.ByteDecode(dkPKE, 12)
        var w = v - (sHat * u.NTT()).INTT()
        var wCompressed = w.Compress(1)
        defer {
            sHat.wipe()
            w.wipe()
            wCompressed.wipe()
        }
        return wCompressed.ByteEncode(1)
    }

    // [FIPS203] - Algorithm 16
    func ML_KEMKeyGen_internal(_ d: Bytes, _ z: Bytes) -> (Bytes, Bytes) {
        assert(d.count == 32)
        assert(z.count == 32)
        var pke = K_PKEKeyGen(d)
        defer { ConstantTime.wipe(&pke.dkPKE) }
        // dk = dkPKE || ek || H(ek) || z, assembled into pre-sized storage so no partial
        // copies of the secret key are left behind by intermediate concatenations.
        var dk: Bytes = []
        dk.reserveCapacity(self.dkSize)
        dk += pke.dkPKE
        dk += pke.ekPKE
        dk += Kyber.H(pke.ekPKE)
        dk += z
        return (pke.ekPKE, dk)
    }

    // [FIPS203] - Algorithm 17
    func ML_KEMEncaps_internal(_ ek: Bytes, _ m: Bytes) -> (Bytes, Bytes) {
        assert(ek.count == self.kx384 + 32)
        assert(m.count == 32)
        var gInput = m + Kyber.H(ek)
        let K: Bytes
        var r: Bytes
        (K, r) = Kyber.G(gInput)
        defer {
            ConstantTime.wipe(&gInput)
            ConstantTime.wipe(&r)
        }
        return (K, K_PKEEncrypt(ek, m, r))
    }

    // [FIPS203] - Algorithm 18
    func ML_KEMDecaps_internal(_ dk: Bytes, _ c: Bytes) -> Bytes {
        assert(dk.count == self.kx768 + 96)
        assert(c.count == (self.du * self.k + self.dv) * 32)
        let dkPKE = dk[0 ..< self.kx384]
        let ekPKE = dk[self.kx384 ..< self.kx768 + 32]
        let h = dk[self.kx768 + 32 ..< self.kx768 + 64]
        let z = dk[self.kx768 + 64 ..< self.kx768 + 96]
        var dkPKECopy = Bytes(dkPKE)
        var m1 = K_PKEDecrypt(dkPKECopy, c)
        ConstantTime.wipe(&dkPKECopy)
        var gInput = m1 + h
        var K1: Bytes
        var r1: Bytes
        (K1, r1) = Kyber.G(gInput)
        var jInput: Bytes = z + c
        var K = Kyber.J(jInput)
        defer {
            ConstantTime.wipe(&m1)
            ConstantTime.wipe(&gInput)
            ConstantTime.wipe(&K1)
            ConstantTime.wipe(&r1)
            ConstantTime.wipe(&jInput)
            ConstantTime.wipe(&K)
        }
        // c1 is a deterministic function of m', so it is as sensitive as m' itself.
        var c1 = K_PKEEncrypt(Bytes(ekPKE), m1, r1)
        defer { ConstantTime.wipe(&c1) }
        let mask = ConstantTime.equalMask(c, c1)
        return ConstantTime.select(mask: mask, ifTrue: K1, ifFalse: K)
    }

    // [FIPS203] - Algorithm 19
    func ML_KEMKeyGen() -> (K: Bytes, c: Bytes) {
        var d = Kyber.randomBytes(32)
        var z = Kyber.randomBytes(32)
        defer {
            ConstantTime.wipe(&d)
            ConstantTime.wipe(&z)
        }
        return ML_KEMKeyGen_internal(d, z)
    }

    // [FIPS203] - Algorithm 20
    func ML_KEMEncaps(_ ek: Bytes) -> (K: Bytes, ct: Bytes) {
        var m = Kyber.randomBytes(32)
        defer { ConstantTime.wipe(&m) }
        return ML_KEMEncaps_internal(ek, m)
    }

    // [FIPS203] - Algorithm 21
    func ML_KEMDecaps(_ dk: Bytes, _ c: Bytes) -> Bytes {
        return ML_KEMDecaps_internal(dk, c)
    }

    // Constant-time comparison of c1 and c2
    func Equal(_ c1: Bytes, _ c2: Bytes) -> Bool {
        return ConstantTime.equal(c1, c2)
    }
 
    
    // Arithmetic modulo Kyber.Q (conditional corrections use sign masks, not branches)
    
    // Addition modulo Kyber.Q
    static func addModQ(_ a: Int, _ b: Int) -> Int {
        assert(0 <= a && a < Kyber.Q)
        assert(0 <= b && b < Kyber.Q)
        let x = a + b - Kyber.Q
        return x + (ConstantTime.signMask(x) & Kyber.Q)
    }
    
    // Subtraction modulo Kyber.Q
    static func subModQ(_ a: Int, _ b: Int) -> Int {
        assert(0 <= a && a < Kyber.Q)
        assert(0 <= b && b < Kyber.Q)
        let x = a - b
        return x + (ConstantTime.signMask(x) & Kyber.Q)
    }
    
    // Barrett reduction stuff
    static let bq = (1 << 32) / Kyber.Q

    // Reduce modulo Kyber.Q using Barrett reduction
    static func reduceModQ(_ x: Int) -> Int {
        assert(0 <= x && x < Kyber.Q * Kyber.Q)
        let t = x - ((x * bq) >> 32) * Kyber.Q - Kyber.Q
        return t + (ConstantTime.signMask(t) & Kyber.Q)
    }

}
