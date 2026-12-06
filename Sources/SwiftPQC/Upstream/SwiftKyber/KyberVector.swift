//
//  KyberVector.swift
//  SwiftKyber
//
//  Created by Leif Ibsen on 10/10/2023.
//

// KyberVector of polynomials
struct KyberVector: Equatable, Sendable {
    
    var polynomials: [KyberPolynomial]
    let n: Int
    
    init(_ n: Int) {
        self.polynomials = [KyberPolynomial](repeating: KyberPolynomial(), count: n)
        self.n = n
    }
    
    func Compress(_ d: Int) -> KyberVector {
        var x = KyberVector(self.n)
        for i in 0 ..< x.n {
            x[i] = self[i].Compress(d)
        }
        return x
    }

    func Decompress(_ d: Int) -> KyberVector {
        var x = KyberVector(self.n)
        for i in 0 ..< x.n {
            x[i] = self[i].Decompress(d)
        }
        return x
    }
    
    func ByteEncode(_ d: Int) -> Bytes {
        assert(0 < d && d <= 12)
        var x: Bytes = []
        for i in 0 ..< self.n {
            x += self[i].ByteEncode(d)
        }
        return x
    }

    static func ByteDecode(_ x: Bytes, _ d: Int) -> KyberVector {
        let step = d << 5
        let n = x.count / step
        var v = KyberVector(n)
        var from = 0
        for i in 0 ..< n {
            v[i] = KyberPolynomial(Kyber.ByteDecode(Bytes(x[from ..< from + step]), d))
            from += step
        }
        return v
    }

    // Number Theoretic Transform
    func NTT() -> KyberVector {
        var v = KyberVector(self.n)
        for i in 0 ..< self.n {
            v[i] = self[i].NTT()
        }
        return v
    }

    // Inverse Number Theoretic Transform
    func INTT() -> KyberVector {
        var v = KyberVector(self.n)
        for i in 0 ..< self.n {
            v[i] = self[i].INTT()
        }
        return v
    }

    // v1 + v2
    static func +(_ v1: KyberVector, _ v2: KyberVector) -> KyberVector {
        assert(v1.n == v2.n)
        var sum = KyberVector(v1.n)
        for i in 0 ..< sum.n {
            sum[i] = v1[i] + v2[i]
        }
        return sum
    }

    // v1 o v2
    static func *(_ v1: KyberVector, _ v2: KyberVector) -> KyberPolynomial {
        assert(v1.n == v2.n)
        var pol = KyberPolynomial()
        for i in 0 ..< v1.n {
            pol += v1[i] * v2[i]
        }
        return pol
    }

}

extension KyberVector {
    
    subscript(i: Int) -> KyberPolynomial {
        get {
            return self.polynomials[i]
        }
        set {
            self.polynomials[i] = newValue
        }
    }
}
