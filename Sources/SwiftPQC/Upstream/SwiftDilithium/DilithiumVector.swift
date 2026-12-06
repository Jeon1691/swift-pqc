//
//  DilithiumVector.swift
//  SwiftDilithium
//
//  Created by Leif Ibsen on 16/11/2023.
//

struct DilithiumVector: Equatable, Sendable {
        
    var polynomial: [DilithiumPolynomial]
    let n: Int

    init(_ n: Int) {
        self.polynomial = [DilithiumPolynomial](repeating: DilithiumPolynomial(), count: n)
        self.n = n
    }

    /// Best-effort zeroization of every secret polynomial in place (SwiftPQC local patch).
    mutating func wipe() {
        for i in self.polynomial.indices {
            self.polynomial[i].wipe()
        }
    }

    // Number Theoretic Transform
    func NTT() -> DilithiumVector {
        var v = DilithiumVector(self.n)
        for i in 0 ..< self.n {
            v[i] = self[i].NTT()
        }
        return v
    }

    // Inverse Number Theoretic Transform
    func INTT() -> DilithiumVector {
        var v = DilithiumVector(self.n)
        for i in 0 ..< self.n {
            v[i] = self[i].INTT()
        }
        return v
    }

    func modPMQ() -> DilithiumVector {
        var v = DilithiumVector(self.n)
        for i in 0 ..< self.n {
            v[i] = self[i].modPMQ()
        }
        return v
    }

    func OneCount() -> Int {
        var x = 0
        for i in 0 ..< self.n {
            x += self[i].OneCount()
        }
        return x
    }

    func checkNorm(_ limit: Int) -> Bool {
        for i in 0 ..< self.n {
            if self[i].checkNorm(limit) {
                return true
            }
        }
        return false
    }

    // v1 + v2
    static func +(_ v1: DilithiumVector, _ v2: DilithiumVector) -> DilithiumVector {
        assert(v1.n == v2.n)
        var sum = DilithiumVector(v1.n)
        for i in 0 ..< sum.n {
            sum[i] = v1[i] + v2[i]
        }
        return sum
    }

    // -v
    static prefix func -(v: DilithiumVector) -> DilithiumVector {
        var x = DilithiumVector(v.n)
        for i in 0 ..< v.n {
            x[i] = -v[i]
        }
        return x
    }

    // v1 - v2
    static func -(_ v1: DilithiumVector, _ v2: DilithiumVector) -> DilithiumVector {
        assert(v1.n == v2.n)
        var diff = DilithiumVector(v1.n)
        for i in 0 ..< diff.n {
            diff[i] = v1[i] - v2[i]
        }
        return diff
    }

    // p * v
    static func *(_ p: DilithiumPolynomial, _ v: DilithiumVector) -> DilithiumVector {
        var x = DilithiumVector(v.n)
        for i in 0 ..< x.n {
            x[i] = p * v[i]
        }
        return x
    }

    // v * d
    static func *(_ v: DilithiumVector, _ d: Int) -> DilithiumVector {
        var x = DilithiumVector(v.n)
        for i in 0 ..< x.n {
            x[i] = v[i] * d
        }
        return x
    }

}

extension DilithiumVector {
    
    subscript(i: Int) -> DilithiumPolynomial {
        get {
            return self.polynomial[i]
        }
        set {
            self.polynomial[i] = newValue
        }
    }
}
