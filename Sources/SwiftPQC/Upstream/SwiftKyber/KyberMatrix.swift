//
//  KyberMatrix.swift
//  SwiftKyber
//
//  Created by Leif Ibsen on 11/10/2023.
//

// KyberVector of vector of polynomials
struct KyberMatrix: Equatable, Sendable {
    
    var vectors: [KyberVector]
    let n: Int
    
    init(_ n: Int) {
        self.vectors = [KyberVector](repeating: KyberVector(n), count: n)
        self.n = n
    }

    // m o v
    static func *(_ m: KyberMatrix, _ v: KyberVector) -> KyberVector {
        assert(m.n == v.n)
        var x = KyberVector(m.n)
        for i in 0 ..< m.n {
            for j in 0 ..< m.n {
                x.polynomials[i] += m.vectors[i][j] * v.polynomials[j]
            }
        }
        return x
    }
    
}
