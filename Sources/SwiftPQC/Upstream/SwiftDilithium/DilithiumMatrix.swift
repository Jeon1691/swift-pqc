//
//  DilithiumMatrix.swift
//  SwiftDilithium
//
//  Created by Leif Ibsen on 17/11/2023.
//

// DilithiumVector of vector of polynomials
struct DilithiumMatrix: Equatable, Sendable {
    
    var vector: [DilithiumVector]
    let r: Int
    let c: Int

    init(_ r: Int, _ c: Int) {
        self.vector = [DilithiumVector](repeating: DilithiumVector(c), count: r)
        self.r = r
        self.c = c
    }
    
    // m o v
    static func *(_ m: DilithiumMatrix, _ v: DilithiumVector) -> DilithiumVector {
        assert(m.c == v.n)
        var x = DilithiumVector(m.r)
        for i in 0 ..< m.r {
            for j in 0 ..< m.c {
                x[i] += m.vector[i][j] * v[j]
            }
        }
        return x
    }

}
