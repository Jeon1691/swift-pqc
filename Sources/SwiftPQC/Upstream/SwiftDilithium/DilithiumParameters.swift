//
//  Parameters.swift
//  SwiftDilithium
//
//  Created by Leif Ibsen on 01/11/2023.
//

struct DilithiumParameters: Sendable {
    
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
    
    // Figures from [FIPS 204] section 4

    static let params: [DilithiumParameters] = [
        // ML-DSA-44 parameters
        DilithiumParameters(tau: 39, entr: 192, lambda: 128, gamma1: 1 << 17, gamma2:  95232, k: 4, l: 4, eta: 2, beta:  78, omega: 80,
                            sigSize: 2420, pkSize: 1312, skSize: 2560),
        // ML-DSA-65 parameters
        DilithiumParameters(tau: 49, entr: 225, lambda: 192, gamma1: 1 << 19, gamma2: 261888, k: 6, l: 5, eta: 4, beta: 196, omega: 55,
                            sigSize: 3309, pkSize: 1952, skSize: 4032),
        // ML-DSA-87 parameters
        DilithiumParameters(tau: 60, entr: 257, lambda: 256, gamma1: 1 << 19, gamma2: 261888, k: 8, l: 7, eta: 2, beta: 120, omega: 75,
                            sigSize: 4627, pkSize: 2592, skSize: 4896)
        ]

    static func paramsFromKind(_ kind: DilithiumKind) -> DilithiumParameters {
        return params[kind.rawValue]
    }

}
