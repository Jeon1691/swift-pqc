//
//  File.swift
//  
//
//  Created by Leif Ibsen on 25/12/2023.
//

struct KyberDecapsulationKey: Sendable {
    
    let kyber: Kyber

    // MARK: Stored Properties
    
    /// The key bytes
    var keyBytes: Bytes
    /// The corresponding encapsulation key
    var encapsulationKey: KyberEncapsulationKey


    // MARK: Constructors
    
    init(_ keyBytes: Bytes, _ kyber: Kyber) throws {
        guard keyBytes.count == kyber.dkSize else {
            throw KyberException.decapsulationKeySize(value: keyBytes.count)
        }
        self.keyBytes = keyBytes
        self.kyber = kyber
        let encapBytes = Bytes(self.keyBytes[self.kyber.kx384 ..< self.kyber.kx768 + 32])
        if !ConstantTime.equal(Kyber.H(encapBytes), Bytes(keyBytes[self.kyber.kx768 + 32 ..< self.kyber.kx768 + 64])) {
            throw KyberException.decapsulationKeyInconsistent
        }
        self.encapsulationKey = try KyberEncapsulationKey(encapBytes, kyber)
    }

    /// Creates a decapsulation key from its key bytes
    init(keyBytes: Bytes) throws {
        for kind in KyberKind.allCases {
            if keyBytes.count == KyberParameters.paramsFromKind(kind).dkSize {
                try self.init(keyBytes, Kyber(kind))
                return
            }
        }
        throw KyberException.decapsulationKeySize(value: keyBytes.count)
    }


    // MARK: Instance Methods

    /// The decapsulation function
    func Decapsulate(ct: Bytes) throws -> Bytes {
        guard ct.count == self.kyber.ctSize else {
            throw KyberException.cipherTextSize(value: ct.count)
        }
        return self.kyber.ML_KEMDecaps(self.keyBytes, ct)
    }

}
