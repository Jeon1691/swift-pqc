//
//  File.swift
//  
//
//  Created by Leif Ibsen on 25/12/2023.
//

struct KyberEncapsulationKey: Equatable, Sendable {
    
    let kyber: Kyber

    // MARK: Stored Properties
    
    /// The key bytes
    var keyBytes: Bytes


    // MARK: Constructors
    
    init(_ keyBytes: Bytes, _ kyber: Kyber) throws {
        guard keyBytes.count == kyber.ekSize else {
            throw KyberException.encapsulationKeySize(value: keyBytes.count)
        }
        self.keyBytes = keyBytes
        self.kyber = kyber
        for i in 0 ..< self.kyber.k {
            let ekBytes = Bytes(keyBytes[i * 384 ..< (i + 1) * 384])
            if ekBytes != Kyber.ByteEncode(Kyber.ByteDecode(ekBytes, 12), 12) {
                throw KyberException.encapsulationKeyInconsistent
            }
        }
    }

    /// Creates an encapsulation key from its key bytes
    init(keyBytes: Bytes) throws {
        for kind in KyberKind.allCases {
            if keyBytes.count == KyberParameters.paramsFromKind(kind).ekSize {
                try self.init(keyBytes, Kyber(kind))
                return
            }
        }
        throw KyberException.encapsulationKeySize(value: keyBytes.count)
    }


    // MARK: Instance Methods

    /// The encapsulation function
    func Encapsulate() -> (K: Bytes, ct: Bytes) {
        return self.kyber.ML_KEMEncaps(self.keyBytes)
    }

    static func == (key1: KyberEncapsulationKey, key2: KyberEncapsulationKey) -> Bool {
        return key1.keyBytes == key2.keyBytes
    }

}
