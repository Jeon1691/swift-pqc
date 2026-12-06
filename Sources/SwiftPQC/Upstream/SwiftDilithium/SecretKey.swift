//
//  PrivateKey.swift
//  SwiftDilithium
//
//  Created by Leif Ibsen on 08/03/2024.
//

struct DilithiumSecretKey: Sendable {
    
    let dilithium: Dilithium
    let aHat: DilithiumMatrix
    let publicKey: DilithiumPublicKey

    // MARK: Properties

    /// The key bytes
    var keyBytes: Bytes


    // MARK: Constructors

    init(_ keyBytes: Bytes, _ publicKeyBytes: Bytes, _ dilithium: Dilithium, aHat: DilithiumMatrix) {
        self.keyBytes = keyBytes
        self.dilithium = dilithium
        self.aHat = aHat
        self.publicKey = DilithiumPublicKey(publicKeyBytes, dilithium, aHat: aHat)
    }

    /// Creates a secret key from its expanded key bytes and validates internal consistency
    init(keyBytes: Bytes, kind: DilithiumKind) throws {
        let dilithium = Dilithium(kind)
        guard keyBytes.count == dilithium.skSize else {
            throw DilithiumException.secretKeySize(value: keyBytes.count)
        }
        guard let (pkBytes, aHat) = dilithium.validateAndDerivePublicKey(keyBytes) else {
            throw DilithiumException.secretKeyInconsistent
        }
        self.init(keyBytes, pkBytes, dilithium, aHat: aHat)
    }


    // MARK: Instance Methods

    /// Signs a message - pure version
    func Sign(message: Bytes, randomize: Bool = true) -> Bytes {
        return self.dilithium.Sign(self.keyBytes, message, [], randomize, self.aHat)
    }
    
    /// Signs a message - pure version with context
    func Sign(message: Bytes, context: Bytes, randomize: Bool = true) throws -> Bytes {
        guard context.count < 256 else {
            throw DilithiumException.contextSize(value: context.count)
        }
        return self.dilithium.Sign(self.keyBytes, message, context, randomize, self.aHat)
    }

}
