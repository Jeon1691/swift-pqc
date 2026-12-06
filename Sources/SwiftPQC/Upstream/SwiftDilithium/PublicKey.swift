//
//  PublicKey.swift
//  SwiftDilithium
//
//  Created by Leif Ibsen on 01/11/2023.
//

struct DilithiumPublicKey: Equatable, Sendable {
   
    let dilithium: Dilithium
    let signatureSize: Int
    let aHat: DilithiumMatrix

    // MARK: Properties

    /// The key bytes
    var keyBytes: Bytes


    // MARK: Constructors

    init(_ keyBytes: Bytes, _ dilithium: Dilithium) {
        self.keyBytes = keyBytes
        self.signatureSize = dilithium.sigSize
        self.dilithium = dilithium
        let rho = Bytes(keyBytes[0 ..< 32])
        self.aHat = self.dilithium.ExpandA(rho)
    }

    init(_ keyBytes: Bytes, _ dilithium: Dilithium, aHat: DilithiumMatrix) {
        self.keyBytes = keyBytes
        self.signatureSize = dilithium.sigSize
        self.dilithium = dilithium
        self.aHat = aHat
    }

    /// Creates a public key from its key bytes
    init(keyBytes: Bytes, kind: DilithiumKind) throws {
        let dilithium = Dilithium(kind)
        guard keyBytes.count == dilithium.pkSize else {
            throw DilithiumException.publicKeySize(value: keyBytes.count)
        }
        self.init(keyBytes, dilithium)
    }


    // MARK: Instance Methods

    /// Verifies a signature - pure version
    func Verify(message: Bytes, signature: Bytes) -> Bool {
        guard signature.count == self.signatureSize else {
            return false
        }
        return self.dilithium.Verify(self.keyBytes, message, signature, [], self.aHat)
    }

    /// Verifies a signature - pure version with context
    func Verify(message: Bytes, signature: Bytes, context: Bytes) -> Bool {
        guard signature.count == self.signatureSize && context.count < 256 else {
            return false
        }
        return self.dilithium.Verify(self.keyBytes, message, signature, context, self.aHat)
    }

    static func == (key1: DilithiumPublicKey, key2: DilithiumPublicKey) -> Bool {
        return key1.keyBytes == key2.keyBytes
    }

}
