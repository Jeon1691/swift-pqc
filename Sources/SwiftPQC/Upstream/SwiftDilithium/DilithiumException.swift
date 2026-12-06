//
//  File.swift
//  
//
//  Created by Leif Ibsen on 18/09/2024.
//

/// The Dilithium exceptions
enum DilithiumException: Error, Sendable {

    /// Wrong context size
    case contextSize(value: Int)
    
    /// Wrong public key size
    case publicKeySize(value: Int)
    
    /// Wrong secret key size
    case secretKeySize(value: Int)

    /// Inconsistent secret key data
    case secretKeyInconsistent

    /// Wrong seed size
    case seedSize(value: Int)
    
}
