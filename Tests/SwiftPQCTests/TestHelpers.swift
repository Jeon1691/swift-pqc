// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT

import Foundation
import XCTest

enum TestHelpers {
    static func hexToBytes(_ hex: String) -> [UInt8] {
        precondition(hex.count % 2 == 0, "Hex string must have even length")
        var result = [UInt8]()
        result.reserveCapacity(hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let nextIndex = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<nextIndex], radix: 16) else {
                fatalError("Invalid hex byte: \(hex[index ..< nextIndex])")
            }
            result.append(byte)
            index = nextIndex
        }
        return result
    }

    static func hexToData(_ hex: String) -> Data {
        Data(hexToBytes(hex))
    }

    static func loadVectorJSON(named filename: String) throws -> [String: Any] {
        guard
            let url = Bundle.module.url(
                forResource: (filename as NSString).deletingPathExtension,
                withExtension: (filename as NSString).pathExtension,
                subdirectory: "Vectors"
            )
        else {
            throw NSError(
                domain: "SwiftPQCTests",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Missing vector file: \(filename)"]
            )
        }
        let data = try Data(contentsOf: url)
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw NSError(
                domain: "SwiftPQCTests",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Invalid JSON root in \(filename)"]
            )
        }
        return object
    }
}
