// swift-tools-version: 5.9
// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT
import PackageDescription

let package = Package(
    name: "SwiftPQCFuzz",
    platforms: [
        .macOS(.v13),
    ],
    dependencies: [
        .package(path: ".."),
    ],
    targets: [
        .executableTarget(
            name: "SwiftPQCFuzz",
            dependencies: [
                .product(name: "SwiftPQC", package: "swift-pqc"),
            ]
        ),
    ]
)
