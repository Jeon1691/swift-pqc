// swift-tools-version: 5.9
// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT
import PackageDescription

let package = Package(
    name: "SwiftPQCConsumer",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    dependencies: [
        .package(path: "../.."),
    ],
    targets: [
        .executableTarget(
            name: "SwiftPQCConsumer",
            dependencies: [
                .product(name: "SwiftPQC", package: "swift-pqc"),
            ]
        ),
    ]
)
