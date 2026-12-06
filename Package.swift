// swift-tools-version: 5.9
// Copyright the SwiftPQC contributors.
// SPDX-License-Identifier: MIT
import PackageDescription

let package = Package(
    name: "SwiftPQC",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "SwiftPQC",
            targets: ["SwiftPQC"]
        ),
    ],
    dependencies: [],
    targets: [
        .target(
            name: "SwiftPQC",
            dependencies: [],
            resources: [
                .copy("PrivacyInfo.xcprivacy"),
            ]
        ),
        .testTarget(
            name: "SwiftPQCTests",
            dependencies: ["SwiftPQC"],
            resources: [
                .copy("Vectors"),
            ]
        ),
    ]
)
