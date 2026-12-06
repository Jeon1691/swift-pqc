# Builds, Signing, and Clean-Checkout Verification

## Source Tag and Commit Signatures

Release tags (`v*.*.*`) and commits merged into `main` are cryptographically
signed by the maintainer.

The maintainer's SSH public signing key is recorded in
[docs/keys/allowed_signers](keys/allowed_signers) (and commits signed with the
maintainer's verified GPG key are verified on GitHub). To verify an SSH-signed
tag locally:

```sh
git -c gpg.format=ssh \
    -c gpg.ssh.allowedSignersFile=docs/keys/allowed_signers \
    tag -v v0.1.0-alpha.1
```

To verify a GPG-signed tag or commit locally:

```sh
git tag -v v0.1.0-alpha.1
git log -1 --show-signature
```

## Clean-Checkout SwiftPM Verification

Before publishing any release tag, verify that a fresh checkout resolves the
single `SwiftPQC` product with zero transitive dependencies:

```sh
TMP=$(mktemp -d)
cat > "$TMP/Package.swift" << 'EOF'
// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "VerifyConsumer",
    platforms: [.macOS(.v13), .iOS(.v16)],
    dependencies: [
        .package(url: "https://github.com/Jeon1691/swift-pqc.git", exact: "0.1.0-alpha.1"),
    ],
    targets: [
        .executableTarget(
            name: "VerifyConsumer",
            dependencies: [.product(name: "SwiftPQC", package: "swift-pqc")]
        ),
    ]
)
EOF
```

Run `swift package show-dependencies --format json` inside the consumer project
and confirm `swift-pqc` has `"dependencies": []`.
