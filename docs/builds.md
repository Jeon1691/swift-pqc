# Builds, Signing, Repeatability, and Verification

## SwiftPM Build Architecture and Flags

`SwiftPQC` uses a single root Swift Package Manager manifest (`Package.swift`)
defining a non-recursive dependency graph with zero external packages.

- **Non-recursive build:** `swift build` and `swift test` resolve and compile
  the single `SwiftPQC` library target (and `SwiftPQCTests`) from one manifest
  without recursive sub-Makefiles.
- **Standard build variables and flags:** SwiftPM does not consume GNU Make
  `CFLAGS`/`LDFLAGS`; callers customize compilation through standard SwiftPM
  flags and environment variables (`-c debug|release`, `--scratch-path`,
  `-Xswiftc`, `-Xcc`, `SDKROOT`, `SWIFT_EXEC`).
- **Debug information preservation:** Debug builds (`swift build` / `swift test`)
  preserve DWARF debug symbols by default; Release consumers can additionally
  preserve symbols via `swift build -c release -Xswiftc -g`.
- **Installation:** Consuming projects declare `.package(url: "https://github.com/Jeon1691/swift-pqc.git", from: "0.1.0-alpha.1")`
  directly in their `Package.swift`. Because `SwiftPQC` is a source-only SwiftPM
  library, no filesystem install prefix (`PREFIX`/`DESTDIR`) or custom install
  script is required.

## Bit-for-Bit Repeatable Build Verification

`scripts/check-repeatable-build.sh` extracts committed source (`git archive HEAD`)
into two completely independent temporary directories with zero shared build
caches, compiles `SwiftPQC.o` (`swiftc -O -whole-module-optimization -parse-as-library -Xfrontend -file-compilation-dir -Xfrontend /src`)
and packages deterministic `libSwiftPQC.a` (`ar rcsD` on Linux,
`ZERO_AR_DATE=1 ar rcs` on macOS), and asserts bit-for-bit SHA-256 identity:

```sh
./scripts/check-repeatable-build.sh
```

This check runs automatically on Linux (`swift:6.0-noble`) in
`.github/workflows/security.yml` on every pull request and push to `main`.

## Container Image Pinning

Linux CI containers are pinned by multi-arch index digest, with the tag kept as a
trailing comment (for example `swift:6.0-noble@sha256:... # swift:6.0-noble`).
Dependabot's `docker` ecosystem does not scan `container:`/`image:` entries in
workflow files, so digests are bumped manually:

```sh
docker buildx imagetools inspect swift:6.0-noble --format '{{.Manifest.Digest}}'
```

Replace the digest in every workflow that references the image (`ci.yml`,
`security.yml`, `sonar.yml`, `release.yml`), then re-run CI. The Swift 5.10
entry in `ci.yml` exercises the `swift-tools-version: 5.9` manifest floor.

## Release Gates

On a `v*.*.*` tag, `.github/workflows/release.yml` publishes only after:

- the tagged commit is an ancestor of `origin/main`
  (`git merge-base --is-ancestor`);
- the tag signature verifies: SSH-signed tags against
  [docs/keys/allowed_signers](keys/allowed_signers), GPG-signed tags against
  the maintainer public key in
  [docs/keys/maintainer-gpg-public.asc](keys/maintainer-gpg-public.asc) with a
  `VALIDSIG` fingerprint match for `46A7B0EDD294B3436694CD2620D32BE43A1E3D77`;
- macOS (`-warnings-as-errors`, full Debug and Release `swift test`, consumer
  smoke test) and Linux Swift 6.0 container (full Release `swift test`) pass.

## Source Tag, Commit, and Release Attestation Signatures

Release tags (`v*.*.*`) and commits merged into `main` are cryptographically
signed by the maintainer and protected by GitHub rulesets (`28851908` for
`main`, `28851909` for immutable `v*` tags).

The maintainer's SSH public signing key is recorded in
[docs/keys/allowed_signers](keys/allowed_signers), and GPG-signed commits/tags
are signed with verified EDDSA key `46A7B0EDD294B3436694CD2620D32BE43A1E3D77`.
To verify locally:

```sh
git tag -v v0.1.0-alpha.1
git log -1 --show-signature
```

Every GitHub Release created by `.github/workflows/release.yml` publishes:
- `swift-pqc-<tag>.tar.gz` — deterministic `git archive` source archive
- `swift-pqc-<tag>.sha256` — SHA-256 checksum
- `swift-pqc-<tag>.sigstore.json` — GitHub OIDC Sigstore SLSA provenance bundle (`actions/attest`)

Verify release provenance with GitHub CLI:

```sh
gh attestation verify swift-pqc-v0.1.0-alpha.1.tar.gz --repo Jeon1691/swift-pqc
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
