#!/usr/bin/env python3
# Copyright the SwiftPQC contributors.
# SPDX-License-Identifier: MIT
"""Verify SwiftPQC core has zero external SwiftPM dependencies, zero C/binary targets, and no forbidden imports."""

import json
from pathlib import Path
import re
import subprocess
import sys

FORBIDDEN_IMPORTS = {
    "CryptoKit",
    "Crypto",
    "CommonCrypto",
    "Security",
    "Darwin",
    "Glibc",
    "Musl",
    "OpenSSL",
    "BoringSSL",
    "ASN1",
    "BigInt",
    "Digest",
}

FORBIDDEN_MANIFEST_PATTERNS = [
    (r"\.binaryTarget\s*\(", "binaryTarget is forbidden in Package.swift"),
    (r"\.systemLibrary\s*\(", "systemLibrary is forbidden in Package.swift"),
    (r"\.cSettings\s*\(", "C target settings are forbidden in Package.swift"),
    (r"\.cxxSettings\s*\(", "C++ target settings are forbidden in Package.swift"),
]

IMPORT_RE = re.compile(r"^\s*(?:@[\w()]+\s+)*(?:internal\s+|private\s+|public\s+|package\s+)?import\s+(?:typealias\s+|struct\s+|class\s+|enum\s+|protocol\s+|let\s+|var\s+|func\s+)?([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    errors = []

    # 1. Verify zero SwiftPM package dependencies via `swift package show-dependencies --format json`
    proc = subprocess.run(
        ["swift", "package", "show-dependencies", "--format", "json"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    dep_graph = json.loads(proc.stdout)
    deps = dep_graph.get("dependencies", [])
    if deps:
        errors.append(f"Expected 0 SwiftPM dependencies, found {len(deps)}: {[d.get('identity') for d in deps]}")

    # 2. Verify Package.swift declares no binary/C/systemLibrary targets
    manifest = (root / "Package.swift").read_text(encoding="utf-8")
    for pattern, msg in FORBIDDEN_MANIFEST_PATTERNS:
        if re.search(pattern, manifest):
            errors.append(msg)

    # 3. Scan Sources/SwiftPQC for forbidden imports or C/C++/Rust/ObjC files
    sources_dir = root / "Sources" / "SwiftPQC"
    swift_count = 0
    for path in sorted(sources_dir.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix in {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".m", ".mm", ".rs", ".s", ".S", ".a", ".xcframework"}:
            errors.append(f"Non-Swift native source/binary found in core: {path.relative_to(root)}")
            continue
        if path.suffix != ".swift":
            continue
        swift_count += 1
        text = path.read_text(encoding="utf-8")
        for match in IMPORT_RE.finditer(text):
            mod = match.group(1)
            if mod in FORBIDDEN_IMPORTS:
                errors.append(f"Forbidden import `{mod}` in {path.relative_to(root)}")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"Verified zero dependencies and clean imports across {swift_count} Swift core files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
