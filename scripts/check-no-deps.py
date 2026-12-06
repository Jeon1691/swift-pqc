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

NATIVE_SUFFIXES = {
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
    ".m", ".mm", ".rs", ".s", ".S", ".a", ".xcframework",
}

ACCESS_MODIFIERS = {"internal", "private", "public", "package", "fileprivate"}
IMPORT_KINDS = {"typealias", "struct", "class", "enum", "protocol", "let", "var", "func"}
ATTRIBUTE_PREFIX_RE = re.compile(r"^@\w+(?:\([^)]*\))?\s+")
IDENT_RE = re.compile(r"^([A-Za-z_]\w*)")


def extract_imported_module(line: str) -> str | None:
    stripped = line.lstrip()
    while True:
        match = ATTRIBUTE_PREFIX_RE.match(stripped)
        if not match:
            break
        stripped = stripped[match.end():]

    tokens = stripped.split()
    if not tokens:
        return None
    idx = 1 if tokens[0] in ACCESS_MODIFIERS else 0
    if idx >= len(tokens) or tokens[idx] != "import":
        return None
    idx += 1
    if idx < len(tokens) and tokens[idx] in IMPORT_KINDS:
        idx += 1
    if idx >= len(tokens):
        return None
    ident = IDENT_RE.match(tokens[idx])
    return ident.group(1) if ident else None


def check_swiftpm_dependencies(root: Path) -> list[str]:
    proc = subprocess.run(
        ["swift", "package", "show-dependencies", "--format", "json"],
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    deps = json.loads(proc.stdout).get("dependencies", [])
    if deps:
        return [f"Expected 0 SwiftPM dependencies, found {len(deps)}: {[d.get('identity') for d in deps]}"]
    return []


def check_manifest_patterns(root: Path) -> list[str]:
    manifest = (root / "Package.swift").read_text(encoding="utf-8")
    return [msg for pattern, msg in FORBIDDEN_MANIFEST_PATTERNS if re.search(pattern, manifest)]


def check_swift_file_imports(path: Path, root: Path) -> list[str]:
    errors = []
    for line in path.read_text(encoding="utf-8").splitlines():
        mod = extract_imported_module(line)
        if mod in FORBIDDEN_IMPORTS:
            errors.append(f"Forbidden import `{mod}` in {path.relative_to(root)}")
    return errors


def check_core_sources(root: Path) -> tuple[int, list[str]]:
    sources_dir = root / "Sources" / "SwiftPQC"
    swift_count = 0
    errors = []
    for path in sorted(sources_dir.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix in NATIVE_SUFFIXES:
            errors.append(f"Non-Swift native source/binary found in core: {path.relative_to(root)}")
        elif path.suffix == ".swift":
            swift_count += 1
            errors.extend(check_swift_file_imports(path, root))
    return swift_count, errors


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    errors = check_swiftpm_dependencies(root)
    errors.extend(check_manifest_patterns(root))
    swift_count, source_errors = check_core_sources(root)
    errors.extend(source_errors)

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"Verified zero dependencies and clean imports across {swift_count} Swift core files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
