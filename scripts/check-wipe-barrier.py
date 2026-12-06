#!/usr/bin/env python3
# Copyright the SwiftPQC contributors.
# SPDX-License-Identifier: MIT
"""Verify that secret-wiping stores survive whole-module optimization.

Pure Swift has no volatile store or memset_s. SwiftPQC funnels every wipe through
`ConstantTime.secureZero`, which is `@inline(never) @_optimize(none)`. This script
compiles the library to optimized LLVM IR and checks that:

1. `secureZero` is defined with both `optnone` and `noinline` attributes;
2. its body still writes memory (stores, or calls to `storeBytes`);
3. every `ConstantTime.wipe` overload reaches `secureZero` through direct calls.

An earlier empty "optimization barrier" function was silently removed by the
optimizer; this check fails the build if the replacement regresses the same way.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIR = REPO_ROOT / "Sources" / "SwiftPQC"
MODULE_NAME = "SwiftPQC"

# Mangled-name fragments (Swift mangling of `ConstantTime.secureZero` / `ConstantTime.wipe`).
SECURE_ZERO_FRAGMENT = "12ConstantTimeO10secureZero"
WIPE_FRAGMENT = "12ConstantTimeO4wipe"
REQUIRED_ATTRIBUTES = ("optnone", "noinline")

DEFINE_RE = re.compile(r'^define [^@]*@"?([^"(\s]+)"?\(.*\)[^#{]*(#\d+)?\s*\{')
CALL_RE = re.compile(r'call [^@]*@"?([^"(\s]+)"?\(')
ATTRIBUTE_GROUP_RE = re.compile(r"^attributes (#\d+) = \{(.*)\}")
WRITE_RE = re.compile(r"^\s*store |storeBytes")


def emit_ir(output: Path) -> None:
    swiftc = os.environ.get("SWIFTC", "swiftc")
    sources = sorted(str(p) for p in SOURCE_DIR.rglob("*.swift"))
    cmd = [
        swiftc, "-O", "-wmo", "-parse-as-library",
        "-module-name", MODULE_NAME,
        "-emit-ir", *sources,
        "-o", str(output),
    ]
    subprocess.run(cmd, check=True)


def parse_ir(path: Path):
    bodies: dict[str, list[str]] = {}
    attr_refs: dict[str, str | None] = {}
    groups: dict[str, str] = {}
    current: str | None = None
    with path.open(encoding="utf-8") as ir:
        for line in ir:
            if current is None:
                match = DEFINE_RE.match(line)
                if match:
                    current = match.group(1)
                    bodies[current] = []
                    attr_refs[current] = match.group(2)
                    continue
                group = ATTRIBUTE_GROUP_RE.match(line)
                if group:
                    groups[group.group(1)] = group.group(2)
            elif line.startswith("}"):
                current = None
            else:
                bodies[current].append(line)
    return bodies, attr_refs, groups


def reaches(start: str, target_fragment: str, bodies: dict[str, list[str]]) -> bool:
    seen = set()
    stack = [start]
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        if target_fragment in name and name != start:
            return True
        for line in bodies.get(name, []):
            for callee in CALL_RE.findall(line):
                if callee in bodies or target_fragment in callee:
                    stack.append(callee)
    return False


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        ir_path = Path(tmp) / f"{MODULE_NAME}.ll"
        emit_ir(ir_path)
        bodies, attr_refs, groups = parse_ir(ir_path)

    errors: list[str] = []
    secure_zero = [name for name in bodies if SECURE_ZERO_FRAGMENT in name
                   and "WordSize" not in name]
    if len(secure_zero) != 1:
        errors.append(f"expected exactly one secureZero definition, found {secure_zero}")
    else:
        name = secure_zero[0]
        attributes = groups.get(attr_refs.get(name) or "", "")
        for required in REQUIRED_ATTRIBUTES:
            if required not in attributes.split():
                errors.append(f"secureZero is missing the `{required}` attribute")
        if not any(WRITE_RE.search(line) for line in bodies[name]):
            errors.append("secureZero no longer writes memory")

    wipes = [name for name in bodies if WIPE_FRAGMENT in name]
    if not wipes:
        errors.append("no ConstantTime.wipe definitions found in optimized IR")
    for name in wipes:
        if not reaches(name, SECURE_ZERO_FRAGMENT, bodies):
            errors.append(f"{name} does not call secureZero")

    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"Verified optnone secureZero and {len(wipes)} wipe entry points reach it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
