#!/usr/bin/env python3
# Copyright the SwiftPQC contributors.
# SPDX-License-Identifier: MIT
"""Verify that secret-wiping stores survive optimization in the toolchain under test.

Pure Swift has no volatile store or memset_s. SwiftPQC funnels every wipe through
`ConstantTime.secureZero`, which is `@inline(never) @_optimize(none)`. For each
optimization mode in OPTIMIZATION_MODES this script compiles the library to LLVM IR
with whole-module optimization and checks that:

1. `secureZero` is defined with both `optnone` and `noinline` attributes;
2. its body writes through its pointer parameter (a `store`/`memset` to that pointer or
   a GEP derived from it, or a `storeBytes` call that receives it);
3. every `ConstantTime.wipe` overload and every secret-owning deinit in
   REQUIRED_DEINITS reaches `secureZero` through direct calls.

Before trusting the result, the script mutates the parsed IR (drops the stores, the
`optnone` attribute, and the calls into `secureZero`) and confirms each mutation is
reported, so a check that can never fail is itself a failure.

This is evidence for the toolchains CI runs, not a language guarantee: a future
compiler could still treat `optnone` code differently.
"""

from __future__ import annotations

import copy
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIR = REPO_ROOT / "Sources" / "SwiftPQC"
MODULE_NAME = "SwiftPQC"

# Release builds use -O; -Osize is the other optimizing mode SwiftPM consumers can pick.
OPTIMIZATION_MODES = ("-O", "-Osize")

# Mangled-name fragments (Swift mangling of `ConstantTime.secureZero` / `ConstantTime.wipe`).
SECURE_ZERO_FRAGMENT = "12ConstantTimeO10secureZero"
# The static function itself (mangled suffix `FZ`), not closures nested inside it.
SECURE_ZERO_DEFINITION_RE = re.compile(re.escape(SECURE_ZERO_FRAGMENT) + r"\w*FZ$")
WIPE_FRAGMENT = "12ConstantTimeO4wipe"
# Deallocating deinits (`fD`) of the types that own secret buffers and wipe them on release.
REQUIRED_DEINITS = {
    "SecretBox": "9SecretBoxCfD",
    "SHA3": "4SHA3CfD",
    "XOFimpl": "7XOFimplCfD",
}
REQUIRED_ATTRIBUTES = ("optnone", "noinline")

DEFINE_RE = re.compile(r'^define [^@]*@"?([^"(\s]+)"?\((.*)\)[^#{]*(#\d+)?\s*\{')
FIRST_POINTER_PARAM_RE = re.compile(r"ptr(?: [a-z_]+(?:\([^)]*\))?)* (%[\w.]+)")
CALL_RE = re.compile(r'call [^@]*@"?([^"(\s]+)"?\(')
ATTRIBUTE_GROUP_RE = re.compile(r"^attributes (#\d+) = \{(.*)\}")
GEP_RE = re.compile(r"^\s*(%[\w.]+) = getelementptr [^,]+, ptr (%[\w.]+)")
STORE_TARGET_RE = re.compile(r"^\s*store [^,]+, ptr (%[\w.]+)")
MEMSET_TARGET_RE = re.compile(r"call void @llvm\.memset[^(]*\(ptr [^%]*(%[\w.]+)")
STORE_BYTES_CALL_RE = re.compile(r'call [^@]*@"?[^"(\s]*storeBytes[^"(\s]*"?\((.*)\)')


@dataclass
class Module:
    bodies: dict[str, list[str]] = field(default_factory=dict)
    attr_refs: dict[str, str | None] = field(default_factory=dict)
    first_pointer_param: dict[str, str | None] = field(default_factory=dict)
    groups: dict[str, str] = field(default_factory=dict)


def emit_ir(output: Path, optimization: str) -> None:
    swiftc = os.environ.get("SWIFTC", "swiftc")
    sources = sorted(str(p) for p in SOURCE_DIR.rglob("*.swift"))
    cmd = [
        swiftc, optimization, "-wmo", "-parse-as-library",
        "-module-name", MODULE_NAME,
        "-emit-ir", *sources,
        "-o", str(output),
    ]
    subprocess.run(cmd, check=True)


def parse_ir(path: Path) -> Module:
    module = Module()
    current: str | None = None
    with path.open(encoding="utf-8") as ir:
        for line in ir:
            if current is None:
                match = DEFINE_RE.match(line)
                if match:
                    current = match.group(1)
                    module.bodies[current] = []
                    module.attr_refs[current] = match.group(3)
                    param = FIRST_POINTER_PARAM_RE.search(match.group(2))
                    module.first_pointer_param[current] = param.group(1) if param else None
                    continue
                group = ATTRIBUTE_GROUP_RE.match(line)
                if group:
                    module.groups[group.group(1)] = group.group(2)
            elif line.startswith("}"):
                current = None
            else:
                module.bodies[current].append(line)
    return module


def derived_pointers(body: list[str], pointer: str) -> set[str]:
    """`pointer` plus every GEP computed from it (transitively)."""
    derived = {pointer}
    for line in body:
        gep = GEP_RE.match(line)
        if gep and gep.group(2) in derived:
            derived.add(gep.group(1))
    return derived


def is_write_through(line: str, derived: set[str]) -> bool:
    target = STORE_TARGET_RE.match(line) or MEMSET_TARGET_RE.search(line)
    if target and target.group(1) in derived:
        return True
    store_bytes = STORE_BYTES_CALL_RE.search(line)
    if store_bytes:
        arguments = {arg.split()[-1] for arg in store_bytes.group(1).split(",") if arg.strip()}
        return bool(arguments & derived)
    return False


def writes_through(body: list[str], pointer: str) -> bool:
    """True if `body` stores through `pointer` or a GEP derived from it."""
    derived = derived_pointers(body, pointer)
    return any(is_write_through(line, derived) for line in body)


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


def check(module: Module) -> tuple[list[str], int]:
    errors: list[str] = []
    secure_zero = [name for name in module.bodies if SECURE_ZERO_DEFINITION_RE.search(name)]
    if len(secure_zero) != 1:
        errors.append(f"expected exactly one secureZero definition, found {secure_zero}")
    else:
        name = secure_zero[0]
        attributes = module.groups.get(module.attr_refs.get(name) or "", "").split()
        for required in REQUIRED_ATTRIBUTES:
            if required not in attributes:
                errors.append(f"secureZero is missing the `{required}` attribute")
        pointer = module.first_pointer_param.get(name)
        if pointer is None:
            errors.append("secureZero has no pointer parameter in IR")
        elif not writes_through(module.bodies[name], pointer):
            errors.append(f"secureZero no longer writes through its pointer parameter {pointer}")

    wipes = [name for name in module.bodies if WIPE_FRAGMENT in name]
    if not wipes:
        errors.append("no ConstantTime.wipe definitions found in IR")
    entry_points = list(wipes)
    for label, fragment in REQUIRED_DEINITS.items():
        matches = [name for name in module.bodies if name.endswith(fragment)]
        if not matches:
            errors.append(f"{label} deinit ({fragment}) not found in IR")
        entry_points.extend(matches)
    for name in entry_points:
        if not reaches(name, SECURE_ZERO_FRAGMENT, module.bodies):
            errors.append(f"{name} does not reach secureZero")
    return errors, len(entry_points)


def mutations(module: Module):
    """Yield (description, mutated module) pairs that `check` must reject."""
    secure_zero = next((n for n in module.bodies if SECURE_ZERO_DEFINITION_RE.search(n)), None)
    if secure_zero is None:
        return

    no_writes = copy.deepcopy(module)
    body = no_writes.bodies[secure_zero]
    derived = derived_pointers(body, no_writes.first_pointer_param.get(secure_zero) or "")
    no_writes.bodies[secure_zero] = [line for line in body if not is_write_through(line, derived)]
    yield "writes through the pointer removed", no_writes

    for attribute in REQUIRED_ATTRIBUTES:
        stripped = copy.deepcopy(module)
        ref = stripped.attr_refs.get(secure_zero) or ""
        stripped.groups[ref] = " ".join(a for a in stripped.groups.get(ref, "").split() if a != attribute)
        yield f"`{attribute}` attribute removed", stripped

    def without_calls(target: str) -> Module:
        mutated = copy.deepcopy(module)
        for name, body in mutated.bodies.items():
            mutated.bodies[name] = [line for line in body if target not in "".join(CALL_RE.findall(line))]
        return mutated

    yield "calls into secureZero removed", without_calls(SECURE_ZERO_FRAGMENT)
    yield "calls into ConstantTime.wipe removed (deinits)", without_calls(WIPE_FRAGMENT)


def self_test(module: Module) -> list[str]:
    failures = []
    for description, mutated in mutations(module):
        errors, _ = check(mutated)
        if not errors:
            failures.append(f"self-test: mutation '{description}' was not detected")
    return failures


def main() -> int:
    exit_code = 0
    for optimization in OPTIMIZATION_MODES:
        with tempfile.TemporaryDirectory() as tmp:
            ir_path = Path(tmp) / f"{MODULE_NAME}.ll"
            emit_ir(ir_path, optimization)
            module = parse_ir(ir_path)
        errors, entry_count = check(module)
        errors += self_test(module)
        if errors:
            for error in errors:
                print(f"error [{optimization}]: {error}", file=sys.stderr)
            exit_code = 1
        else:
            print(f"[{optimization}] Verified optnone secureZero writes through its pointer and "
                  f"{entry_count} wipe/deinit entry points reach it; mutation self-test passed.")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
