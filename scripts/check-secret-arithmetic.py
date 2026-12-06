#!/usr/bin/env python3
# Copyright the SwiftPQC contributors.
# SPDX-License-Identifier: MIT
"""Verify that routines on secret coefficients emit no division in any build mode.

Hardware division has operand-dependent latency on common CPUs (KyberSlash). Optimized
builds lower division by a constant to multiply-high, but unoptimized (`-Onone`, Debug)
builds emit `sdiv`/`udiv` for `%` and `/`, so source code on secret data must be
division-free on its own. For each mode in OPTIMIZATION_MODES this script compiles the
library to LLVM IR and fails if any function in SECRET_ROUTINES contains a division or
remainder instruction, or calls a compiler-rt division helper.

At `-Onone` every listed routine must exist as its own definition. Optimized modes may
inline a routine into its callers; those modes check the definitions that remain.

The script first runs the same check on a mutated copy of each routine (a division
injected into its body) to confirm the check can fail.
"""

from __future__ import annotations

import importlib.util
import sys
import tempfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
MODULE_NAME = "SwiftPQC"

# Unoptimized first: it is the mode that keeps `%` as a hardware division.
OPTIMIZATION_MODES = ("-Onone", "-O", "-Osize")

# Mangled-name fragments of routines that take secret coefficients or bits.
SECRET_ROUTINES = {
    "Dilithium.modQ": "9DilithiumV4modQyS2iFZ",
    "Dilithium.modPMQ": "9DilithiumV6modPMQyS2iFZ",
    "Dilithium.CoeffFromHalfByte": "9DilithiumV17CoeffFromHalfByteySis5UInt8VF",
    "Dilithium.Power2Round": "9DilithiumV11Power2Round",
    "Dilithium.Decompose": "9DilithiumV9Decompose",
    "Dilithium.MakeHint": "9DilithiumV8MakeHint",
    "Dilithium.SampleInBall": "9DilithiumV12SampleInBall",
    "Kyber.Compress": "5KyberV8Compress",
    "Kyber.Decompress": "5KyberV10Decompress",
    "Kyber.ByteEncode": "5KyberV10ByteEncode",
    "Kyber.addModQ": "5KyberV7addModQ",
    "Kyber.subModQ": "5KyberV7subModQ",
    "Kyber.reduceModQ": "5KyberV10reduceModQ",
    "Kyber.SamplePolyCBD": "5KyberV13SamplePolyCBD",
}

DIVISION_OPCODES = ("sdiv", "udiv", "srem", "urem")
DIVISION_HELPERS = ("__divti3", "__udivti3", "__modti3", "__umodti3", "__divdi3", "__udivdi3")


def load_ir_tools():
    """Reuse the IR emitter and parser of check-wipe-barrier.py."""
    path = SCRIPTS_DIR / "check-wipe-barrier.py"
    spec = importlib.util.spec_from_file_location("check_wipe_barrier", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def division_lines(body: list[str]) -> list[str]:
    found = []
    for line in body:
        stripped = line.strip()
        if any(f"= {opcode} " in stripped for opcode in DIVISION_OPCODES) or any(
            f"@{helper}(" in stripped for helper in DIVISION_HELPERS
        ):
            found.append(stripped)
    return found


def check(bodies: dict[str, list[str]], optimization: str) -> tuple[list[str], int]:
    errors: list[str] = []
    checked = 0
    for label, fragment in SECRET_ROUTINES.items():
        matches = [name for name in bodies if fragment in name]
        if not matches and optimization == "-Onone":
            errors.append(f"{label} ({fragment}) not found in unoptimized IR")
        for name in matches:
            checked += 1
            for line in division_lines(bodies[name]):
                errors.append(f"{label} ({name}) contains a division: {line}")
    return errors, checked


def self_test(bodies: dict[str, list[str]], optimization: str) -> list[str]:
    failures = []
    for label, fragment in SECRET_ROUTINES.items():
        matches = [name for name in bodies if fragment in name]
        if not matches:
            continue
        mutated = dict(bodies)
        mutated[matches[0]] = bodies[matches[0]] + ["  %injected = sdiv i64 %x, 3329\n"]
        errors, _ = check(mutated, optimization)
        if not any(matches[0] in error for error in errors):
            failures.append(f"self-test: injected division in {label} was not detected")
    return failures


def main() -> int:
    tools = load_ir_tools()
    exit_code = 0
    for optimization in OPTIMIZATION_MODES:
        with tempfile.TemporaryDirectory() as tmp:
            ir_path = Path(tmp) / f"{MODULE_NAME}.ll"
            tools.emit_ir(ir_path, optimization)
            bodies = tools.parse_ir(ir_path).bodies
        errors, checked = check(bodies, optimization)
        errors += self_test(bodies, optimization)
        if errors:
            for error in errors:
                print(f"error [{optimization}]: {error}", file=sys.stderr)
            exit_code = 1
        else:
            print(f"[{optimization}] {checked} secret-arithmetic definitions contain no division; "
                  "mutation self-test passed.")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
