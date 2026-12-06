#!/usr/bin/env python3
# Copyright the SwiftPQC contributors.
# SPDX-License-Identifier: MIT
"""Verify that routines on secret coefficients emit no division in any build mode.

Hardware division has operand-dependent latency on common CPUs (KyberSlash). Optimized
builds lower division by a constant to multiply-high, but unoptimized (`-Onone`, Debug)
builds emit `sdiv`/`udiv` for `%` and `/`, so source code on secret data must be
division-free on its own. For each mode in OPTIMIZATION_MODES this script compiles the
library to LLVM IR and fails if any function in SECRET_ROUTINES, or any ML-KEM / ML-DSA /
ConstantTime function they reference (transitively), contains a division or remainder
instruction, calls a compiler-rt division helper, or calls a Swift standard-library
division API (`/`, `%`, `quotientAndRemainder`, ...).

Scope and limits:
- At `-Onone` every listed routine must exist as its own definition. Optimized modes may
  inline a routine into callers outside the list; those modes check only the definitions
  that remain, so `-Onone` is the authoritative mode.
- References into SHA-3 / SHAKE / XOF code and into `static let` initializers are not
  followed: those divide only public lengths and constants. Out-of-line standard-library arithmetic such as `multipliedFullWidth` is
  trusted, not inspected.
- IR is not machine code: optimized builds lower division by a constant to
  multiply-high in the backend, so this check is stricter than the final binary.
- It checks division only, not branches; branch-free code is covered by review and the
  reference-equivalence tests.

The script first runs the same check on mutated copies (a division instruction, and a
call to a standard-library division operator, injected into each routine) to confirm
the check can fail.
"""

from __future__ import annotations

import importlib.util
import re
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
    # Arithmetic over secret vectors (s1, s2, t0, y, s_hat, e_hat, ...).
    "Dilithium.RejBoundedPoly": "9DilithiumV14RejBoundedPoly",
    "DilithiumPolynomial.NTT": "19DilithiumPolynomialV3NTT",
    "DilithiumPolynomial.INTT": "19DilithiumPolynomialV4INTT",
    "DilithiumPolynomial.checkNorm": "19DilithiumPolynomialV9checkNorm",
    "KyberPolynomial.NTT": "15KyberPolynomialV3NTT",
    "KyberPolynomial.INTT": "15KyberPolynomialV4INTT",
}

# References into these types are followed; they hold the ML-KEM / ML-DSA arithmetic.
FOLLOWED_SYMBOL_RE = re.compile(
    r"^\$s8SwiftPQC(9Dilithium|15DilithiumVector|19DilithiumPolynomial|"
    r"5Kyber|11KyberVector|15KyberPolynomial|12ConstantTime)"
)
SYMBOL_REFERENCE_RE = re.compile(r'@"?(\$s[^"(\s,)]+)"?')
# One-time initializers of `static let` constants (mangled suffix `WZ`) compute values from
# public constants only (for example `Kyber.bq = 2^32 / q`); the Linux toolchain keeps
# that division at -Onone where macOS folds it. They are not followed.
STATIC_INITIALIZER_SUFFIX = "WZ"

DIVISION_OPCODES = ("sdiv", "udiv", "srem", "urem")
DIVISION_HELPERS = ("__divti3", "__udivti3", "__modti3", "__umodti3", "__divdi3", "__udivdi3")
# Mangled fragments of standard-library division entry points: the `/`, `%`, `/=` and `%=`
# operators (Swift mangles `/` as `d`, `%` as `r`, `=` as `e`; `oi` marks an infix
# operator) and the named division APIs.
STDLIB_DIVISION_FRAGMENTS = (
    "1doi", "1roi", "2deoi", "2reoi",
    "quotientAndRemainder", "dividingFullWidth",
    "dividedReportingOverflow", "remainderReportingOverflow",
)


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
        references = SYMBOL_REFERENCE_RE.findall(stripped)
        if (
            any(f"= {opcode} " in stripped for opcode in DIVISION_OPCODES)
            or any(f"@{helper}(" in stripped for helper in DIVISION_HELPERS)
            or any(fragment in ref for ref in references for fragment in STDLIB_DIVISION_FRAGMENTS)
        ):
            found.append(stripped)
    return found


def reachable(start: str, bodies: dict[str, list[str]]) -> list[str]:
    """`start` plus every ML-KEM / ML-DSA / ConstantTime definition it references."""
    seen: list[str] = []
    stack = [start]
    while stack:
        name = stack.pop()
        if name in seen or name not in bodies:
            continue
        seen.append(name)
        for line in bodies[name]:
            stack.extend(ref for ref in SYMBOL_REFERENCE_RE.findall(line)
                         if FOLLOWED_SYMBOL_RE.match(ref)
                         and not ref.endswith(STATIC_INITIALIZER_SUFFIX))
    return seen


def check(bodies: dict[str, list[str]], optimization: str) -> tuple[list[str], int]:
    errors: list[str] = []
    checked: set[str] = set()
    for label, fragment in SECRET_ROUTINES.items():
        matches = [name for name in bodies if fragment in name]
        if not matches and optimization == "-Onone":
            errors.append(f"{label} ({fragment}) not found in unoptimized IR")
        for root in matches:
            for name in reachable(root, bodies):
                checked.add(name)
                for line in division_lines(bodies[name]):
                    via = "" if name == root else f" via {name}"
                    errors.append(f"{label} ({root}){via} contains a division: {line}")
    return errors, len(checked)


def self_test(bodies: dict[str, list[str]], optimization: str) -> list[str]:
    failures = []
    for label, fragment in SECRET_ROUTINES.items():
        matches = [name for name in bodies if fragment in name]
        if not matches:
            continue
        injections = {
            "division instruction": "  %injected = sdiv i64 %x, 3329\n",
            "stdlib `%` call": '  %injected = call swiftcc i64 @"$sSi1roiyS2i_SitFZ"(i64 %x, i64 5)\n',
        }
        for kind, line in injections.items():
            mutated = dict(bodies)
            mutated[matches[0]] = bodies[matches[0]] + [line]
            errors, _ = check(mutated, optimization)
            if not any(matches[0] in error for error in errors):
                failures.append(f"self-test: injected {kind} in {label} was not detected")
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
            print(f"[{optimization}] {checked} secret-arithmetic definitions (listed routines and "
                  "their ML-KEM/ML-DSA callees) contain no division; "
                  "mutation self-test passed.")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
