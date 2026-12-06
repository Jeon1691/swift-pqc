#!/usr/bin/env python3
# Copyright the SwiftPQC contributors.
# SPDX-License-Identifier: MIT
"""Extract verified ML-KEM-768 and ML-DSA-65 test vector subsets from NIST ACVP-Server."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

ACVP_TAG = "v1.1.0.44"
ACVP_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
ACVP_REPO = "https://github.com/usnistgov/ACVP-Server"

EXPECTED_SOURCE_SHA256 = {
    "ML-KEM-keyGen-FIPS203/prompt.json": "41fba17a98bd1f1964b0aadc5ea0c719a25c2a147a953a8671e55a5008363fec",
    "ML-KEM-keyGen-FIPS203/expectedResults.json": "f88e02c023e01202529f4701fcfd81426ba6a074c0d2a64df044fbadf01e170f",
    "ML-KEM-encapDecap-FIPS203/prompt.json": "ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d",
    "ML-KEM-encapDecap-FIPS203/expectedResults.json": "47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122",
    "ML-DSA-keyGen-FIPS204/prompt.json": "e452891e6849605ece0dedaf0d4cd216cda283abd950d7503921e7b46a3f7953",
    "ML-DSA-keyGen-FIPS204/expectedResults.json": "2de20e48f07d0e3895b84197917f564504670f17c368a36eae1eed4bc20dbf85",
    "ML-DSA-sigGen-FIPS204/prompt.json": "ac916a58f4db15d30684686deaec4426b8d713932f0389ff2728e93abd7f62d6",
    "ML-DSA-sigGen-FIPS204/expectedResults.json": "17bf0355c6e30c58bf2947d01c1018c0290cb675faf1801a480ab2887e435261",
    "ML-DSA-sigVer-FIPS204/prompt.json": "c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb",
    "ML-DSA-sigVer-FIPS204/expectedResults.json": "09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013",
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def merge_groups(prompt_doc: dict, expected_doc: dict, keep_group) -> list:
    exp_by_tc = {}
    for g in expected_doc["testGroups"]:
        for t in g["tests"]:
            exp_by_tc[t["tcId"]] = t

    out_groups = []
    for g in prompt_doc["testGroups"]:
        if not keep_group(g):
            continue
        merged_tests = []
        for t in g["tests"]:
            merged = dict(t)
            exp = exp_by_tc[t["tcId"]]
            for k, v in exp.items():
                if k != "tcId":
                    merged[k] = v
            merged_tests.append(merged)
        group_copy = {k: v for k, v in g.items() if k != "tests"}
        group_copy["tests"] = merged_tests
        out_groups.append(group_copy)
    return out_groups


def resolve_safe_dir(raw_dir: Path, base_dir: Path, label: str) -> Path:
    base_real = os.path.realpath(base_dir)
    target_real = os.path.realpath(raw_dir)
    if target_real != base_real and not target_real.startswith(base_real + os.sep):
        raise ValueError(f"{label} must stay within {base_real}: {target_real}")
    return Path(target_real)


def verify_source_digests(source_dir: Path) -> str | None:
    for rel, expected_hash in EXPECTED_SOURCE_SHA256.items():
        path = source_dir / rel
        if not path.is_file():
            return f"Missing required ACVP file: {path}"
        actual = sha256_file(path)
        if actual != expected_hash:
            return f"SHA-256 mismatch for {rel}: expected {expected_hash}, got {actual}"
    return None


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_dir", type=Path, help="Directory under cwd containing ACVP-Server json-files/* subdirectories")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=repo_root / "Tests" / "SwiftPQCTests" / "Vectors",
    )
    args = parser.parse_args()

    try:
        source_dir = resolve_safe_dir(args.source_dir, Path.cwd(), "Source directory")
        out_dir = resolve_safe_dir(args.out_dir, repo_root, "Output directory")
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if not source_dir.is_dir():
        print(f"Source directory does not exist: {source_dir}", file=sys.stderr)
        return 1

    digest_error = verify_source_digests(source_dir)
    if digest_error is not None:
        print(digest_error, file=sys.stderr)
        return 1

    out_dir.mkdir(parents=True, exist_ok=True)

    specs = [
        (
            "ml-kem-768-keygen.json",
            "ML-KEM-keyGen-FIPS203",
            lambda g: g.get("parameterSet") == "ML-KEM-768",
        ),
        (
            "ml-kem-768-encapdecap.json",
            "ML-KEM-encapDecap-FIPS203",
            lambda g: g.get("parameterSet") == "ML-KEM-768",
        ),
        (
            "ml-dsa-65-keygen.json",
            "ML-DSA-keyGen-FIPS204",
            lambda g: g.get("parameterSet") == "ML-DSA-65",
        ),
        (
            "ml-dsa-65-siggen.json",
            "ML-DSA-sigGen-FIPS204",
            lambda g: (
                g.get("parameterSet") == "ML-DSA-65"
                and g.get("preHash") != "preHash"
                and g.get("externalMu") is not True
            ),
        ),
        (
            "ml-dsa-65-sigver.json",
            "ML-DSA-sigVer-FIPS204",
            lambda g: (
                g.get("parameterSet") == "ML-DSA-65"
                and g.get("preHash") != "preHash"
                and g.get("externalMu") is not True
            ),
        ),
    ]

    manifest_outputs = {}
    for out_name, src_dir, predicate in specs:
        prompt_doc = json.loads((source_dir / src_dir / "prompt.json").read_text(encoding="utf-8"))
        expected_doc = json.loads((source_dir / src_dir / "expectedResults.json").read_text(encoding="utf-8"))
        groups = merge_groups(prompt_doc, expected_doc, predicate)
        payload = {
            "source": {
                "repository": ACVP_REPO,
                "tag": ACVP_TAG,
                "commit": ACVP_COMMIT,
                "directory": f"gen-val/json-files/{src_dir}",
                "promptSha256": EXPECTED_SOURCE_SHA256[f"{src_dir}/prompt.json"],
                "expectedResultsSha256": EXPECTED_SOURCE_SHA256[f"{src_dir}/expectedResults.json"],
            },
            "algorithm": prompt_doc.get("algorithm"),
            "mode": prompt_doc.get("mode"),
            "revision": prompt_doc.get("revision"),
            "testGroups": groups,
        }
        out_path = out_dir / out_name
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        case_count = sum(len(g["tests"]) for g in groups)
        manifest_outputs[out_name] = {
            "testGroupCount": len(groups),
            "testCaseCount": case_count,
            "sha256": sha256_file(out_path),
            "bytes": out_path.stat().st_size,
        }
        print(f"Wrote {out_name}: {len(groups)} groups, {case_count} cases ({out_path.stat().st_size} bytes)")

    manifest = {
        "repository": ACVP_REPO,
        "tag": ACVP_TAG,
        "commit": ACVP_COMMIT,
        "sourceSha256": EXPECTED_SOURCE_SHA256,
        "extractedFiles": manifest_outputs,
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {manifest_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
