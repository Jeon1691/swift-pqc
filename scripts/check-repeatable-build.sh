#!/usr/bin/env bash
# Copyright the SwiftPQC contributors.
# SPDX-License-Identifier: MIT
# Verify bit-for-bit repeatable compilation of SwiftPQC across two independent
# fresh source trees extracted from committed Git state, with zero shared objects.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd -P)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$WORK_DIR/build-a" "$WORK_DIR/build-b"
git -c "safe.directory=$ROOT_DIR" -C "$ROOT_DIR" archive HEAD | tar -x -C "$WORK_DIR/build-a"
git -c "safe.directory=$ROOT_DIR" -C "$ROOT_DIR" archive HEAD | tar -x -C "$WORK_DIR/build-b"

OS_NAME="$(uname -s)"
SDK_ARGS=()
if [ "$OS_NAME" = "Darwin" ]; then
  SDK_ARGS=(-sdk "$(xcrun --show-sdk-path)")
fi

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

build_one() {
  local dir="$1"
  (
    cd "$dir"
    find Sources/SwiftPQC -name '*.swift' -print0 | sort -z | xargs -0 \
      swiftc -O -whole-module-optimization -parse-as-library \
      "${SDK_ARGS[@]}" \
      -Xfrontend -file-compilation-dir -Xfrontend /src \
      -module-name SwiftPQC \
      -emit-object -o SwiftPQC.o
    if [ "$OS_NAME" = "Darwin" ]; then
      ZERO_AR_DATE=1 ar rcs libSwiftPQC.a SwiftPQC.o
    else
      ar rcsD libSwiftPQC.a SwiftPQC.o
    fi
  )
}

build_one "$WORK_DIR/build-a"
build_one "$WORK_DIR/build-b"

for artifact in SwiftPQC.o libSwiftPQC.a; do
  HASH_A="$(sha256_of "$WORK_DIR/build-a/$artifact")"
  HASH_B="$(sha256_of "$WORK_DIR/build-b/$artifact")"
  echo "$artifact build-a: $HASH_A"
  echo "$artifact build-b: $HASH_B"
  if [ "$HASH_A" != "$HASH_B" ]; then
    echo "ERROR: $artifact is NOT bit-for-bit identical across independent builds." >&2
    exit 1
  fi
done

echo "Verified bit-for-bit repeatable SwiftPQC build ($OS_NAME): SwiftPQC.o and libSwiftPQC.a matched identically."
