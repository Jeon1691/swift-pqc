# SwiftPQC Fuzz Target

This harness exercises untrusted public-key, private-key,
ciphertext, signature, and context-string parsers in `SwiftPQC` using LLVM
`libFuzzer` (`LLVMFuzzerTestOneInput`).

It is built directly with `swiftc` (not SwiftPM), so it adds zero targets or
dependencies to the root `SwiftPQC` library manifest. The first input byte
(low nibble) selects the entry point, including decapsulation and signing with a
private key parsed from the input.

## Running on Linux (Swift 6.0+)

Apple's Xcode toolchain does not bundle `libFuzzer` for macOS; run the fuzzer
on Linux (or inside the official `swift:6.0-noble` Docker image):

```sh
mkdir -p Fuzz/.build Fuzz/corpus
find Sources/SwiftPQC -name '*.swift' -print0 | sort -z | xargs -0 \
  swiftc -O -whole-module-optimization -parse-as-library \
  -sanitize=fuzzer,address \
  -module-name SwiftPQC \
  -emit-module -emit-module-path Fuzz/.build/SwiftPQC.swiftmodule \
  -emit-object -o Fuzz/.build/SwiftPQC.o
swiftc -O -parse-as-library -sanitize=fuzzer,address \
  -I Fuzz/.build \
  Fuzz/Sources/SwiftPQCFuzz/FuzzTarget.swift \
  Fuzz/.build/SwiftPQC.o \
  -o Fuzz/.build/SwiftPQCFuzz
Fuzz/.build/SwiftPQCFuzz -max_total_time=60 -max_len=8192 Fuzz/corpus Fuzz/seeds
```

CI (`security.yml`) runs a 30-second smoke fuzz on pull requests and a 600-second
run on the weekly schedule; crash, leak, and timeout reproducers are uploaded as
artifacts on failure.

All seeds under `Fuzz/seeds/` are synthetic boundary inputs containing no real
keys or sensitive material.
