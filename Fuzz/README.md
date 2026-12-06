# SwiftPQC Fuzz Target

This standalone SwiftPM package exercises untrusted public-key, private-key,
ciphertext, signature, and context-string parsers in `SwiftPQC` using LLVM
`libFuzzer` (`LLVMFuzzerTestOneInput`).

Because it lives in a separate `Fuzz/` package, it adds zero targets or
dependencies to the root `SwiftPQC` library manifest.

## Running on Linux (Swift 6.0+)

Apple's Xcode toolchain does not bundle `libFuzzer` for macOS; run the fuzzer
on Linux (or inside the official `swift:6.0-noble` Docker image):

```sh
cd Fuzz
swift build -c release \
  -Xswiftc -sanitize=fuzzer \
  -Xswiftc -parse-as-library
mkdir -p corpus
.build/release/SwiftPQCFuzz -max_total_time=60 -max_len=8192 corpus seeds
```

All seeds under `Fuzz/seeds/` are synthetic boundary inputs containing no real
keys or sensitive material.
