# Third-Party Notices

This repository incorporates portions of the following third-party open-source
projects and public-domain cryptographic test vectors. Original copyright and
license notices are preserved below.

---

## 1. SwiftKyber, SwiftDilithium, and Digest (Leif Ibsen)

- **SwiftKyber:** `https://github.com/leif-ibsen/SwiftKyber` (Release 3.5.0, commit `9dcd9efd90c48f10ad8ec2e6dced43e325625a1a`)
- **SwiftDilithium:** `https://github.com/leif-ibsen/SwiftDilithium` (Release 3.6.0, commit `452e507c68879a4a584502e1ef55605efb224e79`)
- **Digest:** `https://github.com/leif-ibsen/Digest` (Release 1.13.0, commit `95ba89b494aaff5f3cd2933c03b9a890323dbf2c`)
- **Local paths:** `Sources/SwiftPQC/Upstream/SwiftKyber/`, `Sources/SwiftPQC/Upstream/SwiftDilithium/`, `Sources/SwiftPQC/Upstream/Digest/`
- **License:** MIT License

```text
MIT License

Copyright (c) 2023 Leif Ibsen

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 2. NIST ACVP-Server Test Vectors (FIPS 203 & FIPS 204)

- **Source:** `https://github.com/usnistgov/ACVP-Server`
- **Tag / Commit:** `v1.1.0.44` (`c719d09ba78c58c8a2083f0967c23fafb2e088bc`)
- **Local paths:** `Tests/SwiftPQCTests/Vectors/` (filtered ML-KEM-768 and ML-DSA-65 subsets generated via `scripts/extract-acvp-vectors.py`)
- **License / Copyright Status:** Works of the U.S. Federal Government (NIST) are not subject to copyright protection in the United States under 17 U.S.C. § 105 and are distributed under NIST's public-domain / open-source terms. See the upstream repository `LICENSE` for full terms.
