# SoftHSMv3 PKCS#11 v3.2 Algorithm Validation

This document covers `pqc_validate`, a standalone C++17 program that
exercises every mechanism supported by OpenSSL 3.5 through the native
SoftHSMv3 PKCS#11 v3.2 interface (built by hand with `g++`, not wired into
`ctest`). It's one of several test harnesses this directory holds — see
[Other test harnesses in this directory](#other-test-harnesses-in-this-directory)
below for the WASM/Node suites `npm test` and `npm run test:acvp` actually
run, plus the cross-engine differential harness.

Each `pqc_validate` test performs a **symmetric round-trip** (Sign→Verify,
Encrypt→Decrypt, Encapsulate→Decapsulate) and includes **negative tamper
tests** where applicable. Results are written to a dated JSON file that
doubles as both an ops template and a result store.

---

## Prerequisites

| Item | Minimum version |
|---|---|
| Compiler | g++ or clang++ with C++17 support |
| OpenSSL | 3.5+ (ML-KEM, ML-DSA, SLH-DSA) |
| SoftHSMv3 | built with `cmake --build build` |
| nlohmann/json | v3.11.3 (downloaded below) |

---

## Build

```bash
# 1. From the softhsmv3 root — download the single-header JSON library
curl -L https://raw.githubusercontent.com/nlohmann/json/v3.11.3/single_include/nlohmann/json.hpp \
     -o tests/json.hpp

# 2. Compile
g++ -o pqc_validate tests/pqc_validate.cpp \
    -ldl -std=c++17 \
    -I src/lib/pkcs11 \
    -I tests/

# macOS (if needed)
g++ -o pqc_validate tests/pqc_validate.cpp \
    -ldl -std=c++17 \
    -I src/lib/pkcs11 \
    -I tests/ \
    -framework CoreFoundation
```

---

## Initialize Token (first run only)

```bash
./build/src/bin/util/softhsm2-util \
    --init-token --slot 0 \
    --label "pqcvalidate" \
    --so-pin 1234 --pin 5678
```

If no token is present, `pqc_validate` will attempt to initialize one
automatically using the supplied `--so-pin` and `--user-pin` values.

---

## Run

```bash
# Basic
./pqc_validate ./build/src/lib/libsofthsmv3.so

# Custom PINs and verbose output
./pqc_validate ./build/src/lib/libsofthsmv3.so \
    --so-pin 1234 --user-pin 5678 --verbose

# Custom ops file and output directory
./pqc_validate ./build/src/lib/libsofthsmv3.so \
    --ops-file tests/pqc_validate_ops.json \
    --output-dir /tmp/pqc-results
```

### Options

| Flag | Default | Description |
|---|---|---|
| `--so-pin PIN` | `1234` | Security Officer PIN |
| `--user-pin PIN` | `5678` | User PIN |
| `--ops-file PATH` | `tests/pqc_validate_ops.json` | Operations template |
| `--output-dir PATH` | `.` (cwd) | Directory for result JSON |
| `--verbose` | off | Print hex inputs/outputs |

---

## Output

Each run produces one dated JSON file:

```
pqc_validate_03022026.json       ← first run on 2026-03-02
pqc_validate_03022026_r1.json    ← second run same day
pqc_validate_03022026_r2.json    ← third run, etc.
```

The file contains:
- `run_metadata` — timestamps, library path, slot, pass/fail/skip summary
- `operations[]` — each op from the template, now with a `result` object:

```json
{
  "id": "ml-kem-512-001",
  "result": {
    "status": "PASS",
    "timestamp": "2026-03-02T10:23:45.123Z",
    "duration_ms": 12,
    "inputs": { "parameter_set": "CKP_ML_KEM_512" },
    "outputs": {
      "ciphertext_len": 768,
      "secrets_match": true,
      "negative_tamper_ok": true
    },
    "error": null
  }
}
```

Status values:
- **PASS** — test passed (round-trip verified, negative test confirmed)
- **FAIL** — test failed; `error` field explains why
- **SKIP** — mechanism returned `CKR_MECHANISM_INVALID` or
  `CKR_FUNCTION_NOT_SUPPORTED`; counted separately, not a failure

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | All tests passed or skipped; no failures |
| `1` | One or more tests failed |
| `2` | Bad arguments or could not open library/ops file |

---

## Phase-by-Phase Expectations

| Phase | Classical | ML-DSA | ML-KEM | SLH-DSA |
|---|---|---|---|---|
| Phase 1 (EVP migration) | PASS | SKIP | SKIP | SKIP |
| Phase 2 (ML-DSA) | PASS | **PASS** | SKIP | SKIP |
| Phase 3 (ML-KEM) | PASS | PASS | **PASS** | SKIP |
| Phase 4+ (SLH-DSA) | PASS | PASS | PASS | **PASS** |

Exit code `0` is expected in all phases — SKIPs do not count as failures.

---

## Mechanism Coverage

The shipped default `pqc_validate_ops.json` is a **15-case runnable subset**
(RNG, SHA-2 KAT, HMAC KAT, AES-GCM, ECDSA, EdDSA, ML-KEM ×3, ML-DSA ×3,
SLH-DSA) — enough to validate the token from a clean checkout. The tool itself
supports the fuller matrix below; extend the ops file to reach it.

| Category | Count | Notes |
|---|---|---|
| RNG | 2 | 32 and 64 bytes |
| Hash | 9 | SHA-1/224/256/384/512, SHA3-224/256/384/512 |
| HMAC | 5 | SHA-1/224/256/384/512; RFC 2202/4231 vectors |
| AES | 14 | ECB/CBC/CBC-PAD/CTR/GCM/CMAC/KEY-WRAP × 128+256 |
| RSA-Sign | 5 | 2048/3072/4096 PKCS#1v1.5; 2048 PSS-SHA256/SHA512 |
| RSA-Encrypt | 3 | 2048/3072/4096 OAEP-SHA256 |
| ECDSA | 3 | P-256/SHA-256, P-384/SHA-384, P-521/SHA-512 |
| EdDSA | 2 | Ed25519, Ed448 |
| ECDH | 3 | P-256, P-384, P-521 (Alice+Bob agree) |
| XDH | 2 | X25519, X448 (Alice+Bob agree) |
| ML-KEM | 3 | 512, 768, 1024 (encap+decap+tamper) |
| ML-DSA | 3 | 44, 65, 87 (sign+verify+tamper) |
| SLH-DSA | 12 | All 12 FIPS 205 parameter sets |

---

## Other test harnesses in this directory

`pqc_validate` is native-only. The WASM builds (C++ and Rust engines) are
exercised by a separate set of Node.js harnesses, run via the package
scripts in the repo-root `package.json`:

| Command | Runs | What it does |
|---|---|---|
| `npm test` | [`smoke-wasm.mjs`](smoke-wasm.mjs) | Full PKCS#11 v3.2 lifecycle smoke test against the C++ WASM module: `C_Initialize` → token init → `C_GenerateKeyPair`(ML-KEM-768) → encapsulate/decapsulate → `C_GenerateKeyPair`(ML-DSA-65) → sign/verify → `C_Finalize`. Requires `wasm/softhsm.{js,wasm}` (`npm run build` first). |
| `npm run test:acvp` | [`acvp-wasm.mjs`](acvp-wasm.mjs) | 20 ACVP test suites against the C++ and/or Rust WASM engines via raw PKCS#11 calls, using the vectors in [`acvp/`](acvp/) (AES, RSA, ECDSA/EdDSA, HMAC, KMAC, KBKDF/HKDF, LMS, ML-DSA, ML-KEM, SLH-DSA, X25519/X448). `--engine=cpp\|rust\|both`, `--verbose`, `--json`. |

Not wired into `package.json` but present and runnable directly with `node`:

- [`parity-wasm.mjs`](parity-wasm.mjs) — cross-engine (C++ vs Rust WASM)
  behavioral parity spot-check, via the shared [`helpers.mjs`](helpers.mjs)
  loader.
- [`c-get-function-list.mjs`](c-get-function-list.mjs) — Rust-only coverage
  for `C_GetFunctionList`'s WASM indirect-function-table calling convention
  (`table.get(idx)`), which every other harness here bypasses by calling
  named exports directly.
- [`test-ecdsa-sha512.mjs`](test-ecdsa-sha512.mjs) — focused unit test for
  `CKM_ECDSA_SHA512` on P-256.
- [`test_acvp_lms_sigver.py`](test_acvp_lms_sigver.py) — NIST ACVP LMS
  sigVer vectors against `hss_validate_signature()` directly (bypasses
  PKCS#11, since `C_CreateObject` doesn't support HSS key import).
- [`test_raw.cpp`](test_raw.cpp) — minimal raw-OpenSSL SLH-DSA keygen probe,
  independent of PKCS#11 entirely.
- [`test_acvp_lms_sigver.cpp`](test_acvp_lms_sigver.cpp) — ad-hoc executable
  (not in any CMake target) that checks `hss_validate_signature()` against all
  320 NIST ACVP LMS sigVer demo vectors.
- [`test_classic_mceliece_kat.cpp`](test_classic_mceliece_kat.cpp) — ad-hoc
  executable: Classic McEliece decapsulation against the official NIST Round-4
  KAT vectors, all 10 parameter sets.
- [`test_classic_mceliece_cross_engine.cpp`](test_classic_mceliece_cross_engine.cpp)
  — ad-hoc CLI for the C++ side of the C++/Rust Classic McEliece cross-engine
  check (keygen / encaps / decaps through files).

The three ad-hoc `.cpp` executables above are built by hand from the repo root;
each file's header comment has the exact `g++` line. Their compiled output is
ignored by git.

**[`differential/`](differential/README.md)** is a separate, larger harness:
it drives the C++ and Rust engines through identical call sequences and
asserts identical observable outcomes wherever the spec mandates one, with
legal divergences enumerated in `differential/exceptions.json`. Run via
`./scripts/run-differential-harness.sh` from the repo root — see its own
README for the full detail (`--list`, `--only`, `--verbose`, `--no-build`,
`--parallel`/`--jobs N` to shard across cores).

## Files

```
tests/
├── pqc_validate.cpp          Main validation program (this doc's main subject)
├── pqc_validate_ops.json     Operations template (shipped) — 15 self-validating
│                             round-trips + NIST/RFC known-answer vectors; the
│                             default --ops-file. Extend with more cases as needed.
├── json.hpp                  nlohmann/json v3.11.3 (download via curl)
├── smoke-wasm.mjs            npm test — C++ WASM lifecycle smoke test
├── acvp-wasm.mjs             npm run test:acvp — 20-suite ACVP harness (C++/Rust)
├── acvp/                     ACVP JSON test vectors consumed by acvp-wasm.mjs
├── helpers.mjs                shared WASM engine-loading + PKCS#11 call helpers
├── parity-wasm.mjs           cross-engine (C++ vs Rust) parity spot-check
├── c-get-function-list.mjs   Rust WASM function-table C_GetFunctionList coverage
├── test-ecdsa-sha512.mjs     CKM_ECDSA_SHA512/P-256 unit test
├── test_acvp_lms_sigver.py   NIST ACVP LMS sigVer vectors (direct, no PKCS#11)
├── test_raw.cpp              raw-OpenSSL SLH-DSA keygen probe
├── test_acvp_lms_sigver.cpp  ad-hoc: NIST ACVP LMS sigVer demo vectors
├── test_classic_mceliece_kat.cpp          ad-hoc: Classic McEliece decaps vs NIST KATs
├── test_classic_mceliece_cross_engine.cpp ad-hoc: C++ side of the cross-engine check
├── differential/              cross-engine differential harness — see its own README
└── README.md                 This file
```

## strongSwan WASM handshakes (`strongswan-handshake.mjs`)

Headless two-peer IKEv2 test for the strongSwan WASM engine. It builds nothing: pass the output of
`scripts/build-strongswan-wasm.sh` (the directory holding the JS glue `charon` and `charon.wasm`).

```bash
node tests/strongswan-handshake.mjs --charon-dir <BUILD_ROOT>/strongswan-6.2.0/src/charon [--log-dir DIR] [--scenarios substr,substr] [--list]
```

An initiator (192.168.0.1) and a responder (192.168.0.2) run in two worker_threads, each with its own
softhsmv3 token, joined by SharedArrayBuffer packet queues like `src/wasm/strongswan/bridge.ts`.
Scenarios cover PSK, ML-DSA-44/65/87 (also mixed), RSA-3072 (also RSA vs ML-DSA), SLH-DSA-SHA2-128s/192s/256s,
composite ML-DSA (compsigs, keys in process memory, fixtures under `tests/fixtures/strongswan-composite/`),
ML-KEM-512/768/1024 pure and hybrid, RFC 8784 PPK, and an IKE_SA + CHILD_SA rekey. A scenario passes only
if both peers log the IKE_SA and CHILD_SA as established, the exact selected IKE proposal, and the
verification of the OTHER peer's identity (`authentication of '<peer id>' with <method> successful`; the
`(myself)` signing lines never count). Negative scenarios (wrong PSK, absent key, PPK mismatch, PPK required
but missing) pass only when the handshake is refused. Exit code is non-zero if any scenario fails.
`scripts/local-gate.sh --strongswan` runs it (plus the plugin check) against `STRONGSWAN_CHARON_DIR`.
