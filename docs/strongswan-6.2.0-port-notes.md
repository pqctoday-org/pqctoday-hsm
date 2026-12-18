# strongSwan 6.0.5 → 6.2.0 port notes (WASM engine)

Branch `feat/strongswan-6-2-0-1218`. Working notes for the port of the strongSwan
WASM engine (`scripts/build-strongswan-wasm.sh`) from 6.0.5 to 6.2.0.

**The 6.0.5 patch files are kept until the 6.2.0 port builds** (task 3 adds the
new `strongswan-6.2.0-*.patch` files next to them; the old `strongswan-6.0.5-*.patch`,
`strongswan-pqc*.patch` and `strongswan-pkcs11.patch` stay untouched, because the
sandbox image build consumes the unversioned ones against strongSwan 6.0.7).

## Sources and hashes

| Tarball | SHA-256 | Source |
|---|---|---|
| strongswan-6.0.5.tar.bz2 | `437460893655d6cfbc2def79d2da548cb5175b865520c507201ab2ec2e7895d9` | matches `engines/notices/components.json` (checked) |
| strongswan-6.2.0.tar.bz2 | `d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c` | `https://download.strongswan.org/strongswan-6.2.0.tar.bz2` (fetched 2026-12-18; the hash is of the file as served, no upstream signature was checked) |

## What 6.2.0 provides (read from the 6.2.0 source, not the release notes)

- **ML-DSA (FIPS 204)**: `KEY_ML_DSA_44/65/87`, `SIGN_ML_DSA_*`, OIDs `id-ml-dsa-*`
  (`oid.txt`), SPKI/PKCS#8 handling in `pkcs1`, `pkcs8`, `pem`, `asn1.c`,
  `hasher.c`, `auth_cfg.c` (`mldsa44-identity` etc.) and the new `ml` plugin
  (software ML-DSA **and ML-KEM**, `ml_kem.c`). `openssl`, `botan`, `wolfssl` also provide it.
- **`pkcs11` plugin ML-DSA**: `CKM_ML_DSA` sign through `CK_SIGN_ADDITIONAL_CONTEXT`
  (hedge `CKH_HEDGE_REQUIRED`, or deterministic, plus the RFC context string),
  public-key find/create (`CKK_ML_DSA`, `CKA_PARAMETER_SET`), SPKI encode, fingerprint,
  `PLUGIN_PROVIDE(PUBKEY, KEY_ML_DSA_*)`. **No ML-KEM in the pkcs11 plugin**:
  `pkcs11.h` only typedefs `CK_ML_KEM_PARAMETER_SET_TYPE`; the plugin registers no
  `KE` feature for ML-KEM.
- **`pkcs11.h`** is now a complete PKCS#11 v3.2 header (2630 lines, `CK_FUNCTION_LIST_3_2`
  with `C_EncapsulateKey`/`C_DecapsulateKey`; `CK_FUNCTION_LIST` itself is still the 3.0-style list).
- **ML-KEM**: `ML_KEM_512/768/1024` = 35/36/37 in `key_exchange.h`, software ML-KEM in the `ml` plugin.
- **`compsigs` plugin** (RFC 10073 composite ML-DSA signatures): 21 composite key types
  `KEY_MLDSA44_RSA2048_PSS` … `KEY_MLDSA87_ECDSA_P521` (key values 9–26) with the matching
  `SIGN_MLDSA*` schemes and OIDs. It is a *default* plugin
  (`ARG_DISBL_SET([compsigs], …)` in `configure.ac`), so with our `--disable-defaults`
  it has to be enabled explicitly.
- **No SLH-DSA** anywhere in 6.2.0 core (no `SLH` in `oid.txt` or `public_key.h`). The
  composite key values 9–26 also mean our old SLH-DSA enum values 9/10/11 collide, so the
  port appends SLH-DSA after `KEY_MLDSA87_ECDSA_P521` (27–29).
- Ed25519/Ed448 key types and schemes already existed in 6.0.5; unchanged.

## Task 1 — dry-run of every existing patch against pristine 6.2.0

Method: `patch -p1 --dry-run --batch -N` (Apple patch 2.0-12u11) from the extracted
pristine tree; 6.0.5 column is the control run on pristine 6.0.5. "Hunks" are `@@` hunks.
"Already applied" is patch's *Ignoring previously applied (or reversed) patch*, i.e.
upstream 6.2.0 contains an identical change.

| Patch | Hunks | 6.0.5 (control) | 6.2.0: applies | 6.2.0: fails | 6.2.0: already applied | Verdict |
|---|---|---|---|---|---|---|
| `strongswan-6.0.5-pqc.patch` | 31 in 15 files | all apply | 5 | 17 | 9 | **drop** — upstream has ML-DSA natively. The 5 "applying" hunks are *wrong*: e.g. `pkcs8_builder.c` gets a second `case OID_ML_DSA_44:` block (duplicate case labels, compile error). With `|| true` the build would not stop at the patch step. |
| `strongswan-6.0.5-pqc-supplement.patch` | 1 | applies | 1 (but adds duplicate `PLUGIN_PROVIDE(PUBKEY, KEY_ML_DSA_*)` to `pkcs1_plugin.c`) | 0 | 0 | **drop** — `pkcs1_builder.c`'s `parse_public_key` already dispatches ML-DSA SPKI via `BUILD_BLOB`, and `pkcs1_plugin.c` lists them as `SDEPEND`. |
| `strongswan-pqc-slhdsa.patch` | 26 in 11 files | fails (needs the pqc patch first) | 5 | 21 | 0 | **keep, rewrite** as `strongswan-6.2.0-pqc.patch` (SLH-DSA core, nothing else). |
| `strongswan-6.0.5-wasm.patch` | 40 in 9 files | all apply | 40 | 0 | 0 | **keep**; hunks apply with no offsets. Content to be re-read for 6.2.0 behaviour (see below). |
| `strongswan-pkcs11.patch` (6.0.7 baseline, legacy) | 42 in 10 files | all apply | 29 | 13 (`pkcs11.h` 6/6, `pkcs11_dh.c` 2/6, `pkcs11_private_key.c` 2/7, `pkcs11_public_key.c` 3/11) | 0 | **legacy, not touched**; replaced for 6.2.0 by a regenerated `strongswan-6.2.0-pkcs11.patch`. |

`strongswan-pqc.patch` / `strongswan-pqc-supplement.patch` are byte-identical to the
`strongswan-6.0.5-*` files (`cmp` verified); they are the sandbox's legacy copies.

## `strongswan-pkcs11/` against pristine 6.0.5 and 6.2.0

Three-way merge (`git merge-file`, base 6.0.5, ours = repo file, theirs = 6.2.0):

| File | vs 6.0.5 | upstream 6.0.5→6.2.0 | 3-way conflicts | Decision |
|---|---|---|---|---|
| `pkcs11.h` | modified (+83 lines: ML-KEM/ML-DSA/SLH-DSA constants, `C_EncapsulateKey` slots appended to the old function list) | rewritten (full v3.2 header) | 4 | **take upstream**; it defines every constant the plugin uses, and `C_EncapsulateKey` is reached through `dlsym`/`extern`, not through the struct. |
| `pkcs11_dh.c` | modified (heap ECDH peer value, `CKA_SENSITIVE/EXTRACTABLE`, `OID_SECP*`, WASM login) | does the same fixes itself (`chunk_cat` on the heap, `CKA_SENSITIVE=FALSE/EXTRACTABLE=TRUE/VALUE_LEN`, `OID_SECP*`, `CK_ECDH1_DERIVE_PARAMS` built at derive time) | 2 | **take upstream, keep** only the `__EMSCRIPTEN__` `C_Login` in `find_token`. |
| `pkcs11_hasher.c` | identical to 6.0.5 | rewritten (state buffer limits) | 0 | **take upstream**. |
| `pkcs11_plugin.c` | modified (ML-KEM, ML-DSA/SLH-DSA/EdDSA features, MODP not advertised) | 9 lines (ML-DSA public key feature, `use_ecc` handling, `add_set` under lock) | 0 | **take upstream, keep** `f_pqc` (ML-KEM `KE`, SLH-DSA/EdDSA, private-key ML-DSA/SLH/Ed features) and the MODP removal. |
| `pkcs11_private_key.c` | modified (ML-DSA, SLH-DSA, Ed448/Ed25519; sign length special cases) | ML-DSA via `CK_SIGN_ADDITIONAL_CONTEXT`, generic two-call `C_Sign` length query, `CKA_PARAMETER_SET` lookup | 3 | **take upstream, keep** SLH-DSA, Ed448/Ed25519 (`CK_EDDSA_PARAMS`, `CKK_EC_EDWARDS` curve detection). ML-DSA dropped. |
| `pkcs11_public_key.c` | modified (774 changed lines) | large refactor (`public_key_info_encode/decode`, `encode_cka_value`, `fingerprint_key`, ML-DSA find/create) | 9 | **take upstream, keep** SLH-DSA and Ed448/Ed25519 find/create/encode/load. ML-DSA dropped. |
| `Makefile.am` | +`pkcs11_kem.*` | unchanged | 0 | keep our two added lines on top of upstream. |
| `pkcs11_kem.c/.h` | fork-only | – | – | **keep** (ML-KEM via PKCS#11 is not upstream). |
| `test_ss.c`, `tests/`, `README.md`, `NOTICE`, `COPYING` | fork-only | – | – | keep. |
| `pkcs11_creds/library/manager/rng/…h` | identical to 6.0.5 and 6.2.0 | unchanged | 0 | unchanged (taken from upstream, not part of the patch). |

Behaviour differences to watch (cannot be verified without a token): upstream's ML-DSA
signing sends `CK_SIGN_ADDITIONAL_CONTEXT` with `CKH_HEDGE_REQUIRED` (our old code sent no
mechanism parameter), and every signature does a size-query `C_Sign(NULL)` first (our old
code did that only for ML-DSA/SLH-DSA). softhsmv3 must accept both.

## Post-patch `sed`/`awk` steps in `build-strongswan-wasm.sh`: does the target still exist in 6.2.0?

Checked by pattern against pristine 6.2.0 (plus the WASM patch for the charon main loop).

| Step | Target | 6.2.0 |
|---|---|---|
| 4 | `asn1/oid.pl` generates `oid.h/oid.c` | present |
| 4.5 | `OID_SECP224R1/384R1/521R1` aliases to `OID_SECT*` | **obsolete** — 6.2.0 `oid.txt` names them `OID_SECP*` itself; step removed |
| 5.5 | SLH-DSA compat macros for 6.0.5 | **obsolete** — core patch defines the real enums; step removed |
| 7.45 | `array_destroy_function(…, (void*)free\|…)` casts in `settings_parser.c/.y`, `identification.c`, `parser_helper.c`, `metadata_set.c`, `message.c` | all present |
| 7.5 | `if STATIC_PLUGIN_CONSTRUCTORS` / `CLEANFILES = $(srcdir)/plugin_constructors.c` in `libstrongswan/Makefile.am` | present |
| 7.5b | `array_sort(…, (void*)plugin_priority_cmp_name, …)` | present |
| 7.55 | `int c = getopt_long(argc, argv, "", long_opts, NULL);` in `charon.c` | present |
| 7.6 | `plugin_constructors.py` static `register_plugins`/`unregister_plugins` strings | present |
| 7.7 | `receiver.c` `receive_packets`, `private_receiver_t`; `charon.c` `while (1) { sleep(1); }` (introduced by the WASM patch) | present |
| 7.8 | `return_need_more/failed/success()` (`status.c/.h`), `return_false()` (`utils.c/.h`) | present |
| 7.9 | `(void*)return_null` / `(void*)nop` credential-set stubs in `auth_cfg_wrapper`, `cert_cache`, `ocsp_response_wrapper`, `mem_cred`, `callback_cred` | present |

Presence of the text is all this check proves; whether each workaround is still *needed*
and still *correct* against 6.2.0 (new `ml`, `compsigs` plugins add more `(void*)` casts;
`EMULATE_FUNCTION_POINTER_CASTS=1` covers the long tail) is decided by the build.

The two `|| true` lines (build script lines 98 and 175) hide failed hunks: against 6.2.0 the
old PQC patch would have "succeeded" while leaving 17 failed hunks and a duplicate
`case` label, so task 2 turns both into hard failures.

## Task 2 — failed hunks now fail the build

`scripts/build-strongswan-wasm.sh` no longer ends its two `patch` calls with `|| true`.
A new `apply_patch` helper runs `patch -p1 --forward`, and on a non-zero exit checks
whether the patch is already fully applied (reverse dry-run succeeds, the `SKIP_FETCH=1`
re-run case); otherwise it prints patch's output and exits 1 with a message.

Evidence (real runs, scratch trees under `/private/tmp/claude-501/s/551200828228/scratchpad/sw62`):

- first apply of `strongswan-6.0.5-pqc.patch` to pristine 6.0.5: 15 files patched, rc 0;
- same patch again on that tree: `PQC already applied to this tree, skipping`, rc 0;
- the same 6.0.5 patch on pristine 6.2.0: `1 out of 1 hunks failed` … `ERROR: PQC core patch … did not apply cleanly`, exit 1.

## Task 3 — the 6.2.0 patch set

| New file | Content | Replaces |
|---|---|---|
| `strongswan-6.2.0-pqc.patch` | SLH-DSA-SHA2-128s/192s/256s core support only (OIDs, enums at key values 27–29 / after `SIGN_MLDSA87_ECDSA_P521`, maps, sizes, auth_cfg, pem/pkcs1/pkcs8 entries). 11 files. | `strongswan-6.0.5-pqc.patch` + supplement (ML-DSA is native) and `strongswan-pqc-slhdsa.patch` |
| `strongswan-6.2.0-pkcs11.patch` | Our additions on top of upstream's pkcs11 plugin: `Makefile.am`, `pkcs11_dh.c`, `pkcs11_plugin.c`, `pkcs11_private_key.c`, `pkcs11_public_key.c` hunks, plus new `pkcs11_kem.{c,h}`, `test_ss.c`, `README.md`. Generated by `regen-strongswan-pkcs11-patch.sh 6.2.0`. | legacy `strongswan-pkcs11.patch` (kept, 6.0.7 sandbox flow) |
| `strongswan-6.2.0-wasm.patch` | Same 40 hunks as the 6.0.5 WASM patch, regenerated against pristine 6.2.0 (9 files). | `strongswan-6.0.5-wasm.patch` |

`strongswan-pkcs11/` itself was rebased: `pkcs11.h`, `pkcs11_hasher.c` are now upstream's files;
`pkcs11_dh.c`, `pkcs11_plugin.c`, `pkcs11_private_key.c`, `pkcs11_public_key.c` are upstream 6.2.0
plus our additions (ML-DSA code dropped in favour of upstream's). `NOTICE`, `README.md`,
`engines/notices/components.json` (+ `texts/strongswan-6.2.0/LICENSE`) and the
`tests/test_publish_engines.py` pointer follow. `python3 -m pytest tests/test_publish_engines.py`: 19 passed.

### Proof that the patches apply (fresh extraction of the 6.2.0 tarball, real `patch -p1 --verbose`, in order pqc → pkcs11 → wasm)

```
pqc    rc=0 hunks_ok=23 offset=0 fuzz=0 failed=0
pkcs11 rc=0 hunks_ok=29 offset=0 fuzz=0 failed=0   (+ 4 new files created)
wasm   rc=0 hunks_ok=40 offset=0 fuzz=0 failed=0
```

(hunks reported as `Hunk #n succeeded at <line>` are exact matches; Apple patch prints no `offset` text for them.)
No `.rej`/`.orig` files remain. After applying, every file of `strongswan-pkcs11/` (`*.c`, `*.h`,
`Makefile.am`) is byte-identical to the patched plugin directory, except `pkcs11_library.c`, which
is the WASM patch's (expected). Note: the patches have **not** been compiled in this section; see the
build section below for what was or was not built.

Build script changes: 6.2.0 tarball with SHA-256 check, `strongswan-6.2.0-{pqc,wasm}.patch`,
steps 4.5 (OID_SECP aliases) and 5.5 (SLH-DSA 6.0.5 macros) removed, `--enable-compsigs` added.
`scripts/verify-strongswan-plugins.sh`: new default path (the build output), `compsigs` required,
`socket-default` no longer required (the build uses `--disable-socket-default`; the old list could not pass).

## Task 4 — hybrid proposal order, compsigs, what composite/PPK would need

- `strongswan-wasm-shims/wasm_backend.c` default `proposal_ike_hybrid` is now
  `aes256-sha256-ecp256-ke1_mlkem768` (classical in IKE_SA_INIT, ML-KEM as Additional Key
  Exchange 1, draft-ietf-ipsecme-ikev2-mlkem Appendix A), with the comment and
  `strongswan-wasm-shims/STATUS.md` updated. The build script header text was updated too.
  Not checked: anything in `pqctoday-hub` (panel presets, tests) that may hard-code the old string.
- **compsigs**: it is a default plugin in 6.2.0 (`ARG_DISBL_SET`), and the shims have no plugin
  list (plugins are static, chosen by `./configure`), so enabling it is `--enable-compsigs` in the build script. Done.
- **Composite signature configuration would need** (list only, nothing implemented):
  1. an authentication mode in `wasm_backend.c` beside the ML-DSA-65 one (`wasm_set_auth_mode`), with
     `auth = pubkey` constraints such as `mldsa65-ed25519-identity` / the `ike:` variants and a cert chain
     whose SPKI/signature OIDs are RFC 10073 composites;
  2. composite key/cert material generated by the engine side (the token only has ML-DSA and classical keys
     as separate objects, so signing means compsigs calling the pkcs11 or openssl plugin for each component);
  3. the pkcs11 plugin registered for the component key types (ML-DSA-65 via PKCS#11 already, Ed25519 already,
     ECDSA only with `use_ecc`; RSA components need `use_pubkey`) and key lookup by component, not by one object handle;
  4. `PRIVKEY` loading of composite keys into `mem_cred` (the shim currently loads one PKCS#11 key by keyid);
  5. IKE_AUTH size: composite signatures + certs exceed one UDP packet, so fragmentation (already on) must be kept.
- **RFC 8784 PPK would need**: IKE has the PPK feature in `libcharon` (`ppk` auth rules, `N(USE_PPK)`);
  the shims need a PPK `shared_key_t` (`SHARED_PPK`) served from the credential set that already holds
  the PSK (`wasm_backend.c`), a config switch `ppk_id`/`ppk_required` on the `peer_cfg`, and a way for the
  JS side to pass the PPK bytes in (new exported `wasm_set_ppk`). No kernel or socket shim change.

## Task 5 — Emscripten versions used by the engine build scripts

| Script | Toolchain it uses | Pinned? |
|---|---|---|
| `scripts/local-gate.sh` (runs `scripts/build-wasm.sh` in a container) | `emscripten/emsdk@sha256:e077d54e2b8970575ebc4f185ac1de0b95c05f2b266134d4ba27449af7aebf65` (comment says emsdk 6.0.10, arm64) | by digest |
| `scripts/build-openssl-studio-wasm.sh` | header says run in `emscripten/emsdk@sha256:3a0d11e50f072dc2c4bc92e3b05ab1340fb7d4dd152f80b8af35fc1c6f15e644` (6.0.4, arm64); the script itself only needs `emcc` in PATH | by digest in a comment, not enforced |
| `scripts/build-wasm.sh` (SoftHSMv3 C++ engine) | `emcc` from PATH ("3.x+") | no |
| `scripts/build-openssl-wasm.sh` | `emcc` from PATH ("3.x+") | no |
| `scripts/build-pkcs11-provider-wasm.sh` | `emcc` from PATH | no |
| `scripts/build-strongswan-wasm.sh` | `emcc` from PATH ("3.x+"; header said verified with emcc 5.0.7) | no |
| `scripts/build-kmip-wasm.sh`, `scripts/build-fhe-browser-kat.sh` | Rust `wasm32-unknown-unknown` + wasm-bindgen, no Emscripten | n/a |
| `scripts/gate-container/Dockerfile` | adds the Rust `wasm32-unknown-emscripten` target only (no emsdk) | n/a |
| `engines/bundles.json` | `openssl-pkcs11` has `cargoTarget` `wasm32-unknown-emscripten` (the Rust engine linked into the studio bundle) | follows the studio image |

Both digests are present as local Docker images on this machine (`e077d54e2b89` = 6.0.10,
`3a0d11e50f07` = 6.0.4); the host `emsdk` checkout in the workspace reports 6.0.4.

**Proposal: one pinned image for every C/C++ engine — `emscripten/emsdk@sha256:e077d54e…af7aebf65` (6.0.10).**
It is the newest one already used (by the gate that builds the SoftHSMv3 engine), so the
SoftHSMv3 archive that the strongSwan build links (`libsofthsmv3-static.a`) and charon would be built by the
same compiler. Steps for a follow-up (not done in this branch): (1) put the digest in one place
(`scripts/emsdk-image.env`) and have `local-gate.sh`, the studio header and the strongSwan build use it;
(2) make each build script check `emcc --version` against the pinned version and fail otherwise;
(3) rebuild the studio bundle once with 6.0.10, because its Rust `wasm32-unknown-emscripten` static
library must be compiled by a rustc whose Emscripten ABI matches the linking emsdk — that is the one
place where the move from 6.0.4 is not a drop-in; (4) record the version in each bundle's manifest.
`scripts/build-strongswan-wasm.sh` already prints `emcc --version` at the start of every run.

## Task 6 — build and handshake (phase 2, 2026-12-18)

Load was ~10 when phase 2 started. Built in the pinned emsdk image (`e077d54e…`, Emscripten 6.0.10) after merging
`feat/openssl-3-5-10-1218` (merge `d7dc47fc`, no conflicts): OpenSSL 3.5.10 WASM, SoftHSMv3 static WASM, then
`scripts/build-strongswan-wasm.sh` with `BUILD_ROOT=/build SKIP_INSTALL_TO_HUB=1`. Result: `charon.wasm` 13,528,891 bytes,
banner `Starting IKE charon daemon (strongSwan 6.2.0, Emscripten 6.0.10, wasm32)`.

Build fixes (one commit each): `pkcs11_kem.c` uses `key_exchange_check_pubkey_len` (6.2.0 rename); the three SLH-DSA names
were missing from `signature_scheme_names` (ENUM size check); charon links `-lc++ -lc++abi` because `libsofthsmv3-static.a` is C++.
`pkcs11_wasm_rpc.c` compiled against upstream's `CK_FUNCTION_LIST` without changes.

Handshake check: there is no headless harness in this repo or the Hub (the e2e spec only compiles the WASM and checks exports).
A throwaway Node `worker_threads` harness that mirrors `strongswan_worker.js` + `bridge.ts` was written outside the repo and
run six scenarios (two peers, SAB packet routing, 192.168.0.1 / .2): PSK and ML-DSA-65 certificate auth, each with classical
(ecp256), hybrid (ecp256 + ke1_mlkem768) and pure ML-KEM-768. All six reached IKE_SA and CHILD_SA ESTABLISHED on both peers.

Not exercised at run time: SLH-DSA key types 27-29 (compiled only), composite ML-DSA signatures, ML-DSA-44/87, ML-KEM-512/1024.

## Phase 3 (2026-12-18): real test, run-time coverage, composite, PPK, rekey

`tests/strongswan-handshake.mjs` (+ `tests/strongswan-handshake-worker.cjs`, fixtures in `tests/fixtures/strongswan-composite/`)
replaces the throwaway harness. 27 scenarios, all PASS in 85 s against the 6.2.0 build (logs: `backups/vpn-ssh-pqc-1218/strongswan62-logs/phase3/final/`):
PSK x {classical, hybrid, pure}; ML-DSA-65 x 3 KE; ML-DSA-44; ML-DSA-87; ML-DSA-44 vs 87 (hybrid); ML-KEM-512/1024 pure and hybrid;
SLH-DSA-SHA2-128s/192s/256s (key types 27-29); RSA-3072 on both peers and RSA-3072 vs ML-DSA-65; composite MLDSA65-ECDSA-P256 (classical, hybrid);
RFC 8784 PPK (classical, hybrid); IKE_SA + CHILD_SA rekey; four negative scenarios (wrong PSK, token key absent, PPK mismatch, PPK required but missing).

### Findings that change the Hub side

* ML-DSA-87 (and SLH-DSA) IKE_AUTH exceeds charon's default `charon.max_packet` (10000 B): `fragmented IKE message exceeds the maximum packet size of 10000 bytes`,
  the handshake hangs. The test sets `max_packet = 200000` (30000 was still too small for SLH-DSA-192s: IKE_AUTH is 24 fragments, ~33 kB).
* Composite ML-DSA: see below. Keys cannot live in the token.
* Charon's scheduler never runs in this single-threaded build; rekey needs the new receive-loop tick (`WASM_IKE_REKEY_SECS` / `WASM_CHILD_REKEY_SECS`).
* The ipsec.conf text the workshop shows is display-only; the real configuration is built in `strongswan-wasm-shims/wasm_backend.c` from ENV.

### Composite ML-DSA (compsigs, RFC 10073), read from the 6.2.0 source

* Variants: the 18 key types in `plugins/compsigs/compsigs_params.c` (ML-DSA-44/65/87 with RSA-2048/3072/4096 PSS or PKCS#1 v1.5, Ed25519, Ed448, ECDSA P-256/P-384/P-521/brainpool); labels like `COMPSIG-MLDSA65-ECDSA-P256-SHA512`. pki type names are e.g. `mldsa65+ecdsa256`.
* Private key: `compsigs_private_key_load()` (compsigs_private_key.c:510-570) accepts only `BUILD_BLOB` / `BUILD_BLOB_ASN1_DER` (PKCS#8). The blob is `ML-DSA seed (32 B) || traditional private key`; the ML-DSA half is created with `lib->creds->create(CRED_PRIVATE_KEY, ml_dsa type, BUILD_BLOB, seed)` and the traditional half from the rest. There is no PKCS#11 constructor, so a composite private key cannot be held by softhsmv3; it lives in charon's memory. (The component *verify* path could use pkcs11/openssl; signing needs the in-memory key.)
* Public key / certificate: ordinary X.509 with the composite SPKI OID; verified through `PUBKEY_VERIFY` features that depend on the ML-DSA scheme plus the traditional scheme and the pre-hash (all provided by `openssl`/`pkcs11`/`ml` + `sha2`).
* Config in native strongSwan: `swanctl.conf` `local { auth = pubkey; certs = x.pem }` with `secrets { private { file = x.key } }`. In this WASM backend: new `WASM_LOCAL_PRIVKEY_FILE=/etc/ipsec.d/private/<role>.key` (+ cert at `/etc/ipsec.d/certs/<role>.crt` as before).
* Result: composite MLDSA65-ECDSA-P256 handshake passes both classical and hybrid KE: both peers log `authentication of '<other key id>' with MLDSA65_ECDSA_P256 successful`. Identity is the SHA-1 key id of the public key (`ID_KEY_ID`), derived in `wasm_backend.c`.
* Key + certificate generation is not available in the browser today: the fixtures were generated with a natively built strongSwan 6.2.0 `pki` (`pki --gen --type mldsa65+ecdsa256`, `pki --self`). softhsmv3 cannot generate or hold a composite key.

### PPK (RFC 8784)

`WASM_PPK_ID`, `WASM_PPK`, `WASM_PPK_REQUIRED=1` (all optional) feed `peer_cfg` `ppk_id` / `OPT_PPK_REQUIRED` and a `SHARED_PPK` credential. Evidence: `N(USE_PPK)` in IKE_SA_INIT, `N(PPK_ID)` in IKE_AUTH, `using PPK for PPK_ID 'ppk-test-1'` on both peers; mismatching secrets give `tried 1 shared key ... but MAC mismatched` / `AUTHENTICATION_FAILED`; required-but-missing gives `selected peer config 'wasm' unacceptable: PPK policy mismatch`.

## Phase 4 — composite key/certificate generation inside the WASM build

### Interface (`strongswan-wasm-shims/wasm_backend.c`, exported as `_wasm_gen_composite`)

```c
char *wasm_gen_composite(const char *type_name, const char *dn, int valid_days,
                         const char *key_path, const char *cert_path, int ca);
```

- `type_name`: a pki type name from `compsigs_params.c`, e.g. `mldsa65+ecdsa256`, `mldsa65+rsa3072pss`,
  `mldsa65+ed25519`, `mldsa87+rsa4096pss`. Any of the 18 variants works without a rebuild.
- `dn`: subject, e.g. `CN=vpn-initiator, O=PQC-Simulation`. `valid_days`: validity from now (not-before is now − 60 s).
- `key_path` / `cert_path`: where the private key (PEM) and the self-signed certificate (PEM) are written in the
  Emscripten FS. The Hub uses `/etc/ipsec.d/private/<role>.key` and `/etc/ipsec.d/certs/<role>.crt`.
- `ca`: pass **0**. See "No SubjectKeyIdentifier" below.
- Returns the certificate PEM (malloc'd: the caller reads it with `UTF8ToString` and calls `_free`), or NULL on failure.
- Built with strongSwan's own credential builders (`CRED_PRIVATE_KEY` + `BUILD_KEY_SIZE`, `CRED_CERTIFICATE`/`CERT_X509`
  with `BUILD_SIGNING_KEY`), the same path as `pki --gen` / `pki --self`. No hand-written DER.
- Callable **before `_main`**: it does its own `library_init`, loads a small plugin set (including `compsigs`) and
  `library_deinit()`s, so charon starts clean afterwards. Call it after the module is READY and before START.
- Env (read in `preRun` at INIT, so too late afterwards): `WASM_LOCAL_PRIVKEY_FILE=/etc/ipsec.d/private/<role>.key`
  makes charon load that key into memory and authenticate with it. The local id defaults to the key id
  (`KEYID_PUBKEY_SHA1`) unless `WASM_LOCAL_KEYID` is set. Each peer also needs the other's certificate at
  `/etc/ipsec.d/certs/<other>.crt` (WRITE_FILES before START). The charon plugin list must include `compsigs`.

### The daemon holds the composite key, not the token

`compsigs_private_key_load()` accepts only a blob (ML-DSA seed followed by the traditional private key). The plugin has
no PKCS#11 constructor and the token has no composite mechanism. So the composite private key is generated and
kept in the charon (daemon) memory/filesystem inside the worker, and signing is done by charon. It never leaves the
worker. The token (PKCS#11 panel) still holds ML-DSA, RSA and SLH-DSA keys; composite is the exception, and the UI
must say so.

### No SubjectKeyIdentifier

The 6.2.0 x509 builder (`x509_cert.c`) adds SKI only for `X509_CA`, `X509_OCSP_SIGNER` or `X509_CRL_SIGN`. `X509_CA` also
sets keyUsage to keyCertSign|cRLSign, and charon then rejects the certificate (`rejecting certificate without
digitalSignature or nonRepudiation keyUsage flags`). `X509_OCSP_SIGNER` would give SKI but adds a misleading ocspSigning
EKU. The builder cannot emit a digitalSignature keyUsage, so end-entity composite certs carry no SKI and charon names
the peer by the SHA-1 key id of its public key. Tests take that id from the peer's own `(myself)` log line.

### max_packet

Stock `charon.max_packet` is 10000. ML-DSA-87, SLH-DSA and the largest composites exceed it and IKE_AUTH reassembly
fails (`fragmented IKE message exceeds the maximum packet size`). `wasm_setup_config()` now sets
`charon.max_packet = 200000` unless strongswan.conf already sets it, so the Hub needs no config line. The test
no longer sets it, so all scenarios (ML-DSA-87, SLH-DSA, `MLDSA87_RSA4096_PSS`) pass on the engine default alone.
