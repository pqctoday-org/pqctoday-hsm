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
