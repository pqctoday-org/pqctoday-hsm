# Changelog

All notable changes to `@pqctoday/softhsm-wasm` are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [Unreleased]

### Changed

- **strongSwan WASM engine: the IPsec tunnel (ESP) now negotiates AES-256-GCM.** The CHILD_SA proposal was fixed to
  AES-256-CBC with HMAC-SHA-256 (`aes256-sha256`), whatever the IKE algorithms were. It is now `aes256gcm16`, the ESP
  algorithm the CNSA 2.0 IPsec profile draft asks for, and the new `WASM_ESP_PROPOSAL` variable replaces it (same
  syntax as `esp_proposals` in `swanctl.conf`); an unparsable value refuses the CHILD_SA instead of falling back.
  The handshake test now checks the ESP proposal and the installed cipher on both peers in every scenario, also after
  a rekey, and adds a CNSA 2.0 suite, the override, and two refusal cases.
- **`openssh-pkcs11`: OpenSSH base moved from 10.3p1 to 10.6p2.** The ML-DSA
  and SLH-DSA patches applied unchanged. The connector now also signs
  OpenSSH's own composite key `ssh-mldsa44-ed25519` on the token (two token
  keys, one `C_Sign` each, paired by the connector's own `CKA_ID` convention;
  stock OpenSSH signs this key in software only), and the WASM handshake
  reports the KEX and host-key names OpenSSH actually negotiated. New tests
  cover the composite key and the `sntrup761x25519-sha512` key exchange.
  Details: `openssh-pkcs11/CHANGELOG.md`.
- **The C++ engine now gets Classic McEliece from the Rust implementation instead of liboqs.** The Rust engine already
  carries all ten parameter sets (`classic-mceliece-multi`); the C++ engine calls that same code through a small C
  interface (`rust/mceliece-capi`, four functions) built with cargo during the CMake build, so liboqs, its git
  submodule and its CMake options are gone. Keys, ciphertexts and the PKCS#11 surface are unchanged and all ten sets
  are kept; the official known-answer vectors still match for all ten (100 of 100) and the two engines still
  interoperate in both directions. Randomness comes from the engine's OpenSSL DRBG; lengths are checked before any
  memory is touched and failures zeroise their outputs. A Rust toolchain is now needed to build the native C++ engine;
  `-DWITH_MCELIECE_RUST=OFF` builds it without Classic McEliece (the two mechanisms are then not advertised). The
  WebAssembly C++ build is always without it, and now also leaves the two mechanisms out of its list instead of
  listing them with nothing behind them. The `oqs` test-only checker in the Rust unit tests stays, labelled as such.
- **The engines now build on OpenSSL 3.5.10 (the long-term-support line) instead of 3.6.3.** OpenSSL 3.6 reached
  end of life on 2026-11-01 and no longer gets security fixes; 3.5 is supported until April 2030 and has every
  post-quantum algorithm the engines use (ML-KEM, ML-DSA, SLH-DSA, the ML-KEM hybrid TLS groups, KMAC, AES-GCM-SIV).
  The C++ engine and its browser build are rebuilt against 3.5.10; the pinned source
  checksum and licence notice follow. What 3.5 lacks is used only by tests or optional extras: the OpenSSL provider
  no longer offers the NIST security-category and KEM recipient-info key parameters (they return automatically on
  an OpenSSL that has them), and one OpenSSL-only test helper is skipped. The HSS/LMS signature cross-check keeps
  running against a separate OpenSSL 3.6.5 built only for that test; it is end of life, never linked into an engine
  and never shipped.
- **The OpenSSL Studio bundle builds on OpenSSL 4.1.1, separate from the other engines.** The ML-KEM
  encrypted-certificate key update (added in 0.33.0) needs CMS KEMRecipientInfo, which OpenSSL 3.5 does not have
  and 4.1 does. The bundle carries its own pinned 4.1.1 source (own checksum, own licence text, checked against the
  tarball) and compiles its pkcs11-provider against it; every other engine stays on 3.5.10. The two OpenSSL
  patches were re-based for 4.x, and the C shims now read ASN.1 strings through accessors, as OpenSSL 4 made
  them opaque. All 20 encrypted-certificate cases pass on the patched 4.1.1 tree (see
  `wasm/openssl-studio/README.md`).

### Added

- **The strongSwan IKEv2 engine is now strongSwan 6.2.0 (was 6.0.5).** ML-DSA and ML-KEM are native in 6.2.0, so
  the engine's own patch shrinks to SLH-DSA. New in the engine: composite ML-DSA signatures (an ML-DSA key plus an
  ECDSA, RSA or Ed25519 key, 18 variants); key and self-signed certificate generation for them inside the engine
  (`wasm_gen_composite`); post-quantum pre-shared keys (PPK); and timed IKE and CHILD SA rekeying. The composite
  private key is held by the engine's daemon, not by the PKCS#11 token, because the strongSwan composite plugin
  cannot use a token key; composite end-entity certificates carry no SubjectKeyIdentifier (the 6.2.0 certificate
  builder cannot add one without breaking the key-usage check), so peers are identified by key fingerprint. The
  default maximum IKE packet size is raised to 200000 so ML-DSA-87, SLH-DSA and large composite certificates
  complete. A two-peer handshake test (35 scenarios) and a plugin check are part of the local gate (`--strongswan`).

## [0.33.0] — 2026-11-14

Engine files: engines-7 (`openssl-pkcs11-a013c43c.tar.gz`, built from `a013c43c6`).

Release gate (local, on tree `ae8d37f4720d`, the tree of this release's source commit `a013c43c6`): `local-gate.sh --all`, all 40 steps passed — the core gate; the C++ build with the full `ctest` run and the PKCS#11 v3.2 compliance harness (962 pass, 0 fail, 2 skip, 3 known engine-bug cases); the Rust PKCS#11 v3.2 conformance matrix (1102 pass, 0 fail); the OASIS KMIP 3.0 replay (99 pass, 0 fail, 3 deprecated skips); the ACVP WebAssembly harness (20 suites, both engines); the XMSS and XMSS^MT round trip against the release WebAssembly build; the hybrid TLS group proof against OpenSSL 3.6.3; the JavaJCE suite (282 run, 0 failures, 0 errors, 0 skipped) and the JavaJCE-remote suite (19 run, 0 failures, 0 errors, 0 skipped); and the vendored OpenSSL provider suite (112 pass, 0 fail) against an OpenSSL 3.6.3 built with `enable-lms`.

### Added

- **ML-KEM certificate key update in the browser OpenSSL CMP path.** An ML-KEM key cannot sign its own renewal
  request, so a key update for an ML-KEM certificate now uses an encrypted-certificate proof of possession and an
  explicit confirmation, with a separate, pinned ML-DSA signing identity authorizing the request for the sample
  requester. The server binds the prior certificate and subject; the client validates the new certificate and its
  issuing chain; the exchange completes only on a matching explicit confirmation, and a failed exchange returns no
  certificate. The server path is off by default and limited to the documented ML-KEM-768 sample profile; it is a
  patch to the bundled OpenSSL 3.6.3 (`wasm/openssl-studio/patches/0002-cmp-encrypted-certificate-popo.patch`), not
  something unmodified upstream OpenSSL supports. The existing initial-enrollment entry point is unchanged. Tests:
  `tests/openssl-studio/`.

### Fixed

- **SP 800-108 counter-mode KBKDF through the OpenSSL provider now gives the standard key.** The provider passed the
  fixed input before the counter, so a token (both engines place the counter where the parameter list puts it, as
  PKCS#11 v3.2 Table 199 requires) derived from fixed input || counter, while OpenSSL's own KBKDF, which the provider
  stands in for, uses counter || fixed input. Keys derived with `openssl kdf -provider pkcs11 ... KBKDF` in counter
  mode differed from the same derivation in software. The provider now lists the counter first. Feedback and
  double-pipeline modes were not affected.
- **The gate container's OpenSSL 3.6.3 is built with `enable-lms`.** Without it OpenSSL has no LMS verifier, and the
  provider suite's three HSS/LMS cross-verification cases could not run. The 0.32.0 notes put all six provider-suite
  failures down to this; three of them were the counter-mode KBKDF defect above. With both fixes the provider suite
  passes 112 of 112.

## [0.32.0] — 2026-11-06

Release gate (local, on the release commit): the core gate; the C++ build with the full `ctest` run and the PKCS#11 v3.2 compliance harness (962 pass, 0 fail, 2 skip, 3 known engine-bug cases); the ACVP WebAssembly harness (20 suites, both engines); the XMSS and XMSS^MT round trip against the release WebAssembly build; and the hybrid TLS group proof against OpenSSL 3.6.3. Not run for this release: the JavaJCE and JavaJCE-remote suites, which need a JDK 27 container and a live gRPC stack. The vendored OpenSSL provider suite ran 106 pass and 6 fail: the six failures are the LMS/HSS cross-verification cases, because the local OpenSSL 3.6.3 build used as the oracle was compiled without `enable-lms`; that suite is not part of this release's gate marker.

### Added

- **FHE custody in the default native build, served over KMIP.** A new default cargo feature, `fhe-custody`, puts CKKS
  key custody and the replication layer it depends on into native builds; the WebAssembly build is unchanged. TFHE
  custody (TFHE-rs) stays opt-in behind `educational-fhe` and is marked non-commercial use only; the default library
  contains no TFHE-rs code. The security officer enrols FHE decryption policies and recipients, and destroys a seed, as
  signed admin requests on the same path as the other replication admin operations (`[5] enrollFheDecryptPolicy`, `[6]
  enrollFheRecipient`, `[7] destroyFheSeed`).
  - The KMIP server, started with `--fhe-custody`, serves the interface `PQCTODAY_FHE_1_0` on Operation PKCS_11 (0x33),
    one KMIP function per PKCS#11 call: `C_GenerateKey(CKM_PQCTODAY_FHE_KEY_GEN)`,
    `C_DeriveKey(CKM_PQCTODAY_FHE_DERIVE_PUBLIC)`, `C_GetAttributeValue`, `C_DestroyObject`,
    `C_DecryptInit(CKM_PQCTODAY_FHE_DECRYPT)` and a single-part `C_Decrypt` for the normal user, and nonce issue and
    admin execute for the security officer. Roles follow the PKCS#11 v3.2 model; there is no FHE-specific role.
  - FHE seeds carry `CKA_DESTROYABLE = FALSE`: the token refuses `C_DestroyObject` on them for every caller, and the
    security officer's signed `destroyFheSeed` is the only removal path. A pending decryption belongs to the client that
    started it and is cancelled after 2 minutes; derived public objects left undeleted are destroyed after 10 minutes.
  - Fixed on the way: `C_Decrypt(CKM_PQCTODAY_FHE_DECRYPT)` with a buffer below the size-query length used to decrypt,
    spend one decrypt-counter unit, discard the result and end the operation. It now returns `CKR_BUFFER_TOO_SMALL`
    before decrypting and keeps the operation active (PKCS#11 v3.2 section 5.2).
  - The interface is specified in `kmip/docs/FHE_CUSTODY_INTERFACE.md`, and the Python client gains `pqctoday_kmip.fhe`
    (standard library only). (#369, #370)

- **FHE custody on the boards: provisioning tools, a token-signed TFHE manifest and larger KMIP replies.**
  `repl_edu_board` now builds with the default `fhe-custody` feature (appliance image). `repl_edu_courier fhe-provision`
  enrols one board (test manufacturing root, device certificate, admin authority, CKKS and optional TFHE replication
  policies) and keeps the root, the CRLs and the admin-authority key on the host. `repl_edu_courier fhe-so` sends the
  security officer's signed requests over KMIP (enrol a CKKS or TFHE decryption policy, destroy a seed) and verifies
  every receipt on the host.
  - TFHE parameter version 1, kind 3: the token signs the SHA-256 of the kind 1 and kind 2 objects the session exported,
    with the device receipt-signing key and chain, as kind 6 does for CKKS. `fhe_tfhe::verify_tfhe_manifest` checks it
    against the manufacturing root.
  - KMIP replies may be up to 48 MiB, so the TFHE server key (about 29 MiB) is read in one call; requests stay capped at
    16 MiB.
  - FHE seeds installed by replication now carry `CKA_DESTROYABLE = FALSE`, like generated seeds. `PQCTODAY_FHE_1_0`
    function 6 returns the needed length with `CKR_BUFFER_TOO_SMALL`, as PKCS#11 does. `replication::set_clock_override`
    is compiled only with `test-support`: the replication layer is now in the default native build, and a shipped token
    must not let a caller move its clock.
  - The FHE mechanism specification, `docs/proposals/pkcs11-ckm-pqctoday-fhe-proposal.md`, is at revision 7 with this
    change. Known limit: the KMIP server still bootstraps its token with a fixed security-officer PIN (`so-pin`) and
    takes the user PIN from `--pin`. (#371)

- **Educational feature only: protected key replication between two boards over KMIP, with signed administration.**
  Behind `educational-replication` / `educational-fhe`; nothing here is in a default or release build.
  - Test tooling: `repl_edu_board` (board-local enrolment, admin-authority enrolment, policy-bound key generation,
    functional checks and FHE custodian commands; it takes an exclusive lock on the engine store, because two processes
    on one store corrupt it), a KMIP PKCS#11-operation bridge, `repl_edu_courier` (bootstrap, the ceremony over KMIP
    with host receipt verification, restore and negative modes, the signed-admin phase) and `pqctoday-kmip
    --educational-replication` with `--replication-so-pin-file`. The admin interface runs in its own per-connection
    application context with a real security-officer login.
  - The admin and ceremony interfaces addendum (draft 3.2, after two independent reviews) is
    `docs/proposals/pqctoday-key-replication-admin-interface-1.0.md`.
  - Recorded on two NXP i.MX 95 boards (FRDM-IMX95 and FRDM-IMX95-PRO, KMIP with TLS 1.3 X25519MLKEM768): 6 of 6
    replication ceremonies (AES-256, ML-KEM-768, ML-DSA-65, both directions) and 36 of 36 negative cases; 8 of 8 signed
    admin operations over KMIP with host-verified receipts, 12 of 12 admin negatives, and a live clone with rotated keys
    after the admin operations, 6 of 6 negatives; a TFHE seed custodian backed up offline over KMIP to the second board,
    where an independent compute-side check gave identical decrypt decisions on both boards.
  - The bridge serves the ceremony calls under the real interface name `PQCTODAY_KEY_REPLICATION_CEREMONY_1_0` with the
    addendum 6.9 envelopes (BeginReceive takes the BeginReceive DER, decoded strictly by the engine's own parser). The
    temporary lab name `PQCTODAY_KEY_REPLICATION_EDU_CEREMONY_TEST` stays as a deprecated alias for one release, with
    its flat 113-byte input.
  - The admin audit context carries the SHA-256 of the client certificate and the listener of the connection, so the
    engine's admin audit lines name the certificate (before, the hash was all zeros and the listener a fixed string);
    without a TLS connection the fields stay empty. (#326, #338, #339)

- **Rust engine (educational feature only): browser backup and recovery of ML-KEM-768 and ML-DSA-65 keys over the
  existing protected replication.** A new policy-bound Seed profile protects the retained seed (the 64-byte d||z of
  ML-KEM-768, the 32-byte xi of ML-DSA-65). Recovery regenerates the key through the existing seed key generation,
  checks it against the original public value, and keeps the seed so the recovered key can be backed up again. The
  legacy Expanded profile stays supported; a legacy key cannot gain Seed rights afterwards, and a Seed-profile key may
  move only to an Expanded destination (which drops seed retention), never the reverse. The destination policy selects
  the representation, so the request format is unchanged. After an explicit educational opt-in, the browser build
  exposes typed adapters (`pqctodaySelectEducationalReplicationProfile`, `pqctodayCreateReplicationPackage`,
  `pqctodayImportReplicationPackage`, `pqctodayCloneKey`); only requests, encrypted packages, signed receipts and
  handles cross the boundary, and no seed or private value is returned. `rust/build-wasm-bundle.sh --replication` builds
  this variant, and the engine bundle declaration lists the matching JavaScript, type files and `build-profile.json`.
  The amendment is in `docs/proposals/pqctoday-key-replication-interface-1.0.md`. Native tests and a built-WASM smoke
  test cover refusals and Seed and Expanded recovery identity, receipts and retry for both algorithms. (#386)

- **`scripts/publish_engines.py`: package the browser engines as a pinnable release.** For a GitHub release in its own
  tag series (`engines-N`) it writes one deterministic tarball per bundle (`<bundle>-<commit8>.tar.gz`),
  `engines-manifest.json` (the build commit, the tarball SHA-256, and the SHA-256 and size of every file) and
  `SHA256SUMS`; a `verify` mode checks release files, or a folder laid out like the consumer's, against the manifest.
  `engines/bundles.json` declares the bundles built here, and each bundle lists its files explicitly: the tool rejects a
  folder entry, so a declaration cannot sweep in consumer code (the `cacp-kmip` bundle is seven files). The tool never
  uploads, it prints the `gh release create` command, and it does not rebuild anything: a release attests which files
  were published, not that they rebuild bit for bit. `engines/README.md` explains the steps. (#359, #361)

- **`bench-harness`: native hybrid KEM and signature rows.** `HYBRID-SIG-MLDSA65-ECDSA-P256` (one `CKK_COMP_SIG` object
  through `CKM_COMP_SIG`) and `HYBRID-KEM-MLKEM768-X25519` (one `CKK_COMP_KEM` object through `CKM_COMP_KEM`) join the
  signature and KEM matrices at security level L3. They are PKCS#11 v3.3 working-draft composite operations, not a
  modelled pair of independent calls or a TLS/SSH hybrid group, and must stay labelled as such because the module
  reports Cryptoki 3.2. Provisioning now proves that key-agreement and KEM shared secrets are equal inside the HSM, by
  an HMAC computed under one handle and verified under the other (a tampered tag must fail), instead of reading
  `CKA_VALUE`. A new `--tenants 1|2` option (default 2) measures one workload for a per-core or whole-machine total, or
  keeps the two-tenant fairness split. (#382)

- **FHE browser matrix: timings, sizes and a staged-time export recorded as facts (educational feature only).**
  `docs/fhe-browser-matrix-plan-2026-10-03.md` now adds Firefox 155 beside Chromium and WebKit: all three pass the
  client-key known-answer test and the FheUint8 add under a fresh server key. Medians of three runs on a loaded M5 Max
  (10 to 16 of 18 cores busy) are recorded as upper bounds: server key + add + decrypt 5.5 to 5.7 s, module init 32 to
  96 ms, client key 1 to 3 ms. A quiet-machine section on the M4 Pro (14 cores, load 0.08 to 0.18 per core) records the
  compressed server-key export at 30,147,061 B, peak WASM memory of 101.5 MiB in every run and engine (a 100 MiB cap
  fails with a catchable trap, 102 MiB passes), and a wasm bundle of 6,356,732 B (1,054,159 B brotli). A test-only wasm
  export, `fheAddU8Staged`, which ships in no bundle, with `tests/browser/fhe-kat/run.mjs --staged`, times the stages
  separately; median of 5 runs on the M4 Pro: server-key generation 3.21 to 3.47 s, one homomorphic add 2.54 to 2.69 s,
  encrypt 2 to 3 ms, decrypt and client key under 1 ms, with the known-answer test passing and the sum 255 in all 15
  runs. No ceiling, regression guard or per-worker memory limit is set; the limits stay open. (#331, #336, #337)

- **`bench-harness`: AES-GCM migration profile.** The AES-128-GCM and AES-256-GCM sweep now covers 16 B, 64 B, 1 KiB,
  16 KiB, 64 KiB and 1 MiB payloads, and each point is also measured for decryption (including GCM tag verification
  on a ciphertext made once per worker). The matching test plan for the X1 VAES-512 comparison is
  `docs/vaes-512-x1-long-payload-test-plan-2026-10-25.md`; it states no result.
- **Optional test inputs for randomised operations, both engines (ACVP explicit-randomness model).** The value an
  operation would draw at random may be supplied by the caller; absent, behaviour is unchanged. `CKM_ML_KEM`
  encapsulation takes m and `CKM_ECDSA` signing takes k as the mechanism parameter; ML-DSA, SLH-DSA, their pre-hash
  variants and `CKM_ML_DSA_EXTERNAL_MU` take rnd/addrnd in an extended signing structure, which for `CKM_SLH_DSA`
  can also select the FIPS 205 internal interface; composite ML-KEM and ML-DSA (Rust engine) take both components'
  random values. Outside the PKCS#11 standard, for education and testing; see SECURITY.md. Every in-scope NIST ACVP
  group (ML-KEM encapsulation, ML-DSA and SLH-DSA hedged, pre-hash and internal) now byte-matches in both engines.
- The generic `CKM_HASH_ML_DSA` and `CKM_HASH_SLH_DSA` accept `CKM_SHA512_224` and `CKM_SHA512_256` as their hash,
  as the PKCS#11 v3.3 working draft allows.
- Rust engine: the PKCS#11 v3.3 working draft's own KMAC numbers. `CKM_KMAC128` / `CKM_KMAC256` with `CK_KMAC_PARAMS`
  and the `CKK_KMAC` key type work for `C_Sign` and `C_Verify`, beside the existing `CKM_KMAC_128` / `CKM_KMAC_256`
  vendor numbers, and give identical MACs (checked against the NIST SP 800-185 samples and an OpenSSL oracle).
  A result length of 0 (extendable-output mode) is refused for `C_Sign` and `C_Verify`, as the draft requires; the
  extendable-output mode itself is not offered because the `C_DigestXof*` functions it needs are not in the draft's
  header. The same missing functions are why the draft's `CKM_SHAKE_128` / `CKM_SHAKE_256` digest mechanisms, which the draft
  defines only for `C_DigestXof*`, are not implemented. A KMAC key may be any non-empty length, and the draft numbers
  advertise that (1 byte upward); the vendor numbers keep their earlier advertised range of 16 to 64 bytes so recorded
  results do not change, although they accept the same keys. Rules for the draft numbers: the key handle inside
  `CK_KMAC_PARAMS` must equal the key passed to `C_SignInit` / `C_VerifyInit`; the MAC length is 1 to 1,024 bytes; the
  customization string is up to 1,024 bytes. The C++ engine keeps the vendor numbers and does not carry the draft's
  composite or KMAC mechanisms.
- The committee draft this engine is checked against moves from commit `9ef73f9` to `c55388c`, which adds the KMAC
  identifiers to the header (with `CKM_SHAKE_128/256`, `CKA_FLAGS`, `CKA_SUPPORTED_PARAMETER_SETS` and the
  `CK_KMAC_PARAMS` type), and then to `a110ba8`, which leaves the header unchanged (it adds single-step functions, a
  creation-timestamp attribute and two IKEv2 mechanisms as text, none yet in the header); every identifier value
  recorded before is unchanged. The recorded extract and the provenance
  notes are updated.
- Tests and evidence: the `CKM_COMP_KEM` shared secret is measured equal to the HPKE-PQ hybrid KEM secret for X-Wing,
  MLKEM768-P256 and MLKEM1024-P384, in both directions, against the published CFRG and X-Wing vectors
  (`rust/kat/hpke/COMPOSITE-KEM-EQUIVALENCE.md`).

### Changed

- **KMIP policy presets: the final NIST IR 8547, and a precise RSA-3072 rejection message.** NIST published the final IR
  8547 on 27 October 2026. The five `pqc-migration-2030` presets no longer call it an initial public draft; they now say
  what the final report says: quantum-vulnerable public-key algorithms at 112-bit security and up are deprecated after
  2030 and disallowed under NIST standards and guidelines after 2035. Their compliance mapping reads "NIST IR 8547" and
  keeps its `stricter-than` status, because these presets hard-stop classical public-key algorithms at 2030. The
  RSA-3072 minimum in `fips-only` and `fips-only-global` is now justified by NIST SP 800-57 Part 1 Rev. 5 alone
  (RSA-3072 is its Table 2 size for 128-bit security, and 128 bits is the minimum for applying protection from 2031 in
  its Table 4), and the rejection message says so: "RSA >= 3072 (SP 800-57 Part 1 Rev. 5: the RSA size for 128-bit
  security, the minimum for applying protection from 2031; FIPS 186-5 minimum is 2048)". Wording only: algorithms,
  parameters and the 3072-bit minimum are unchanged. (#383, #385)

- **BSI policy presets note the October 2026 advice on Classic McEliece.** The comments and descriptions in
  `bsi-tr-02102.yaml` and `bsi-tr-02102-key-establishment.yaml` record that Germany's BSI advised on 1 October 2026
  against Classic McEliece for new developments, while TR-02102-1 (2026-01) still lists it for hybrid use. The
  allowlists and rules are unchanged. (#375)

- **`SECURITY.md` and the dependency comments now say where the `rsa` crate is still used.** They no longer list raw
  X.509, unprefixed PKCS#1, PSS salt, hash variants or PKCS#1-DER keys as native `rsa` fallbacks. They say that no
  native RSA private-key operation runs in `rsa` (all run in AWS-LC, 2048 to 8192 bits, checked by a test), and that the
  crate remains for the browser build's private-key operations, the openpgp fork's legacy path, and public-key, parsing
  and DER-conversion uses. The `--ignore RUSTSEC-2023-0071` in the dependency audit stays: `cargo audit` reads lockfiles
  and cannot scope an ignore to one target, and `rsa` is still in all three lockfiles. (#334)

- Rust engine: an HMAC key type (`CKK_SHA256_HMAC` and the rest of the family) or `CKK_HKDF` in a public- or
  private-key object is now refused with `CKR_TEMPLATE_INCONSISTENT`, as AES, generic secret, ChaCha20 and KMAC
  keys already were. The PKCS#11 specification does not require this for these types; it makes the check treat
  every secret key type the same way. The C++ engine already refused them (with `CKR_ATTRIBUTE_VALUE_INVALID`).
- Rust engine: X448 key agreement now refuses an all-zero shared secret, as X25519 already did (RFC 7748 section 6.2; RFC 9180 section 7.1.4 for DHKEM(X448)). The `x448` library refused the canonical encodings of the low-order points but not their non-canonical encodings (u = p and u = p + 1), which returned an all-zero secret. The check is on the result and covers key derivation, encapsulation, HPKE and the composite KEMs; such a peer key now fails with `CKR_ARGUMENTS_BAD` (derive: `CKR_ENCRYPTED_DATA_INVALID`), as on the C++ engine.
- Decapsulation (`CKM_ML_KEM`) and ECDSA verification now refuse a mechanism parameter, and a signing-context
  structure of any size other than the standard or extended one is refused instead of being read as absent.
- C++ `C_VerifySignature` returns `CKR_SIGNATURE_LEN_RANGE` for a wrong-length SLH-DSA signature, as `C_Verify` does.
- A pre-hashed message of the wrong length on the generic and hash-specific ML-DSA / SLH-DSA pre-hash mechanisms returns
  `CKR_DATA_LEN_RANGE` in both engines (previously `CKR_FUNCTION_FAILED` in the Rust engine).
- The generic `CKM_HASH_ML_DSA` and `CKM_HASH_SLH_DSA` are single-part only in both engines, as PKCS#11 v3.3 states: the C++
  engine no longer accepts a multi-part `C_VerifySignatureUpdate`/`Final` on them (`CKR_OPERATION_NOT_INITIALIZED`).

### Removed

- **54 internal planning and review documents are removed from the tree.** That is 39 under `docs/`, 9 under
  `kmip/docs/`, and `kmip/conformance/analysis/REMEDIATION_PLAN.md`, `mlxpqc/ANALYSIS.md`, `mlxpqc/TEST_PLAN.md`,
  `openssh-pkcs11/STATUS.md`, `rust/CK_ABI_NATIVE_COMPLIANCE_PLAN.md` and `softhsmrustv3design.md`. No code, CI or
  configuration opens them. Older entries below cite some of them by path; the files remain in git history. (#340)

- `CKM_PQCTODAY_ECDSA_EXPLICIT_K` (`0x80000015`) is retired in both engines: refused, no longer advertised, and the
  codepoint is never re-used. ECDSA with a supplied k is now `CKM_ECDSA` with k as its parameter.

### Changed

- **Licence: AGPL-3.0-only for the code written by PQC Today, LLC, with a commercial licence on request.** `LICENSE` is
  now the plain AGPL-3.0 text; the SoftHSM2 licence moved to `LICENSES/BSD-2-Clause.txt`, and the SoftHSM2 files keep it.
  `COPYRIGHT.md` says which parts are under which licence (vendored and patched crates, openpgp-pkcs11, strongSwan,
  OASIS material and the other third-party files keep their own) and how to ask for a commercial licence. Own files with
  a GPL-3.0-only, BSD-2-Clause or Apache-2.0 header, and the own crates' `Cargo.toml` and package fields, now say
  AGPL-3.0-only; the npm package is `AGPL-3.0-only AND BSD-2-Clause`. Versions published before 16 October 2026 stay
  under the licences they were released with.
- Engine notices: the three Rust bundles now also carry the AGPL text and the source offer for the code written here,
  and the OpenSSL Studio shims are AGPL-3.0-only.

### Added

- **Rust engine: composite ML-KEM and composite ML-DSA (PKCS#11 v3.3 working draft).** PKCS#11 v3.2 has no
  composite post-quantum/traditional keys; the OASIS PKCS 11 TC's v3.3 working draft (commit `9ef73f9`) does, and
  the engine now implements it, labelled "PKCS#11 v3.3 working draft". The engine still reports Cryptoki 3.2.0, and
  this is not a v3.3 conformance claim: no v3.3 profile or test cases exist yet.
  - A composite key is one object (`CKK_COMP_KEM` or `CKK_COMP_SIG`) holding both halves, in the encodings of the
    IETF drafts draft-ietf-lamps-pq-composite-kem-23 and draft-ietf-lamps-pq-composite-sigs-19. Private keys are
    sensitive and non-extractable by default. An imported key has both public halves re-derived and checked.
  - Composite ML-KEM (`CKM_COMP_KEM_KEY_PAIR_GEN`, `CKM_COMP_KEM`) through `C_EncapsulateKey` and
    `C_DecapsulateKey` for all 12 sets (ML-KEM-768/1024 with RSA-OAEP, ECDH P-256/P-384/P-521,
    brainpoolP256r1/P384r1, X25519 or X448). The shared secret is the draft's SHA3-256 combiner over both secrets, the traditional ciphertext and
    public key and the set's label, and comes back as a key handle.
  - Composite ML-DSA (`CKM_COMP_SIG_KEY_PAIR_GEN`, `CKM_COMP_SIG`, `CKM_COMP_SIG_EXTERNAL_HASH`) for all 18
    sets (ML-DSA-44/65/87 with RSASSA-PSS, RSA PKCS#1 v1.5, ECDSA P-256/P-384/P-521 or brainpoolP256r1/P384r1,
    Ed25519 or Ed448), single- and multi-part, with an optional context string.
  - Checked against the draft authors' test vectors for every set (decapsulation and verification), and against
    the draft authors' own reference code in both directions: their code verifies the engine's signatures and
    decapsulates the engine's ciphertexts to the engine's secret. The evidence is in
    `rust/kat/pkcs11-v33/validation/`.
  - The C++ engine does not have these mechanisms (recorded in `tests/differential/exceptions.json`).
- **Rust engine: brainpoolP256r1 and brainpoolP384r1.** Plain EC keys on these two curves can be generated,
  imported, used for ECDSA (`CKM_ECDSA` and its hash variants) and for ECDH (`CKM_ECDH1_DERIVE`, ECDH-as-KEM),
  and they complete the composite sets above (30 of 30). The curves come from RustCrypto's `bp256`/`bp384`
  0.14.0: pure Rust, constant-time, but not independently audited. They are checked against Project Wycheproof's
  brainpool ECDSA and ECDH files and the draft authors' vectors and reference code. They add about 320 KB to the
  browser bundle (+9.8%), so they sit behind the cargo feature `brainpool`, on by default;
  `rust/build-wasm-bundle.sh --no-brainpool` leaves them out. brainpoolP512r1 and the twisted curves are still
  refused with `CKR_CURVE_NOT_SUPPORTED`. KMIP does not offer plain brainpool EC keys yet; its composite sets include the brainpool ones.
- **KMIP: composite ML-KEM and all 18 composite ML-DSA sets, one engine key each.** KMIP 3.0 defines no composite
  algorithm, so these are vendor-extension `CryptographicAlgorithm` values (§11.12 `8XXXXXXX` range): the 10 further
  composite ML-DSA sets at `0x80000075`–`0x8000007E` (next to the 8 at `0x80000066`–`0x8000006D`) and the 12
  composite ML-KEM sets at `0x8000007F`–`0x8000008A`, named like `ML-DSA-87-ECDSA-P521` and `ML-KEM-768-X25519`
  (the Python client knows all 30).
  - A composite key is now one engine object (the v3.3 working-draft key above), not an ML-DSA key and a classical key
    tied together: `CreateKeyPair` uses the engine's composite key-pair generation, `Sign` / `SignatureVerify` work
    on composite keys (they refused them before), `Encapsulate` / `Decapsulate` use the draft's combiner, and `Get`
    of a composite public key returns its X.509 SubjectPublicKeyInfo. Composite keys made with the old two-key form
    are no longer read; nobody used them, and the test data was regenerated.
  - `Certify` issues composite-KEM certificates for composite-KEM keys only. It used to label a TLS hybrid key
    (`X25519MLKEM768`) as composite ML-KEM-768 + X25519, but those keys combine their secrets by plain
    concatenation, so anyone following the certificate would have derived a different key; such requests are now
    refused.
  - Composite keys of every supported set can be replicated in the educational replication build; the copy signs or
    decapsulates like the original.
  - The `hybrid-migration-window` policies gain an opt-in for composite key establishment
    (`x-pqctoday-composite-kem=required`, or `x-pqctoday-assurance=high` for ML-KEM-1024 + ECDH-P384), in the
    single file and in a new `hybrid-migration-window-key-establishment` module.
  - Checked through KMIP against the draft authors' test vectors (decapsulation for all 12 sets, verification for all
    18, and their certificates).
- **Rust engine: XMSS and XMSS^MT private keys report `CKA_KEYS_REMAINING`.** The v3.3 working draft gives these
  keys the standard remaining-signatures attribute already used by HSS. It is set at key generation, goes down with
  every signature, and is capped at 2^32-1 for trees larger than that.
- **Rust engine: an imported composite EC private key may carry its public key.** The drafts encode the EC half
  without the optional public-key field but ask implementations to be lenient with legacy encodings. An import that
  includes the field is accepted only when it matches the private key, and is stored without it.

- **Rust engine: the FHE custody mechanisms are listed.** `CKM_PQCTODAY_FHE_KEY_GEN`, `CKM_PQCTODAY_FHE_DERIVE_PUBLIC`
  and `CKM_PQCTODAY_FHE_DECRYPT` now appear in `C_GetMechanismList` and are answered by `C_GetMechanismInfo` (key size
  32 bytes, the seed; `CKF_GENERATE`, `CKF_DERIVE`, `CKF_DECRYPT`) in native builds once the replication profile is
  selected, which the KMIP server does with `--fhe-custody`. Before that they worked only for callers who already knew
  them. The test-only `CKM_PQCTODAY_FHE_ENCRYPT` stays unlisted. The C++ engine has no FHE custody. This follows the
  hardening tests below (spec `docs/proposals/pkcs11-ckm-pqctoday-fhe-proposal.md` revision 8, §8 and §10).
- **FHE custody hardening tests.** Known answers through the token for every registered parameter set (CKKS IDs 2, 3,
  4 and the test ring against the reference oracle files; TFHE ID 1 in the opt-in TFHE build), the refusal cases
  (wrong role, exhausted budget, another seed's ciphertext or lineage, oversized input at every entry point, keys that
  cannot be destroyed, generated or copied), decrypt counters across an engine restart, and mutation tests of every
  FHE parser, including the KMIP interface's inputs.

- The OpenSSL Studio engine bundle (`openssl-pkcs11`: `openssl.js` + `openssl.wasm`, the OpenSSL 3.6.3 command line
  with pkcs11-provider and the Rust engine linked in) is now built here: `scripts/build-openssl-studio-wasm.sh` links it
  into `build-wasm/engines-staging/`, and its C shims and OpenSSL patch moved to `wasm/openssl-studio/` (GPL-3.0-only;
  the patch is Apache-2.0). The bundle is declared in `engines/bundles.json`, so it can be published with the other
  engines. Its tarball carries third-party notices like the others: OpenSSL (marked as changed), pkcs11-provider, the
  OASIS PKCS#11 headers, the Emscripten runtime, the Rust crates compiled for `wasm32-unknown-emscripten`, and the
  GPL-3.0 text and source pointer for the shims.

### Removed

- `mlxpqc/`, the standalone Apple Metal ML-DSA-65 acceleration benchmark, moved with its history to the
  hardware-acceleration repository `pqctoday-org/pqctoday-hwpqc` (`ml-dsa/mlx`). It was never part of the HSM
  build, tests or releases, so nothing in the engine changes.
- The copies of third-party documents: the OASIS PKCS #11 v3.2 and KMIP 2.1/3.0 specification PDFs,
  HTML, DOCX and ZIP files, the FrodoKEM and Classic McEliece specifications, RFC 9180, and the snapshot of the
  OASIS PKCS 11 TC's v3.3 working tree. The repository keeps only what was extracted from them (the KMIP
  tag/enum and §6.1 JSON, the cross-reference fact sheets, the `.sha256` sidecars) and the two canonical
  OASIS v3.2 headers. `docs/refs/README.md` lists every document with its publisher link and SHA-256;
  `python3 docs/refs/fetch_refs.py` restores verified local copies, which git ignores. The v3.3 draft is
  now cited by its upstream commit (`oasis-tcs/pkcs11@2b25dd8`). No build, test or gate needs the documents.

### Security

- **openpgp add-on: `rsa` 0.9.10 and `x509-certificate` 0.25.** `openpgp/lib` pinned `rsa` 0.7 (resolving 0.7.2), inside
  the affected range of three open `rsa` advisories; the engine, KMIP, wasm, remoting and openmls-provider workspaces
  already resolved 0.9.10. Only one of the three is fixed by the new version (GHSA-9c48-w39g-hm26, a panic on prime ==
  1). The two Marvin timing advisories (GHSA-4grx-2x9w-596c, GHSA-c38w-74pg-36hr) have no patched release upstream;
  0.9.10 is outside their recorded range, so they close without being fixed. The audit therefore still ignores
  RUSTSEC-2023-0071, and the mitigation stays routing RSA private-key operations through AWS-LC. In this crate the only
  private-key use is `RsaPrivateKey::from_components`, to derive CRT parameters before a key is uploaded into the HSM;
  the RSA operation itself goes through the PKCS#11 session, and no automated test in the crate covers that path.
  `x509-certificate` 0.20 to 0.25 moves `ring` 0.16.20 (RUSTSEC-2025-0009, an AES overflow panic, and an unmaintained
  notice) to 0.17.14 with no source change. (#263)

- **Rust engine: PKCS#1 v1.5 signing in the pure-Rust RSA path is now blinded.** `sign_rsa` called the `rsa` crate's
  `Signer::sign`, which in 0.9.10 does not blind the private-key exponentiation, while the PSS signer in the same file
  already did. It now uses the blinded signer. Output is unchanged (PKCS#1 v1.5 has no salt). The `rsa` crate has no
  constant-time release upstream, so blinding is the available mitigation. When this was made, native builds reached
  this path for the v1.5 variants AWS-LC does not expose (MD5, SHA-1, SHA-224, SHA-3); native builds now run RSA
  private-key operations in AWS-LC, as the entry "RSA private-key operations run only in AWS-LC on the boards and the
  Mac" records. A new test signs twice and requires byte-identical output, and requires AWS-LC to decline the
  mechanisms it uses so that it cannot drift onto the fast path. (#265)

- **Remoting services: configurable user PIN and token label, and a fixed label buffer.** The gRPC and REST PKCS#11
  remoting services always served their in-memory token on the benchmark PIN `1234`, and the token label came back as
  `pqctoday-remoting` followed by NULs and stray heap bytes. The user PIN now comes from `PKCS11_REMOTE_USER_PIN_FILE`
  (first line) or `PKCS11_REMOTE_USER_PIN`, and the label from `PKCS11_REMOTE_TOKEN_LABEL`. When they are unset the
  defaults (`1234`, `pqctoday-remoting`) stay, so sandbox, bench-harness and developer runs are unchanged. A configured
  PIN that is unreadable, empty or outside 4 to 256 bytes stops startup instead of falling back to the default. The SO
  PIN, which no client uses, is random per process, and the PIN comparison no longer returns at the first differing
  byte. In the engine, `C_InitToken` reads exactly 32 label bytes (PKCS#11 v3.2 section 5.6), but the native helper
  passed the bare label (17 bytes for `pqctoday-remoting`), an out-of-bounds read; it now passes a 32-byte blank-padded
  buffer, truncated on a UTF-8 boundary, which also fixes the KMIP server's token label. (#352)

- **Rust engine: RSA private-key operations run only in AWS-LC on the boards
  and the Mac (RUSTSEC-2023-0071, the "Marvin" timing attack).** Native builds
  now perform every RSA private-key operation in AWS-LC, whose RSA is blinded
  and constant-time: signing (all PKCS#1 v1.5 and PSS variants, any salt, raw
  and bare PSS), decryption and key unwrapping (PKCS#1 v1.5 and OAEP, any
  hash/MGF pair, PKCS#1 or PKCS#8 keys), sign-recover and key generation. The
  pure-Rust `rsa` crate no longer runs any of them natively; a test drives every
  RSA private-key mechanism and fails if it does. Natively, RSA private-key
  operations and key generation are limited to 2048–8192-bit keys, and other
  sizes return `CKR_KEY_SIZE_RANGE`. Verification and encryption with smaller
  or larger public keys still work, and RSA mechanisms now advertise
  2048–8192 bits. The browser (WASM) build is unchanged apart from one fix
  below.
- **Raw `CKM_RSA_PKCS` signing was not blinded** (all builds, including the
  browser): it now is. Signatures are byte-for-byte unchanged.

### Fixed

- **C++ engine: `C_GetMechanismInfo` for EC derivation and BIP32, and a seed-length check on
  `CKM_BIP32_MASTER_DERIVE`.** `CKM_ECDH1_DERIVE` and `CKM_ECDH1_COFACTOR_DERIVE` now report `CKF_EC_F_P | CKF_EC_OID |
  CKF_EC_UNCOMPRESS`, as `CKM_ECDSA` and `CKM_EC_KEY_PAIR_GEN` already did (a derive over a named prime curve with an
  uncompressed peer point already worked; only the claim was missing). `CKM_X25519` and `CKM_X448` report key sizes
  255/255 and 448/448 instead of 0/0, and `CKM_BIP32_CHILD_DERIVE` reports 32/32. `CKM_BIP32_MASTER_DERIVE` now reports
  16/64 and enforces it: a seed shorter than 16 or longer than 64 bytes returns `CKR_KEY_SIZE_RANGE` and the seed is
  wiped (before, any length derived); BIP-32 allows 128 to 512 bits, and 64 bytes is what BIP-39 produces. The X25519,
  X448 and BIP32 mechanisms are vendor mechanisms outside PKCS#11 v3.2, and the EC chapter's flag rule is advisory, so
  these are consistency fixes rather than conformance fixes. (#270)

- **Rust engine: `C_DeriveKey` ignored the key type in the template.** A derived secret key was always
  `CKK_GENERIC_SECRET`, so a key derived for ChaCha20-Poly1305 or AES-GCM failed at `C_EncryptInit` with
  `CKR_KEY_TYPE_INCONSISTENT` once the key type was checked against the mechanism. That broke the hybrid HPKE key
  schedule when it is composed from separate PKCS#11 calls. The secret-key output path now applies a template-supplied
  `CKA_KEY_TYPE` (PKCS#11 v3.2 section 6.43.3): a type that is not a secret-key type returns
  `CKR_TEMPLATE_INCONSISTENT`, and a length that does not fit the requested type returns `CKR_KEY_SIZE_RANGE`. A
  template that is silent still yields `CKK_GENERIC_SECRET`, and the derived value is unchanged. (#272)

- **SP 800-108 key derivation follows the caller's counter and iteration-variable placement (both engines).** PKCS#11
  v3.2 describes the iteration-variable entry as identifying its location in the constructed PRF input, so the order of
  the caller's `CK_PRF_DATA_PARAM` array now decides each round's layout in counter, feedback and double-pipeline modes.
  The placement with the counter ahead of K(i-1) / A(i) was unreachable in both engines, so comparing the engines could
  not see it.
  - C++ engine: counter mode is now an SP 800-108 section 5.1 loop written on `EVP_MAC` (OpenSSL's KBKDF provider fixes
    the counter first), and feedback and double-pipeline build each round from ordered segments instead of always
    emitting the iteration variable first. A counter is big-endian unless `CK_SP800_108_COUNTER_FORMAT` asks for
    little-endian, which the old code ignored. A counter width outside 8, 16, 24 or 32 bits is refused up front with
    `CKR_MECHANISM_PARAM_INVALID` (it surfaced as `CKR_FUNCTION_FAILED`), as the Rust engine does. All 12 NIST ACVP
    placement cases now match, and the 32 cases that passed before still pass.
  - Rust engine: a new iteration-variable segment lets the chaining value sit where the caller placed it, and feedback
    and double-pipeline no longer reject a conformant iteration variable with a null `pValue` (38 NIST cases; for a
    fixed imported base key both engines now derive the same bytes).
  - Without an iteration-variable entry the previous layout is kept in both engines. A new vector file,
    `tests/acvp/sp800_108_kbkdf_placement_test.json` (56 NIST ACVP cases covering all five `counterLocation` values in
    all three modes), is run against the Rust engine's HMAC cases. (#274, #275, #277)

- **Rust engine: Ed25519ph and Ed448ph bind the `CK_EDDSA_PARAMS` context.** The pre-hash sign and verify functions
  passed no context, so `pContextData` was accepted and silently dropped, and the engine returned `CKR_OK` with a
  valid-looking signature of a different scheme than the one selected (RFC 8032 binds the context into the dom2/dom4
  prefix of both hash calls). The context is now a required argument of both functions, so a caller cannot leave it out.
  An empty context behaves byte for byte as before, and a context over 255 bytes is refused with
  `CKR_MECHANISM_PARAM_INVALID`. The 20 NIST ACVP pre-hash vectors already in the repository (10 Ed25519ph, 10 Ed448ph,
  each with a non-empty context) were loaded by no test; they now pass on byte-exact signature equality. The `C_Sign`
  and `C_Verify` entry points needed a further fix, recorded in the entry "Ed25519ph and Ed448ph still dropped the
  context through `C_Sign` and `C_Verify`". (#276)

- **Rust engine: RSA private keys can be created from their PKCS#11 components.** PKCS#11 v3.2 Table 38 defines an RSA
  private key by `CKA_MODULUS`, `CKA_PUBLIC_EXPONENT`, `CKA_PRIVATE_EXPONENT`, the primes, the exponents and the
  coefficient, with no `CKA_VALUE`; the engine refused such a template with `CKR_TEMPLATE_INCOMPLETE` and accepted only
  a PKCS#8 blob in `CKA_VALUE` beside the components. It now builds the PKCS#8 value from the components (the full CRT
  set, or only n, e and d with the primes recovered), checks supplied CRT values against those derived from p, q and d,
  and refuses an inconsistent template. `CKA_VALUE` stays hidden from `C_GetAttributeValue`. Two checks also apply to
  the blob route: a public exponent of 2^33 or more is refused with `CKR_ATTRIBUTE_VALUE_INVALID` (a blob for a
  34-bit-exponent key used to import as `CKR_OK` although no RSA library in the Rust engine can load it), and components
  that disagree with the blob return `CKR_TEMPLATE_INCONSISTENT`. The exponent limit is deliberate: the `rsa` crate and
  AWS-LC both reject these exponents, while OpenSSL, in the C++ engine, accepts them. Of the NIST RSA-OAEP vectors, the
  2 small-exponent keys now import from components and decrypt NIST's ciphertext, and the 18 wide-exponent keys are
  refused. (#278)

- **C++ engine: one HSS or XMSS operation broke later HMAC operations on the same session.** After `C_Sign` or
  `C_Verify` with `CKM_HSS`, `C_Sign` with an HMAC returned `CKR_KEY_HANDLE_INVALID`, even for a freshly imported key,
  and `C_Verify` rejected a correct MAC. The session kept the stateful mechanism (HSS, XMSS or XMSS^MT) and key handles
  after the operation ended, and routed the next operation into the stateful path. `Session::resetOp()` now also resets
  the mechanism and clears the sign and verify key handles. The Rust engine was not affected. A session-manager test and
  a compliance case (stateful operation, then HMAC sign and verify on the same session) cover it. (#312)

- **PKCS#11 v3.3 working-draft audit: gaps closed in the Rust engine, and ML-DSA µ generation in the C++ engine.** A
  comparison of the published v3.2 with the draft (68 changes, from OASIS TC commit `e8a56b8` to `9ef73f9`) found 13
  places where the Rust engine fell short; all 13 are fixed, each with a test that fails without the fix. Four
  follow-ups are included.
  - `CKM_ML_DSA_EXTERNAL_MU_GEN` from a key handle: the Rust engine hashed the object's raw value, so a private-key
    handle gave a wrong µ and signatures over it never verified, and it accepted any object. The key is now resolved
    like any other key (hidden or non-key objects give `CKR_KEY_HANDLE_INVALID`, non-ML-DSA keys
    `CKR_KEY_TYPE_INCONSISTENT`), tr is always computed from the public key (re-derived when a private key is given),
    and a wrong-length µ gives `CKR_DATA_LEN_RANGE`. The C++ engine has the same fix. On the native path that remoting
    and KMIP use, a wrong-length external µ also returns `CKR_DATA_LEN_RANGE` (it was `CKR_ARGUMENTS_BAD`), and gRPC and
    REST report it as a client error (InvalidArgument / 400).
  - Templates: the published v3.2 values `0x62a` / `0x62b` and the v3.3 values `0x4000062a` / `0x4000062b` of the
    encapsulate and decapsulate template attributes are treated as the same attribute; `C_GetAttributeValue` returns a
    proper `CK_ATTRIBUTE[]` with the two-call length protocol; nested templates are refused; every path that stores a
    template deep-copies it. `CKA_DECAPSULATE_TEMPLATE` and `CKA_UNWRAP_TEMPLATE` are applied to the new key and then
    checked against the caller's template, and `CKA_DERIVE_TEMPLATE` now works the same way in the common and BIP32
    derive paths (it was only compared, so an omitted attribute was refused instead of applied); a conflict returns
    `CKR_TEMPLATE_INCONSISTENT`. The C++ engine compares `CKA_UNWRAP_TEMPLATE` with the caller's template but does not
    yet add it to the new key.
  - A key template can no longer create a token object in a read-only session: unwrap, authenticated unwrap, decapsulate
    (ML-KEM, vendor KEMs, composite KEM) and derive check the final `CKA_TOKEN` after the template is applied and return
    `CKR_SESSION_READ_ONLY`.
  - Stateful signatures: HSS key generation reads `CKA_HSS_LEVELS`, `CKA_HSS_LMS_TYPES` and `CKA_HSS_LMOTS_TYPES` from
    the template (the legacy mechanism parameter still works, labelled a vendor extension, and the two must agree), and
    the remaining-signatures count is kept on the private key only, at `CK_ULONG` width, capped at 2^32-1. Exhausted
    XMSS and XMSS^MT keys give `CKR_KEY_EXHAUSTED`, which KMIP reports as `UsageLimitExceeded`. HSS, XMSS and XMSS^MT
    now sign multi-part, as v3.3 allows; the one-time key is used only at `C_SignFinal`. `C_VerifySignatureUpdate`
    enforces the single-part rules.
  - `C_SetPIN` no longer returns a code reserved for `C_Login`: with no user PIN set it returns `CKR_PIN_INCORRECT`
    instead of `CKR_USER_PIN_NOT_INITIALIZED`.
  - Both engines accept multi-part `CKM_ML_DSA_EXTERNAL_MU` although the draft makes it single-part only, and the HSS
    remaining count differs from the C++ engine; both are recorded in `tests/differential/exceptions.json`. (#379, #380)

- **KMIP: quantum-safety classification, demo CA setup and policy lint for composite and hybrid algorithms.** The
  quantum-safety classification now covers every algorithm: SecP384r1MLKEM1024, XMSS, HSS, FrodoKEM, Classic McEliece
  and the pre-hash variants were wrongly reported as not quantum-safe. The demo CA setup now handles every composite
  signature profile (one was silently dropped), and the policy lint accepts exactly the composite names that exist.
  Stale policy text, a vector count and a citation were corrected. The composite mechanisms themselves are recorded in
  the entry "Rust engine: composite ML-KEM and composite ML-DSA (PKCS#11 v3.3 working draft)". (#376)

- **Rust engine (educational feature only): hardening shared by CKKS and TFHE custody.** The sealed-release size query
  returns an upper bound; a copy of the seed is no longer left in cloned attributes; the AES key schedule is zeroized;
  template `CK_ULONG` values and attribute types above 32 bits are refused; and the type gates are exact. The streamed
  CKKS key custody that arrived with these fixes is recorded in the entry "Rust engine (educational feature only):
  streamed CKKS evaluation keys". (#351)

- **Rust engine: no leftover secret objects when a hybrid-KEM combiner fails part-way.** The intermediate secrets
  the combiner registers are now removed on every path, not only on success, and the derive helpers wipe their
  copies of key material.
- **Rust engine: the TFHE parameter fingerprint named the wrong library commit.** The TFHE-rs 1.8.1 commit encoded in
  `CKA_PQCTODAY_FHE_PARAM_HASH` for registry ID 1 had a typo (one hex digit dropped). The engine now encodes the real
  commit (`187fc0b9…43b6db`), so the hash changes from `2ce45553…` to `e3219e9e…`. TFHE keys made before this change
  carry the old hash and must be generated again. Results recorded with the old hash are superseded by re-runs. CKKS
  keys are unaffected.
- **Rust engine: the FHE "released" audit entry is written only once the result exists.** Before, it was logged
  before the sealed result was built, so a sealing or signing failure left a "released" entry for a result that never
  left the token.
- **Rust engine: an FHE decrypt counter unit could be spent twice.** Decryptions on the same key at the same time
  could pass the budget check with the same count, so a key could release more results than its policy allows: in a
  test with 16 threads, a key with a budget of 12 released between 21 and 25. The counter is now reserved under a lock.
  Closing a session also ends its pending FHE decryption.
- **Rust engine: FHE decryption checks the caller's role first.** In native builds without the opt-in TFHE feature, a
  decryption call with a handle that was not a CKKS key returned a key-type error before the role check, so the
  security officer or a session that was not logged in got the wrong error and could tell CKKS keys from other
  handles. The role is now checked first, as the specification orders.

- **CKKS decryption flooding now follows the published analysis (educational
  feature only).** The flood width now follows Corollary 2 of Li, Micciancio,
  Schultz and Sorrell (CRYPTO 2022, ePrint 2022/816): the noise added to each
  coefficient has standard deviation √(24·q·n)·2^(λ_s/2)·B, where n is the
  ring degree and B the registry's bound on the release-level error. q is now
  the total number of releases a seed's lineage can make, (maxReplicas + 1) ×
  maxDecrypts, because each replica keeps its own decrypt counter. The previous
  width, 2^(λ_s/2)·√maxDecrypts·B, was about 10.3 bits narrower than the
  analysis requires (the √24 and √n factors) and counted one copy only.
  For registry ID 3 under the test policy (λ_s = 30, 10,000 decrypts,
  4 replicas), σ goes from 2^57.64 to 2^69.10.
  Two related changes: a CKKS seed replica is now installed only under a
  replication policy with the same `maxReplicas` as its source, so that every
  copy computes the same q. Two-prime releases (registry ID 3) may now flood up
  to σ = 2^80; one-prime sets keep the 2^62 limit. Details:
  `docs/proposals/pkcs11-ckm-pqctoday-fhe-proposal.md` §6.4 and §6.6.
- **FHE browser build no longer panics on first use (educational feature
  only).** A new test-only browser build of the token's TFHE code, with a
  Playwright runner, checks the client-key known-answer vector in desktop
  browsers. Its first run found that the `educational-fhe` browser build
  panicked as soon as it made a key, because TFHE-rs has no entropy source in
  a browser without its JavaScript feature. That feature is now enabled for
  browser builds only, and the check passes in Chromium 153 and WebKit 26.6.
  No shipped bundle uses `educational-fhe`. Plan and results:
  `docs/fhe-browser-matrix-plan-2026-10-03.md`.

- **Rust engine: one process per durable token store.** Opening a SQLite
  token store now takes an exclusive lock on the store directory, and a
  second process (or a second store object) opening the same directory is
  refused with a clear error. Previously two processes could share a store,
  and each kept its own copy of the token in memory, so a logout in one and
  a write in the other could leave the same key stored twice. Re-pointing
  the same process at its store still works.

### Added

- **Rust engine (educational feature only): CKKS registry ID 4 makes the token's key export usable in OpenFHE
  v1.6.0.** The new set, `CKKS_N16QP1720H192H32_OPENFHE_V1_6_0_MATCH128`, uses the
  moduli, digit layout and bootstrapping key list that OpenFHE builds for ring degree 2^16 with its 128-bit
  security check passing: 79 keys, 6.54 GB of streamed halves. That includes the two keys OpenFHE needs for its
  sparse secret. One of them lives over two auxiliary primes, so there is one new key kind (6); existing sets,
  key lists and known answers are byte-identical, and the generator stays at version 1 with one more row in its
  freeze table. The set releases to its owner only, without noise flooding: no flood bound has been measured for
  it, and the token now states that rule explicitly. A decryption policy that lists a third-party recipient, or
  floods the owner release, for such a set is refused at enrolment, and the decrypt path refuses both again. IDs 2,
  3 and 0x8002 are not affected. The reference notes and the OpenFHE end-to-end run are in the pqctoday-fhe
  repository (`docs/ckks/ckks-openfhe-registry-entry-spec-2026-10-12.md`).
- **Rust engine (educational feature only): streamed CKKS evaluation keys.**
  Behind the non-default cargo feature `educational-ckks` (implied by
  `educational-fhe`; it does not pull in TFHE-rs), an FHE seed can now hold a
  CKKS secret compatible with Lattigo v6.2.0. The token regenerates the
  secret from the seed and never stores it. The public key and the
  bootstrapping evaluation keys, a set of several GB, leave the token as
  bounded, deterministic chunks through `CKM_PQCTODAY_FHE_DERIVE_PUBLIC`
  parameter version 2 (descriptor, public-key chunk, evaluation-key chunk), so
  the token never holds the whole set. The token records every chunk it hands
  out for an export and, once every chunk has been exported exactly once, signs
  a manifest of their SHA-256 hashes with its ML-DSA-65 receipt-signing key
  (kind 6, `"PQCToday CKKS Manifest 1.0"`), so a receiver can check the set
  against the token rather than the host. `CKM_PQCTODAY_FHE_DECRYPT` decrypts a
  release-level ciphertext under FHE decryption policy version 2: rounding for
  the owner, noise flooding for third-party releases by default, and caps on
  the value count, range and scale. Registry IDs 2 (Lattigo's default
  bootstrappable set) and 0x8002 (an insecure N = 2^10 ring for tests). The
  chunk bytes match the pqctoday-fhe reference generator (built on Lattigo)
  byte for byte. A new example, `ckks_custodian`, runs the export and
  decryption from the command line.
- **Rust engine (educational feature only): faster CKKS key export.** The
  token keeps the regenerated secret, the last error polynomial and, per
  modulus, the NTT tables and the secret in NTT form for the length of an
  export, instead of rebuilding them on every call. These caches are zeroized
  when the session closes, on logout, after 30 s idle and when the seed is
  destroyed. The limbs of a chunk run on parallel threads, and the AES-CTR
  keystream is produced 64 blocks at a time. Output bytes are unchanged. On
  one M5 Max core the full registry ID 2 set went from 36.2 s to 22.3 s; six
  threads take 12.5 s. Two environment variables set the limits:
  `PQC_CKKS_THREADS` (default: available cores; 1 in the browser) and
  `PQC_CKKS_CACHE_MB` (NTT cache size, default 64; 0 turns it off).
- **Rust engine (educational feature only): CKKS key rotation by the Security
  Officer.** `CKM_PQCTODAY_FHE_DERIVE_PUBLIC` parameter version 3 streams one
  key-switching key from an old seed's secret to a new seed's secret, so a
  server can move stored ciphertexts to the new secret without decrypting
  them. Only an SO session may call it. The new seed must have been generated
  by this token, use the same parameter set, and have an equal or stricter
  decryption policy. A seed rotates once, to one target, and never back. The
  token signs a rotation manifest (`"PQCToday CKKS Rotation Manifest 1.0"`)
  once every digit has been exported. After the server reports that
  re-encryption is finished, `retire_old_seed` lets the SO destroy the old
  seed; it refuses a seed whose rotation manifest was not signed.
- **Rust engine (educational feature only): CKKS registry ID 3 for flooded
  third-party releases.** A second parameter set,
  `CKKS_N16QP1468H192H32_METABTS2_LATTIGO_V6_2_0`, runs two bootstraps per
  refresh at scale 2^90 and releases over two primes (q0·q1, 105 bits). That
  leaves room for flooding at 30 bits of statistical security; with it,
  released values kept 22.6–22.8 bits of precision on the Mac and both
  boards. Its ciphertexts use
  serialization version 3 (`PQCKKS03`, release type `CkksPlaintextQ1`); IDs 2
  and 0x8002 keep version 2. Flooding is computed in 128-bit arithmetic. The
  noise bound used to size it (log2 B = 36) was measured with the reference
  generator. A policy may set a scale up to the set's own 2^90 only when every
  set it lists releases over two primes.
- **Rust engine (educational feature only): CKKS generator version 1 is
  frozen.** Registry IDs 2, 3 and 0x8002 and the rotation key are pinned in
  `rust/src/replication/fhe_ckks/freeze.rs`: parameter hashes, key lists, KDF
  labels and contexts, and the SHA-256 of each known-answer file. A test fails
  if any of them changes while the generator version stays 1, so a change to
  the bytes needs a new generator version. Registry ID 2 now has its own
  known-answer file (`rust/kat/fhe-ckks-kat-2.json`). The local gate also runs
  the CKKS integration suites.
- **Rust engine (educational feature only): signed record when an old CKKS
  seed is retired.** Before `retire_old_seed` destroys the old seed of a
  rotation, it now writes a retirement record to the token: a public token
  object that cannot be changed or deleted, signed with the receipt-signing key
  (`"PQCToday CKKS Rotation Retirement 1.0"`). It names both seeds' lineages,
  the parameter hash and the retirement time, and links to the signed rotation
  manifest through the rotation descriptor's hash. `retire_old_seed` now
  returns the record's handle, `verify_ckks_rotation_retirement` checks it, and
  the `ckks_custodian` example saves it. Before, retirement was recorded only in
  the audit log. Generator output is unchanged.
- **Rust engine (educational feature only): a replicated seed stays refused as
  the new seed of a CKKS rotation.** This now has its own test with a real
  replica of a seed generated on another token, and the documentation says why:
  replication of a rotation is not designed, because copies of the new secret
  on other tokens would be outside this token's rotation rules. A replica may
  still be the old seed.
- **Documentation (educational feature only): how CKKS releases are flooded.**
  The FHE mechanism specification
  (`docs/proposals/pkcs11-ckm-pqctoday-fhe-proposal.md` §6.6) now states that
  the flooding noise is a rounded continuous Gaussian (Box–Muller on the token
  DRBG), not the discrete Gaussian of the published analysis (Li, Micciancio,
  Schultz and Sorrell, CRYPTO 2022). The time of a single draw depends on the
  value drawn: on the MX95 Pro, about 21 ns out of 230–390 ns per draw,
  depending on the Box–Muller angle. The time of whole releases showed no
  measurable dependence on the noise. A constant-time discrete Gaussian
  sampler is not implemented. §6.7 records the rotation retirement record,
  the replica rule, and an open question: whether someone who holds the old
  secret can read a switched ciphertext without the original is not
  established.

- **FHE browser matrix: memory, worker recovery and a gate step (educational
  feature only).** In Chromium, WebKit and Firefox, building the token's 30 MB
  public server-key export peaks at about 101 MB of WASM memory and takes
  about 2.5 s. A worker killed in the middle of an operation is replaced, and
  the replacement passes the known-answer check, in under 80 ms. The local
  gate now builds the browser bundle and runs both checks in all three
  browsers. Playwright 1.63.0 is pinned as a development dependency.
  A new `--cap-mb` mode of the browser runner also shows what happens in a
  memory-starved tab: below about 102 MiB the server-key export fails with a
  catchable error in all three browsers, nothing crashes, and a fresh worker
  recovers at once.
  The token's saved state also survives a killed worker: the page keeps the
  snapshot in IndexedDB, a new worker restores it, and the key comes back
  under the same handle in all three browsers. The local gate now runs this.

- **Rust engine: per-connection application contexts (C1).** A server that
  hosts many clients in one process can now give each connection its own
  PKCS#11 application, as v3.2 §5.6 defines it. A security officer on one
  connection and a normal user on another can be logged in at the same time;
  before, the second login failed with `CKR_USER_ANOTHER_ALREADY_LOGGED_IN`.
  Each context keeps the v3.2 rules on its own. Native C, WASM and remoting
  callers stay in one default context and behave exactly as before.
  - The KMIP listener creates a context after each successful mTLS handshake,
    records the client certificate's SHA-256 and the listener address, and
    destroys the context, with all its sessions, when the connection ends.
  - A logout no longer re-keys private handles while another context on the
    token is still logged in, so that context's handles and stored records
    stay valid. The re-key runs when the last login ends. Until then, a
    context that logged out cannot log in again on that token
    (`CKR_USER_TOO_MANY_TYPES`), so its old handles stay invalid.
  - `C_CloseAllSessions` closes only the calling application's sessions.
  - New tests: `rust/tests/c1_app_contexts.rs`,
    `rust/tests/replication_store_contexts.rs` and
    `kmip/tests/c1_connection_context.rs`.

- **Rust engine (educational feature only): groundwork for remote
  administration of replication.** Enrolling a CRL or policy, rotating the
  recovery key and issuing the device CRL each now split into a validation
  step that changes nothing and one atomic commit. That commit is the point
  where a later signed admin request will add its own records. Behaviour of
  the existing calls is unchanged; they now hold the replication operation
  lock for both steps. `begin_receive_len` returns the exact size of a
  `BeginReceive` request without generating randomness, signing, reserving
  a challenge or changing the token.
  The SO can now re-issue all five function keys and certificates in one
  step. The previous set is retired, retired certificates still verify, a
  backup sealed to the retired recovery key still restores, and the
  device-CRL number keeps increasing. Revoking a certificate by its bytes is
  now limited to retired certificates the token still holds; active or
  foreign certificates are refused.
  Signed remote administration of replication (admin addendum 1.0): the SO
  enrolls one admin-authority certificate per token on the board, and from
  then on can run CRL and policy enrollment, recovery-key rotation, function
  re-issuance and device-CRL issuance as requests signed by that authority.
  Each request must carry the token's current one-minute nonce and the next
  sequence number. It commits atomically with a replay-ledger entry and
  returns a receipt signed by the token. An exact retry returns the same
  receipt. Host-side helpers build and sign requests and verify receipts.
  Admin audit records now carry the interface, the function ordinal and the
  submitting connection's authenticated metadata (role, client-certificate
  hash, listener, correlation), read from its application context, and the
  durable replay-ledger entry records the same. Refused admin calls are
  audited with their request hash and result.

- **Rust engine (educational feature only): FHE P1, the FHE seed as a
  replicable key class.** Adds the FHE custody numbers (private authority
  §1.4.5, merged as `b80c856b`), all seven FHE attributes immutable and never
  caller-supplied, and SO enrollment of the typed decryption policy (FHE plan
  §6.3) with an "equal or stricter" ordering. The seed's recovery descriptor
  travels as the K4 package extension, bound by the signed header and validated
  at import; unsupported generator versions and tampered descriptors are
  refused, and a destination without the seed's decryption policy installs
  nothing. P1 uses an opaque test-only seed fixture (no TFHE backend; no
  decryption or key-regeneration claim yet; the fixture exists only in
  `test-support` builds).

- **Rust engine (educational feature only): FHE P2, a real TFHE-rs backend
  for the FHE seed.** It sits behind the non-default cargo feature
  `educational-fhe`, which pins `tfhe = "=1.8.1"` (integer API only;
  BSD-3-Clause-Clear, educational use only because of the upstream patent
  notice). The token derives the TFHE client key from its seed with a fixed KDF
  (HMAC-SHA-384, known-answer test included), never stores it, and drops it
  after each operation. `CKM_PQCTODAY_FHE_DERIVE_PUBLIC` exports only the
  compressed server key or the compact public key. `CKM_PQCTODAY_FHE_DECRYPT`
  enforces the enrolled typed decryption policy (allowed and never-release
  types, predicates, recipients, a durable decrypt budget). It releases
  plaintext either to the owner or as an HPKE-sealed release signed by the
  token, which is bound to the lineage, policy, recipient and counter. A new
  example, `fhe_custodian` (`init`, `export`, `decrypt`), runs the programme's
  stage F in software. It exports the public material, an ML-DSA-65-signed
  manifest per blob, key-attestation evidence for the signing key, the test
  root and the CRLs, so an untrusted compute server can verify the material
  before it uses it.
  `fhe_custodian verify-signer [--now <unix>] <dir>…` is the data owner's
  check before trusting an export's signing key. It verifies the key's
  attestation evidence against the export's root and revocation lists, checks
  that the evidence belongs to that export and that the attested key is the
  export's ML-DSA-65 signing key held non-extractable in the token, and prints
  one JSON line per directory. Several directories must share one root and one
  FHE key lineage. It reads public files only and never opens the token.

- **Pre-push hook allows delete-only pushes.** Deleting a remote branch
  (`git push origin --delete <branch>`) sends no commit, so the hook no longer
  asks for a `.gate-ok-<sha>` marker when every ref in the push is a delete.
  Any push that sends a commit, including one mixed with deletes, still needs
  the marker. `tests/test-pre-push-hook.sh` covers both cases and runs as a
  gate step. Re-run `scripts/install-hooks.sh` to pick up the new hook.

- **Rust engine (educational feature only): key hierarchy, key attestation and
  protected replication of non-extractable keys — K2–K4.** It sits behind the
  non-default cargo feature `educational-replication` and stays inert until a
  caller explicitly selects the educational profile. No shipped native or WASM
  build enables it. A token generates its device identity key in-token and
  enrolls under a host-side test manufacturing root. It then certifies five
  single-purpose function keys and keeps CRLs, policies, challenge reservations,
  a consumption ledger and receipts as immutable token objects. AES-128/192/256,
  ML-KEM-768 and ML-DSA-65 keys that were bound to an enrolled policy at
  generation can be cloned to another enrolled token, backed up offline and
  restored. The package is signed, recipient-bound and sealed with ML-KEM-768
  HPKE, and plaintext key material never leaves the engine. Import is atomic, a
  retry after a crash recovers the same key and the byte-identical receipt, and
  replica budgets are conserved across a lineage. `PQCTODAY_KEY_REPLICATION_1_0`
  becomes discoverable through `C_GetInterface*` only in that configuration.
  Standard wrapping, copying and attribute writes still refuse these keys in
  every build. This is a software token using documentation-only OIDs and the
  host clock: it makes no hardware, production-identity or rollback-resistance
  claim. Design notes, the independent K0B review and its dispositions are in
  `docs/k2-k4-replication-implementation-notes-2026-10-02.md`.

- **A non-advertised ABI and wire specification for protected replication of
  non-extractable keys.** `PQCTODAY_KEY_REPLICATION_1_0` is a separate named
  interface discovered through `C_GetInterface*`; it does not extend
  `CK_FUNCTION_LIST_3_2` or weaken ordinary wrapping. Package create/import
  are normative and `CloneKey` is a same-module convenience wrapper. The ABI
  type is pinned in the Rust engine, but release discovery remains disabled
  until the locally committed private-authority reservations land upstream,
  production OIDs are allocated, and protocol review and acceptance vectors
  close.
- **The local gate caps the shared cargo cache at 100 GiB.** Each worktree's
  gate run builds in its own dir under `/cargo-target/worktrees/` (~20 GB
  each), and nothing ever deleted them; the `pqc-cargo-target` volume grew
  past 1 TB and had to be deleted by hand. `scripts/local-gate.sh` now starts
  with `scripts/prune-cargo-target.sh`, which deletes whole worktree build
  dirs, least recently used first, until the volume is at or under the cap.
  It keeps the current run's dir, any dir modified in the last 180 minutes
  (another gate may be building there), the main tree's cache and
  `/cargo-target/release/wasm-pack`, warns instead of deleting more, and never
  fails the gate. `CARGO_TARGET_CAP_GB` overrides the cap; `0` disables it. A
  new gate step runs the script's test (`tests/test-prune-cargo-target.sh`).
- **Rust engine: `CKM_HPKE` runs the post-quantum JOSE suites in the token —
  SHAKE256 one-stage KDF, pure ML-KEM KEMs, seed-format keys.** Needed for
  draft-ietf-jose-hpke-pq-pqt's HPKE-12 (ML-KEM-768/SHAKE256/AES-256-GCM)
  and HPKE-9 (MLKEM768-X25519/SHAKE256/AES-256-GCM), which `CKM_HPKE`
  previously refused with `CKR_MECHANISM_PARAM_INVALID`.
  (1) `CKD_HPKE_SHAKE256` (0x0011): draft-ietf-hpke-hpke-03 one-stage key
  schedule (`LabeledDerive`, `CombineSecrets_OneStage`), Base and PSK modes.
  (2) `CKP_HPKE_KEM_ML_KEM_512/768/1024` (0x0040–0x0042), draft-ietf-hpke-pq-05
  §3. (3) Seed-format private keys for the pure ML-KEM (64-byte `d ‖ z`) and
  PQ/T hybrid (32-byte) suites, expanded in the token on each Decap; a
  `CKA_SEED` in the `CKM_HPKE_KEM_KEY_PAIR_GEN` template imports an existing
  seed-format key. (4) The test-only `pEphemeralSeed` hook now covers ML-KEM
  and the hybrids. Verified byte for byte against the draft-ietf-hpke-pq-05
  vectors (8 in-scope suites, including DeriveKeyPair, Encap, the key
  schedule, encryptions and exports), the CFRG concrete-hybrid-kems vectors
  (30), the X-Wing draft vectors (3), the JOSE HPKE-12/HPKE-9 examples
  (decrypted in-engine) and NIST ACVP SHAKE-256 (41 byte-aligned AFT cases).

### Changed

- **Rust engine (educational feature only): the CKKS replication profile hash
  changes again with registry ID 4.** The streamed-CKKS profile constraint now lists IDs 2, 0x8002, 3 and 4. A CKKS
  replication policy enrolled under the previous hash (IDs 2, 0x8002 and 3) is refused at enrolment and at seed
  generation, and a seed bound to it cannot be replicated. That hash can exist on tokens that ran an earlier build
  with ID 3. The SO re-enrols the policy with the current hash, as for the previous change; see
  `docs/proposals/pkcs11-ckm-pqctoday-fhe-proposal.md` §6.5. TFHE policies are not affected.
- **Rust engine (educational feature only): the CKKS replication profile hash
  changed when registry ID 3 was added.** The streamed-CKKS profile constraint
  lists every registered CKKS parameter set, so its hash (the
  `typeConstraintHash` a replication policy for CKKS seeds carries) is now
  computed over IDs 2, 0x8002 and 3. A policy enrolled under the earlier hash
  (IDs 2 and 0x8002 only) is refused at enrolment and at seed generation, and
  a seed bound to it cannot be replicated. No release carried the earlier
  hash: it existed only in builds made while this work was in progress. The SO
  re-enrols the policy with the current hash; see
  `docs/proposals/pkcs11-ckm-pqctoday-fhe-proposal.md` §6.5. TFHE policies are
  not affected.
- **Rust engine state snapshots are now `SHR3SNP3` (all builds).** The new
  format appends a trailer that records how many replication objects the
  snapshot holds, plus an end marker, so a truncated or partially written
  snapshot is refused instead of silently losing ledger entries. `SHR3SNP2`
  snapshots still load: they migrate with replication state removed, so a
  record forged into an old snapshot cannot make a key replicable. A newer
  format version returns `CKR_PQCTODAY_SNAPSHOT_FORMAT_UNSUPPORTED`. An older
  engine cannot read an `SHR3SNP3` snapshot.
- **Relicensed four owner-authored files from GPL-3.0-only to BSD-2-Clause**,
  matching the repository root (`src/lib/vendor_mechanisms.h`,
  `rust/src/crypto/{keccak,lms,split_key}.rs`). See
  `docs/f6-licence-sbom-decision-2026-10-02.md`.
- **Secret-key derivation from a sensitive base now defaults to a sensitive,
  non-extractable result.** An explicit template can still request a
  different result when the base key's `CKA_DERIVE_TEMPLATE` permits it.
- **Rust engine: `CKK_HPKE_KEM` hybrid private keys are stored as their
  32-byte seed** (draft-ietf-hpke-pq-05 SerializePrivateKey) instead of the
  expanded `dk_PQ ‖ dk_T`; an expanded-form value is refused. These keys are
  session objects, so no stored key is affected.
- **Rust/WASM release builds no longer contain deterministic ACVP hooks.**
  `build-wasm-bundle.sh` now keeps normal and `--acvp-test` artifacts in
  separate directories, writes `build-profile.json`, and only a normal
  release build can refresh `rust/pkg_bundler/`. Normal builds reject both a
  non-null `C_Initialize.pReserved` and the HPKE `pEphemeralSeed` hook.

### Fixed

- **Rust engine, persistent SQLite store: three pre-existing defects that lost
  or duplicated token objects.** (1) Logout re-keys private token objects under
  new handles, but the stored rows kept the old ones, so every later login
  loaded a second copy of every private key. The rows now move with the
  re-key in one transaction. (2) On a multi-slot restart, profile objects were
  created before the stored handles were reserved and could overwrite another
  object's stored row. The reload now reserves every stored handle first.
  (3) The native `destroy_object` ignored `CKA_DESTROYABLE`; it now refuses as
  `C_DestroyObject` does. Found by the K2–K4 replication review; each has a
  regression test.
- **Rust engine: a snapshot with an absurd attribute count is refused** instead
  of sizing an allocation from an untrusted 32-bit value.

- **Rust engine: `CKA_DERIVE_TEMPLATE` is enforced against the final derived
  object before allocation.** Mechanism-contributed class, key type and
  history attributes can no longer bypass the base key's template; a mismatch
  returns `CKR_TEMPLATE_INCONSISTENT` without publishing a handle.
- **Rust engine: security-relevant public vendor attributes are explicitly
  immutable.** BIP32 chain/index and LMS/XMSS parameter-set attributes can no
  longer bypass `C_SetAttributeValue` policy merely because they are in the
  vendor range.
- **The local gate now tests the checkout it is run from.** Run from a git
  worktree, `scripts/local-gate.sh` used to build and test the shared main tree
  inside the `pqc-rust` container, because `AG_CONTAINER_ROOT` defaulted to
  `/ag/pqctoday-hsm`. It could then write a `.gate-ok-<sha>` marker for a commit
  it never built. Found on 2026-10-03, when a worktree's gate failed on files
  that exist only in that worktree.
  - The container path is now derived from the container's own `/ag` mount
    (`scripts/lib/gate-container-root.sh`). A checkout the container cannot see
    is refused with a pointer to `--host`. An explicit `AG_CONTAINER_ROOT`
    still wins, and `remote-gate.sh` sets one.
  - A probe file proves the container sees this directory before any step runs.
  - Uninitialised git submodules (liboqs, hash-sigs, xmss-reference) are refused
    up front with the `git submodule update --init` command. A fresh worktree
    used to fail the differential step about 15 minutes in.
  - The marker is written only if the tracked tree equalled HEAD at the start
    and end, and HEAD did not move. It now records the full commit, the tree
    hash and the container root.
  - A new gate step runs the derivation's unit test
    (`tests/test-gate-container-root.sh`, 9 cases, sabotage-checked against a
    prefix-collision bug).

- **Rust engine: listing certificates across slots now returns every
  requested attribute.** A black-box audit (5 slots × 20 objects, list slot
  ID + `CKA_LABEL`/`CKA_SUBJECT`/`CKA_ID` for each `CKO_CERTIFICATE`) found
  10 of 50 rows failing with `CKR_ATTRIBUTE_TYPE_INVALID`. Fixed, each with a
  regression test that failed first
  (`docs/remediation-plan-rust-cert-discovery-10022026.md`):
  (R1) objects now possess the attributes PKCS#11 v3.2 gives a default (§4:
  "Nonetheless, the object possesses these attributes") — `CKA_LABEL` on
  storage objects (Table 19), `CKA_ID` on keys (Table 26), and the Table
  19/21/22 certificate defaults; objects loaded from a state file or the
  SQLite store are backfilled. The ledger entries
  `LEGAL-OPTIONAL-ATTR-NOT-MATERIALISED-LABEL`/`-ID` are deleted: they
  contradicted §4, and C++ already reported these empty.
  (R2) a slot created by the `C_GetSlotList` size query now carries its
  `CKO_PROFILE` objects (Profiles §5.1 c.4, §5.5 c.5b); slots 1..N had none.
  (R3) `C_FindObjectsInit` treats a zero-length template value as "match
  empty" instead of dropping it, and refuses a NULL value with a non-zero
  length (`CKR_ARGUMENTS_BAD`) (§5.7.7).
  (R4) `C_GetAttributeValue` reports `CK_UNAVAILABLE_INFORMATION` for a
  too-small buffer (§5.7.5 case 5).
  (R5) native `C_Initialize` refuses a partial set of mutex callbacks
  (§5.4.1).
  (R6, owner decision, not a spec rule) a token's serial number is its slot
  ID + 1, so slot 0 keeps `0001` and slots are distinguishable.
  (R7, owner decision) **behaviour change:** the C_* creation paths use the
  C++ engine's `CKA_PRIVATE` defaults (Table 19: "token-specific") — TRUE
  for data objects, private and secret keys, FALSE for certificates and
  public keys — and refuse a private object outside a user session
  (`CKR_USER_NOT_LOGGED_IN`, Usage Guide Table 3); before, a public session
  could create private keys it could not then see. Objects loaded from older
  state keep their historical public status. (R8) `SOFTHSMRUST_SLOTS=N`
  brings slots 0..N-1 online at `C_Initialize`. (R9) `slotDescription` is
  "PQCToday HSM Virtual Slot" and the slot `manufacturerID` "PQCToday". (R10) a certificate's `CKA_PUBLIC_KEY_INFO`
  is extracted from its `CKA_VALUE` when not supplied (§4.6.2). `CKA_LABEL`
  also covers `CKO_TRUST` (v3.3 storage-object table resolves v3.2's
  ambiguity; caught by the differential harness).

- **Rust engine: ML-DSA private keys with out-of-range s1/s2 are refused, and
  a zero-length `CKA_SEED` no longer yields a random key.** Found by Project
  Wycheproof's ML-DSA sign vectors (9 cases, via the hub's vendored set).
  (1) `C_CreateObject` accepted an expanded ML-DSA private key whose s1 or s2
  coefficients lie outside [−η, η] (FIPS 204 Algorithm 25), and `C_Sign`
  signed with it: the vendored `fips204` decode only bounded each value by its
  bit-field width. Such a key is now refused with
  `CKR_ATTRIBUTE_VALUE_INVALID` at `C_CreateObject` (PKCS#11 v3.2 §4.1.1
  rule 2), with `CKR_WRAPPED_KEY_INVALID` at `C_UnwrapKey` /
  `C_UnwrapKeyAuthenticated` (§5.18.4) and by KMIP key registration, and a key
  already in the store is refused at `C_SignInit` / `C_MessageSignInit` with
  `CKR_KEY_TYPE_INCONSISTENT` (§5.13.1, the code the engine already returns
  for undecodable ML-DSA key material). The check
  (`native::keygen::ml_dsa_sk_range_check`) also guards the AWS-LC signing
  path, and `fips204-patched/src/encodings.rs` `sk_decode` now rejects the
  same keys, so every fips204 decode refuses them too. t0 needs no check
  (its 13-bit field is always in range). (2) `get_attr_bytes` reads a
  zero-length attribute as absent, so `C_GenerateKeyPair` with an empty
  `CKA_SEED` took the random path for ML-DSA, ML-KEM and SLH-DSA, and the
  FrodoKEM / Classic McEliece "no seed accepted" checks let it through. A new
  `get_attr_bytes_present` keeps "present but empty" distinct, so all five
  sites now return `CKR_ATTRIBUTE_VALUE_INVALID`; `get_attr_bytes` itself is
  unchanged. New tests (`rust/src/wycheproof_mldsa_tests.rs`) run every case
  of the six vendored Wycheproof ML-DSA sign files (all valid cases still
  import or generate and sign byte-exact) and failed on the unfixed code for
  exactly the 9 Wycheproof cases, plus 27 empty-seed key generations across
  all five mechanisms. The C++ engine is unchanged: it already refused both
  (the out-of-range key only at `C_Sign`, with `CKR_GENERAL_ERROR`).

- **bench-harness compiles again, and the local gate now checks it.** The
  composite-key work (#241) added a required `attributes` field to the KMIP
  Encapsulate and Decapsulate requests, and the benchmark harness's three KMIP
  KEM requests were not updated, so `bench-harness` stopped compiling on main.
  They now send an empty list, which asks for the server defaults (extractable,
  not sensitive): the same as before #241, so the harness can still read the
  shared secret back. `scripts/local-gate.sh` gains a "bench-harness compiles"
  step, because no existing step built the harness; the break was only caught
  by the KV260 image build.

### Changed

- **Rust engine: RSASSA-PSS signing uses AWS-LC for the default parameters.**
  `CKM_SHA256/384/512_RSA_PKCS_PSS` with the PKCS#11 default salt (sLen =
  digest length; MGF1 is always the mechanism's hash) now sign through AWS-LC
  instead of the `rsa` crate, so PSS signing gets AWS-LC's speed and, on
  Cortex-A53/A55, the vendored Montgomery kernel choice. Every other salt
  length, bare `CKM_RSA_PKCS_PSS` and the SHA-1/224/SHA-3 PSS variants keep the
  pure-Rust signer unchanged. Verification is unchanged (pure Rust; sLen as
  given, or hash length and the maximum when omitted). A new test checks
  interop both ways for every routed hash on 2048- and 3072-bit keys (AWS-LC
  signatures verify in pure Rust, pure-Rust default-salt signatures verify in
  AWS-LC) and that non-default salts stay on the pure path; a sabotage run
  (SHA-256 routed to the SHA-384 encoding) made it fail as it should.

- **Rust engine: key lookups no longer contend across threads.** After the
  per-session work, small AES still stopped scaling past four workers: every
  worker's Init read the same key object through the shared object-table
  lock. Non-secret attribute lookups now go through a per-thread cache
  validated by the object-write epoch: steady-state reads take no lock and
  write no shared memory. Rules: attribute snapshots only (access checks
  still run on every call; login, logout, the last session closing and
  C_Finalize invalidate every cache); secret attributes (key values, private
  components, seeds, BIP32 chain codes, stateful-key state) are never cached
  and are read under the lock as before; at most 256 entries per thread
  (LRU); the epoch saturates and caching turns off for good at its maximum.
  M4 Pro: AES-CBC 64 B at 8 workers 1.85M → 5.06M ops/s (2.7×), AES-GCM
  64 B 2.1×, single worker unchanged.

- **RSA private-key operations 1.2–1.7× faster on Cortex-A53/A55 (KV260,
  i.MX 95).** AWS-LC sends every ARM core without a "wide multiplier" to
  s2n-bignum's Montgomery kernels, which are tuned for Graviton2 and lose on
  small in-order cores. A vendored aws-lc-sys 0.44.0 (crates.io, checksum
  recorded) carries one reviewable patch that detects Cortex-A53/A55 by CPU ID
  and keeps them on the scalar `armv8-mont` kernel; every other core is
  unchanged. Same-board A-B-A-B, RSA-OAEP decrypt 2048/3072/4096: A55
  1.27× / 1.60× / 1.21–1.26×, A53 1.28–1.39× / 1.64–1.69× / 1.22–1.25×. The
  engine's RSA tests pass on both cores with the patched build. Applies to the
  engine, the KMIP server and the remoting services (all three workspaces use
  the vendored crate); `scripts/verify-vendored-aws-lc-sys.sh` re-derives the
  tree from crates.io plus the patch. RSA-PSS signing is not affected yet (the
  engine signs PSS in pure Rust); that is a separate change.

- **The local gate can run on another machine.** `bash scripts/local-gate.sh
  --host=user@host --cpp` runs the same gate on a second host (today the
  M4 Pro) and writes the pre-push marker here only if it passed there on
  exactly this commit: the commit travels as a git bundle (no credentials on
  the remote), and the remote's checkout must match this commit's tree hash
  before and after the run. The marker records `host=<name>` in its flags.
  The remote container is built from the new pinned
  `scripts/gate-container/Dockerfile`, a reproducible recipe for the
  previously hand-built `pqc-rust` container. Without `--host`, nothing
  changes.

- **Rust engine: operations on different sessions no longer queue behind each
  other.** Every per-session table (operation state for sign, verify,
  encrypt, decrypt, digest, find and the message APIs, plus the session
  table itself) was one `Mutex<HashMap>`, so each call of every session on
  every thread took the same few locks. Small operations lost throughput as
  threads were added (M4 Pro: SHA-256 64 B fell from 5.2M ops/s with one
  worker per tenant to 1.2M with two). The tables are now split into 64
  independently locked shards keyed by session handle; whole-table work
  (C_CloseAllSessions, C_Finalize, destroying a key in use) visits every
  shard. The object table moved behind a read/write lock, so key lookups run
  concurrently. One-shot AES C_Encrypt / C_Decrypt reuse the key schedule
  expanded at Init instead of re-reading and re-expanding the key per call;
  a global object-write epoch, bumped by every write to the object table,
  invalidates that cache, so a key destroyed or changed after Init is
  re-read exactly as before. Behaviour is unchanged: 11 new tests pin the
  operation-state error codes, the §5.2 size query, cleanup on close,
  close-all and finalize, isolation between sessions on different threads,
  a stress run (8 threads × 4 sessions, interleaved one-shot, multipart,
  digest and close/reopen, 50 rounds), and cache invalidation on key destroy
  and key change.

- **RSA C_Decrypt no longer decrypts twice for the two-call idiom.** A NULL
  `pData` length query on `CKM_RSA_PKCS_OAEP` / `CKM_RSA_PKCS` ran the full
  private-key operation just to learn the plaintext length, and the real call
  then ran it again: two private-key operations per decrypt for every caller
  that follows the §5.2 convention. The query now answers with the modulus length k (§5.2
  allows an upper bound; the C++ engine already reports k) without touching
  the private key. Only a well-formed request takes this path (ciphertext of
  exactly k bytes, key carrying `CKA_MODULUS`); anything else keeps the full
  path and its error codes. The answer depends on the key alone, so it
  carries no padding-oracle signal.

- **AES-GCM processes whole blocks instead of single bytes.** `GcmState`
  (one-shot, multipart and message-based GCM in the Rust engine) produced
  the CTR keystream one AES block per call and fed GHASH one byte at a time,
  so once hardware AES made the cipher cheap, that loop set GCM's speed: GCM
  gained 3–6× from hardware AES on every CPU measured, against 7–13× for CBC.
  Aligned data now goes through a whole-block path: up to 32 counter blocks
  per AES call (the backend pipelines them) and one GHASH update per 512-byte
  batch. Only the bytes before the stream is block-aligned and the final
  partial block take the byte path. Output is byte-identical: checked against
  the NIST GCM vectors (all IV lengths), the existing KATs, and a new test
  comparing every length 0–100 plus multi-batch sizes, in seven chunkings,
  both directions and both APIs, with the independent `aes-gcm` crate.

- **Both engines (behaviour change): BIP32 output keys.**
  - A child derive now stays on its parent's curve. A template naming another
    curve (say P-256 on a secp256k1 parent) used to derive on the template's
    curve and return `CKR_OK`; it is now `CKR_TEMPLATE_INCONSISTENT`.
  - SLIP-10 Ed25519 nodes are now `CKK_EC_EDWARDS` keys that sign with
    `CKM_EDDSA`. They used to be `CKK_EC`, which `CKM_EDDSA` refuses. The
    hub's BIP32 wrapper already asked for `CKK_EC_EDWARDS`; the engines
    overrode it.

- **Rust engine (behaviour change): the bare BIP32 codes `0x105B`/`0x105C` are
  no longer accepted.** They were silent aliases of the vendor
  `CKM_BIP32_MASTER_DERIVE`/`CKM_BIP32_CHILD_DERIVE` (`0x8000105B`/`0x8000105C`),
  never advertised, and sit in space OASIS reserves for future mechanisms.
  `C_DeriveKey` now answers `CKR_MECHANISM_INVALID` for them, as the C++
  engine always has. Derived keys no longer carry a second copy of the chain
  code under the bare attribute ID `0x1021`. No known caller used either form.

- **AES, AES-GCM, AES key wrap, AES-CTR/CBC/XTS and ChaCha20/Poly1305 move to
  the RustCrypto cipher-0.5 generation — hardware AES on ARM with no build
  flag.** `aes` 0.8 compiled its ARMv8 AES backend only under
  `--cfg aes_armv8` (and `polyval` 0.6, GCM's GHASH, only under
  `--cfg polyval_armv8`), so every aarch64 build that forgot the flags ran the
  constant-time *software* AES while the core's AESE/AESMC/PMULL sat idle.
  `aes` 0.9 and `polyval` 0.7 select the hardware backends by default (runtime
  HWCAP detection, software fallback), so the failure mode is gone. Verified on
  the artefact of a build with **no RUSTFLAGS at all**: 46 `aes` 0.9
  hardware-backend symbols and 5 `polyval` 0.7 intrinsics symbols linked, zero
  `polyval` software symbols. Measured effect of hardware AES (same engine,
  A-B-A-B, SHA-256 control flat): AES-CBC 16 KiB 7.4–12.9×, AES-GCM 3.0–5.8×
  on KV260, i.MX 95 and M4 Pro.

  Crates: `aes` 0.9, `aes-gcm` 0.11, `aes-kw` 0.3, `cbc` 0.2, `ctr` 0.10,
  `xts-mode` 0.6, `ghash` 0.6, `chacha20` 0.10 (`legacy` feature for the 64-bit
  nonce variant), `chacha20poly1305` 0.11. The three lockfiles (`rust/`,
  `kmip/`, `remoting/`) change only in that family.

  **One exception, deliberately: AES-CMAC stays on `cmac` 0.7 with its own
  aliased `aes` 0.8** (`aes08`). `cmac` 0.8 implements `digest` 0.11's `Mac`,
  while the SP 800-108 KDF helpers are generic over one `Mac` trait shared with
  HMAC on `digest` 0.10 — moving CMAC means moving the whole digest-0.10 stack
  (`sha2`, `sha3`, `hmac`, `hkdf`, and the patched SLH-DSA/LMS/XMSS crates),
  which is a separate, larger migration. Until then CMAC is the one AES user
  that still needs `--cfg aes_armv8` for its hardware path.

  The eight AES key-wrap sites (four in `ffi`, four in `native`) now go through
  one helper, `crypto::aeskw`, because `aes-kw` 0.3 replaced the `*_vec` methods
  with caller-sized buffers and split KW/KWP into separate types. The helper
  reports only *why* a wrap failed (KEK length vs operation); every site keeps
  its own precondition checks and its own `CKR_*` mapping unchanged, because
  `ffi` and `native` deliberately return different codes for the same failure.
  Buffer sizes follow what `aes-kw` 0.3's code actually checks (one of its doc
  comments is looser than the code). Every former `GenericArray::from_slice`
  site is either a length-matched key (now `new_from_slice(..).expect(..)`) or a
  length-checked block/nonce (now `try_from(..)`), preserving the old
  panic-on-mismatch semantics without the now-deprecated constructors; the
  encrypted object store's nonce conversions map to its existing `CryptoError`
  rather than panic.

  **Consumers must update in lockstep:** the ARMv8 artefact gates in
  pqctoday-cacp (`meta-pqc-hsm/conf/pqc-rust-armv8-crypto.inc`) and the bench
  sidecar (`pqctoday-sandbox` `Dockerfile.bench-arm64`) match `polyval` 0.6
  symbols, which no longer exist. They must accept `polyval` 0.7's
  `backend::intrinsics` (and `aes` 0.9's hardware symbols) before any build
  pins an engine that includes this change.

### Fixed

- **Two gates can now run side by side in one container.** An audit of every
  `local-gate.sh` step found three KMIP tests writing to temporary paths that
  were the same in every run (`kmip_d1_reopen.db`, `pqc-admin-test-<tag>`,
  `kem-interop-<tag>`), so a second gate running them at the same time shared
  or deleted the first one's files: run in two processes at once, the SQLite
  reopen test failed 43 times in 80 (0 in 40 alone). These paths now include
  the process id (0 failures in 80). The wasm smoke step's build log moved
  from a shared `/tmp` file into the worktree. Every other listener already
  used an OS-assigned port and every other temporary path was already
  unique.

- **A gate could fail on a random EC key about one run in 256.** When a P-256
  private value starts with a zero byte, the C++ engine reports `CKA_VALUE`
  as 31 bytes and the Rust engine as 32. PKCS#11 v3.2 defines the attribute
  as a "Big integer" of arbitrary size, so both are correct (confirmed by an
  independent second reading). The cross-engine comparison now records this
  as a permitted difference, and a new test uses a fixed key with a leading
  zero byte so the case is checked on every run instead of by chance.

- **The C++ engine now runs the NIST ACVP wasm harness in every `--cpp`
  gate.** Until now only the Rust engine did, because the C++ half needs an
  Emscripten toolchain that no gate machine had. The gate builds the C++
  engine to wasm with the existing `scripts/build-wasm.sh` inside the official
  Emscripten image, pinned by digest (emsdk 6.0.10), and runs the harness for
  both engines plus the cross-engine checks (one engine signs or
  encapsulates, the other verifies or decapsulates). First result: C++ 625 of
  625 cases pass, with no known-defect pins.

- **Two KMIP conformance replays could not run in one container.** The
  replay started each test's server on the same fixed sequence of ports in
  every run, so a second gate (or a server left over from a stopped one)
  made it fail with "Address already in use" — and its readiness check could
  even connect to the other run's server. Each server now gets a free port
  from the operating system, is retried once if that port is taken, and
  only counts as started if it is still running once the port answers.
  `kmip/conformance/harness/check_concurrent_replay.py` runs two replays at
  once and requires both to pass.

- **C++ engine: Edwards and Montgomery mechanisms advertised no EC
  capability flags.** `CKM_EC_EDWARDS_KEY_PAIR_GEN`, `CKM_EDDSA`,
  `CKM_EDDSA_PH`, `CKM_EC_MONTGOMERY_KEY_PAIR_GEN`, `CKM_X25519` and
  `CKM_X448` now report `CKF_EC_F_P | CKF_EC_OID | CKF_EC_CURVENAME |
  CKF_EC_UNCOMPRESS`, matching what the engine accepts (PKCS#11 v3.2 §6.3).
  The cross-engine differential harness now compares the `CKF_EC_*` flags,
  which it never recorded before; the one legal difference it finds (only the
  Rust engine accepts a curve name for P-256 and the other Weierstrass curves)
  is recorded with its citation.

- **The KMIP mechanism manifest listed 4 of the 16 vendor mechanisms.**
  `kmip/pkcs11-mech-manifest.json` still showed the July FrodoKEM / Classic
  McEliece entries and an authority checksum four revisions old, and claimed
  a CI check that could not exist (the authority file is private). It now
  lists every vendor mechanism and key type the engines define, pins the
  current authority revision, and says plainly that the checksum is a
  hand-kept record. `check_pkcs11_constants.py` now fails if the manifest's
  vendor lists and the engines ever disagree.

- **ChaCha20 kept its start block across a size query.** After a NULL-buffer
  length query or `CKR_BUFFER_TOO_SMALL`, one-shot `C_Encrypt` / `C_Decrypt`
  re-armed the operation with block counter 0, so the real call used the wrong
  keystream block for a `CK_CHACHA20_PARAMS` start counter other than 0.

- **Both engines: imported EC public keys are now validated
  (`CKR_PUBLIC_KEY_INVALID`).**
  - **Rust:** no imported EC public key was checked before. Off-curve and
    out-of-range points were accepted for P-224, P-256, P-384, P-521,
    secp256k1, Ed25519 and Ed448.
  - **C++:** it has checked the NIST curves since #274, but Edwards keys went
    unchecked, because OpenSSL builds an Edwards key from any
    correct-length bytes.
  - **What is now checked:**
    - NIST-curve keys must lie on the curve with in-range coordinates.
    - Edwards keys must have a canonical encoding, lie on the curve, not be
      the identity, and lie in the prime-order subgroup (L·Q = identity).
    - That last check is not the same as rejecting small-order points: a
      mixed-order point is not small-order, but still carries a torsion
      component.
  - **Evidence:**
    - NIST ACVP KeyVer vectors (`tests/acvp/ec_keyver_test.json`), 20 cases,
      now pass verdict-exact in both engines.
    - NIST publishes no small-order or mixed-order case, so the identity,
      order-8, mixed-order and non-canonical Edwards cases are
      byte-identical constants in both engines' tests, computed
      independently in Python.
    - With the checks disabled, C++ accepted all of them, and so did the
      Rust validator.
- **C++ engine: about 1 in 256 BIP32 derivations failed with
  `CKR_FUNCTION_FAILED`.** `setECPrivateKey` decided whether a 32- or 48-byte
  key was a raw EC scalar or a PKCS#8 blob partly by checking whether its first
  byte was `0x30`, the DER SEQUENCE tag. A random scalar starts with `0x30`
  about once in 256, and such a key failed to decode. That broke the
  `CKM_BIP32_MASTER_DERIVE` and `CKM_BIP32_CHILD_DERIVE` paths, and the
  raw-scalar unwrap path used by GSMA SUCI flows. The size alone now decides: a
  PKCS#8 EC key is never 32 or 48 bytes. It surfaced as an intermittent
  failure of `testBip32ChildDeriveAdvertisesItsParentKeySize`; a new test pins
  it with a seed whose master key starts with `0x30`.
- **Rust engine: RSA-OAEP with SHA-1, SHA-224 and SHA-3 was refused.** The
  engine only accepted SHA-256, SHA-384 and SHA-512, so every other hash got
  `CKR_MECHANISM_PARAM_INVALID` at `C_EncryptInit` / `C_DecryptInit` /
  `C_WrapKey` / `C_UnwrapKey`. That included NIST's own SHA-1 OAEP vectors,
  although PKCS#11 v3.2 leaves the hash open and SP 800-56B rev 2 allows
  SHA-1. The C++ engine already accepted all nine hashes, each with its
  matching MGF1, and the Rust engine now does too. The NIST OAEP test now
  decrypts through `C_DecryptInit` / `C_Decrypt`. Before, it called the RSA
  library directly, which proved the imported key material but not the
  engine; that gap is how the refusal went unnoticed (reported by a parallel
  review session).

- **`bench-harness`: RSA-PSS now passes `CK_RSA_PKCS_PSS_PARAMS`, so the
  benchmark runs again against the current engine.** The hash-specific PSS
  mechanisms require that structure (PKCS#11 v3.2 §6.1.11), and since
  conformance decision E9/D6 (2026-09-25) the engine enforces it — an absent
  struct is `CKR_MECHANISM_PARAM_INVALID`. The harness had relied on the old
  fallback to defaults, so every run that included RSA-PSS now died during
  provisioning (`C_SignInit(RSA-PSS-2048)`, rv=0x71) — found by the first
  benchmark run against engine `d1f74a52`. It now sends hashAlg/mgf matching
  the mechanism's digest and sLen = digest length (what the old default used,
  so the measured operation is unchanged). Verified by running the full
  matrix against that engine: 262/262 rows, no zero-op points.

- **Local gate: the Rust PKCS#11 conformance step built wasm with a 2 MiB
  stack, while the shipped bundle uses 8 MiB.** So the gate checked a
  configuration nobody ships. With 2 MiB, the ACVP wasm harness crashes at
  SLH-DSA-192f with `memory access out of bounds` (a wasm stack overflow);
  with 8 MiB it runs through. The gate step and the documented manual build
  commands now use 8 MiB, the value `rust/build-wasm-bundle.sh` ships. The
  `.wasm` file size is unchanged; initial memory grows from 2.6 to 8.6 MiB.

- **Rust engine: `CKM_BIP32_MASTER_DERIVE` advertised a 32-byte seed but
  accepted any length.** The advertised range was a constraint the engine did
  not enforce, the same defect the C++ engine fixed in `b9cc607c`. The Rust
  engine now matches it: it advertises 16 to 64 bytes (BIP-32 allows 128 to
  512 bits, and 64 bytes is what BIP-39 produces), refuses any other length
  with `CKR_KEY_SIZE_RANGE`, and wipes the seed on that path. Both ends of the
  range are pinned with BIP-32's own test vectors 1 (16-byte seed) and 2
  (64-byte seed). `CKM_BIP32_CHILD_DERIVE` stays at 32/32, the parent's
  private scalar.

- **C++ engine: a malformed curve name in `CKA_EC_PARAMS` crashed the engine,
  and unusable EC parameters returned `CKR_GENERAL_ERROR`.**
  - A `PrintableString` whose length runs past the bytes supplied (for example
    `13 05 41`) was passed to `strcmp` as a NULL pointer, a crash reachable
    from `C_GenerateKeyPair` and from importing an Edwards or Montgomery key.
    It is now refused.
  - Both key-pair generators now answer with the two codes PKCS#11 v3.2 §6.3
    names, the same line the Rust engine draws:
    - `CKR_CURVE_NOT_SUPPORTED` for a well-formed curve identifier this engine
      does not implement;
    - `CKR_DOMAIN_PARAMS_INVALID` for a value that is not a valid
      representation (truncated, implicitCA `NULL`, other tags, or a curve name
      given to the Weierstrass generator, which does not take that form).
  - Proof: with the old engine code the new test crashes the C++ test binary
    (segmentation fault); with the fix it passes.

- **Rust engine: Ed25519ph and Ed448ph still dropped the context through
  `C_Sign` and `C_Verify`.** #276 fixed the signing and verifying functions,
  but the PKCS#11 entry points never passed them the context. The parameter
  parser read `CK_EDDSA_PARAMS`' context only for `CKM_EDDSA`, and a
  `phFlag = TRUE` call has already become `CKM_EDDSA_PH` by then. So every
  pre-hash call signed with an empty context and returned `CKR_OK`. The hub's
  ACVP harness measured 8 NIST pre-hash cases producing the wrong signature on
  the wasm engine. Every NIST pre-hash vector in the repository now
  byte-matches through `C_Sign` and verifies through `C_Verify`, for both
  `phFlag = TRUE` and `CKM_EDDSA_PH`.
- **Rust engine: X25519 accepted low-order peer points.** Such a point makes
  the shared secret all zeros whatever the private key is. RFC 7748 §6.1 says
  to check for that, and RFC 9180 (HPKE) requires it. X448 already refused
  these points; X25519 did not, in `C_DeriveKey`, `C_EncapsulateKey`,
  `C_DecapsulateKey`, HPKE, the X25519MLKEM768 hybrid, or the KMIP key
  agreement. All ten call sites now refuse a non-contributory result with the
  code their X448 counterpart already returns.

- **Rust engine: Ed448 verification accepted signatures whose R sets unused
  bits.** In Ed448's 57-byte point encoding, bits 448 to 454 must be zero
  (RFC 8032 §5.2.2). The curve library ignores them, so a signature crafted
  over a modified R verified. Wycheproof `ed448_test.json` tcIds 63, 64 and 65
  (`InvalidEncoding`) returned `CKR_OK`; the C++ engine already refused them.
  All three Ed448 verifiers (plain, context, pre-hash) now reject such an R
  with `CKR_SIGNATURE_INVALID`. Wycheproof tcId 5, a valid signature under the
  same key, still verifies.

- **Rust engine: the generic `CKM_HASH_ML_DSA` and `CKM_HASH_SLH_DSA`
  ignored their hedge variant and context.** Their `CK_HASH_SIGN_ADDITIONAL_CONTEXT`
  was read only for its `hash` field. So `CKH_DETERMINISTIC_REQUIRED` still
  signed hedged: the hub measured two different SLH-DSA signatures for the
  same digest on all 12 parameter sets, and the same happened for ML-DSA. A
  caller's context was also dropped, so the signature was made with an empty
  one. Both are now honoured, through `C_Sign` and `C_SignMessage`. The
  hash-specific `CKM_HASH_*_<hash>` mechanisms were not affected.

- **Rust engine: KMIP key agreement ran every 32-byte EC key as P-256.** The
  curve was guessed from the private key's length, so a secp256k1 key failed
  with `CKR_ARGUMENTS_BAD` over KMIP, although `C_DeriveKey` handled it. The
  key's stored curve is now used.

- **C++ engine: no BIP32-derived key could sign.** Derived nodes stored
  `CKA_EC_PARAMS` unencrypted while the signing path decrypts it for private
  keys, so `C_SignInit` answered `CKR_GENERAL_ERROR` for every BIP32 key. A
  secp256k1 child now signs with `CKM_ECDSA`, and the SLIP-10 Ed25519 child
  m/0H signs with `CKM_EDDSA`; its signature verifies under the public key
  published in SLIP-10 test vector 1.

- **Rust engine: LMS signatures with a 24-byte hash and Winternitz w=1 were
  wrong (correctness fix to the vendored `hbs-lms`, `rust/hbs-lms-patched`).**
  The LMOTS checksum left shift is `ls = 16 − v·w` (RFC 8554 §4.1), which
  depends on both w and the hash size n, but the crate used the 32-byte values
  for every hash; it now computes `ls` from the formula. For `LMOTS_SHA256_N24_W1` and `LMOTS_SHAKE_N24_W1` it rejected
  valid NIST signatures, and signed with the same wrong checksum, so its
  signatures would not verify anywhere else. All other LMS parameter sets were
  unaffected. The hub offers only the W4 and W8 variants of the 24-byte sets.
  All 320 NIST LMS signature-verification cases now pass.

- **Rust engine: SP 800-108 key derivation accepted a repeated DKM length
  field.** PKCS#11 v3.2 (Tables 199–201) allows at most one
  `CK_SP800_108_DKM_LENGTH` entry in the data parameters. A request with two
  was accepted in counter, feedback and double-pipeline mode, and the derived
  key silently depended on both. `C_DeriveKey` now refuses it with
  `CKR_MECHANISM_PARAM_INVALID` in all three modes.

- **Rust engine: SP 800-108 feedback and double-pipeline derivation accepted
  a repeated counter field.** PKCS#11 v3.2 (Tables 200–201) allows at most one
  `CK_SP800_108_COUNTER` entry. Two were accepted and both were mixed into the
  derivation. `C_DeriveKey` now refuses the request with
  `CKR_MECHANISM_PARAM_INVALID`. A single counter field still works as before.

- **Rust engine: unwrapping could create a key of the wrong length for its
  type.** For example, unwrapping 16 bytes into a `CKK_CHACHA20` key returned
  `CKR_OK` and made a 128-bit ChaCha20 key, though ChaCha20 keys are always
  256 bits. PKCS#11 v3.2 §5.18.4 requires `CKR_WRAPPED_KEY_LEN_RANGE` for such
  a length conflict. `C_UnwrapKey` and `C_UnwrapKeyAuthenticated` now apply
  the same length rules `C_DeriveKey` already uses (AES 16, 24 or 32 bytes;
  AES-XTS 32 or 64; ChaCha20 exactly 32; a non-empty value for generic-secret,
  HKDF and HMAC keys) and refuse anything else with that code. No key object is
  created on refusal.

- **Rust engine: an RSA key with a public exponent of 2^33 or more was
  accepted by `C_UnwrapKey`.** `C_CreateObject` refuses such keys (a
  deliberate limit: both Rust backends reject them). The unwrap path stored the
  key without the same check, so it was accepted there and then failed on first
  use. `C_UnwrapKey` and `C_UnwrapKeyAuthenticated` now apply the import check
  and return `CKR_WRAPPED_KEY_INVALID`.

- **Both engines: `CKA_EC_PARAMS` with bytes after the DER value was
  accepted.** An OID or curve name followed by trailing bytes was decoded as if
  the extra bytes were not there. The Rust decoder and the C++ `C_CreateObject`
  and `C_GenerateKeyPair` paths (EC, Edwards and Montgomery keys) now require
  the attribute to be exactly one DER value and return
  `CKR_DOMAIN_PARAMS_INVALID` otherwise (PKCS#11 v3.2 §6.3).

- **Known deviation now measured: structure packing (PKCS#11 v3.2 §2.1).** The
  spec says Cryptoki structures SHALL be packed with 1-byte alignment. Both
  engines keep natural alignment on purpose, as OpenSC, p11-kit and
  pkcs11-provider expect on non-Windows platforms; packing would break them.
  The C++ compliance harness now records a cited XFAIL for each info structure
  whose size differs from its packed size, and a Rust test pins the current
  layout so any change is noticed.

### Added

- **KMIP: KEM shared secrets and derived keys now stay inside the engine
  (composite-key Phase 0, PR #241).** Encapsulate, Decapsulate and Derive Key
  (HMAC, HASH, PBKDF2 and both SP 800-108 modes) create their result as an
  engine object; the KMIP layer keeps only its handle. The request's
  attributes shape the new object: an Activation Date in the past makes it
  Active at once, and Extractable=false or Sensitive=true stop Get from
  returning it. Also: the Rotate attribute family on the wire, Locate by
  Rotate Name / Rotate Latest / Rotate Generation with newest objects first,
  integer Unique Identifier references (§4.68), and `--no-auto-composite`.
  Review fixes before merging: a derived key's Extractable and Sensitive were
  kept only on the engine object, so Get answered Success with an empty
  key instead of refusing; Get now always fails with the reason when the
  engine withholds a key; `Rotate Latest = false` no longer matches objects
  with no rotation data; an engine object is removed if its KMIP record
  cannot be saved. Known limits: an engine-resident Sensitive key cannot be
  exported wrapped either; an engine-resident shared secret cannot serve as
  extra Derivation Data; streaming Encrypt and Export do not return an
  engine-resident derived key's bytes, as for other engine-held keys.

- **bench-harness can measure SHAKE128/256, labelled as outside the HSM.**
  PKCS#11 v3.2 defines no SHAKE digest mechanism, so the benchmark had no
  SHAKE row. The new `bench-harness xof` subcommand times the same `sha3`
  crate the engine links, directly, at 64 B / 1 KiB / 16 KiB. Every row
  carries `access_path = "rust-sha3-direct"` and an empty `engine_version`,
  so it cannot be read as an HSM figure. The PKCS#11 matrix
  (`--list-algorithms`, 113 cells) is unchanged; a FIPS 202 known-answer test
  pins the output. M4 Pro, 4 threads: SHAKE128 16 KiB 238k ops/s, SHAKE256
  196k.

- **`CKM_PQCTODAY_ECDSA_EXPLICIT_K` (`0x80000015`), both engines: ECDSA with a
  caller-supplied nonce — a deliberate key-recovery primitive for teaching.**

  Signs a digest, exactly like `CKM_ECDSA`, but uses the k given as the
  mechanism parameter instead of generating one. With k and one signature,
  anyone recovers the private key (d = r⁻¹(s·k − z) mod n), which is the
  lesson the mechanism exists to show; `SECURITY.md` describes the risk and how
  to turn it off per key (`CKA_ALLOWED_MECHANISMS`) or per C++ token
  (`slots.mechanisms`). Sign only, single-part, P-256 / P-384 / P-521.
  k must be exactly the order's byte length with 1 ≤ k < n, else
  `CKR_MECHANISM_PARAM_INVALID` at `C_SignInit`. A P-224 key gets
  `CKR_KEY_SIZE_RANGE` and any other curve `CKR_KEY_TYPE_INCONSISTENT`.

  It also makes NIST's ECDSA SigGen vectors checkable at all. They are
  random-k, so (r, s) can only be reproduced when k is an input. 40 ACVP-Server
  cases (P-256, P-384 and P-521, including SHA-512 on P-256 for digest
  truncation) now byte-match in both engines. Rust uses RustCrypto's
  `ecdsa::hazmat::sign_prehashed`. The C++ engine uses OpenSSL's BN and
  EC_POINT API directly, since OpenSSL 3.x has no public way to sign with a
  given k.

- **`bench-harness`: AES and SHA-2/SHA-3 measurement cells.**

  The benchmark measured only asymmetric work — signatures, key agreement,
  KEMs, RSA key transport — so the symmetric and hashing cost that carries bulk
  traffic had no row. It now measures `AES-{128,256}-{CBC,GCM}` encryption and
  `SHA-256/384/512` + `SHA3-256/512` digests, each at **64 B, 1 KiB and
  16 KiB** (31 new cells; 131 per leg with `--include-slow`). The data size is
  part of the algorithm name (`AES-256-GCM-16KB`) because symmetric throughput
  depends on message size in a way an asymmetric operation's does not, and
  every consumer of the JSONL keys a series by `algorithm` alone. 16 KiB is TLS
  1.3's maximum record size (RFC 8446 §5.1).

  New `pkcs11.rs` wrappers, each checked against `ffi.rs`'s dispatch before
  use: `C_GenerateKey` (`CKA_VALUE_LEN` is required for `CKM_AES_KEY_GEN` and
  read at native `CK_ULONG` width), a mode-aware symmetric
  `C_EncryptInit`/`C_DecryptInit` (CBC takes a bare 16-byte IV; GCM takes six
  native-width `CK_GCM_PARAMS` fields), and `C_DigestInit`/`C_Digest`. The
  existing `encrypt_init` builds `CK_RSA_PKCS_OAEP_PARAMS` unconditionally, so
  the symmetric path is separate. Symmetric and digest workers allocate their
  buffers once (`encrypt_into`/`digest_into`, one FFI call per op) — at 64 B a
  per-operation allocation would be a visible share of what the row reports.
  GCM nonces are unique per (worker, operation), since workers share a
  tenant's key.

  **SHAKE is not measurable here, by construction**: PKCS#11 v3.2 defines no
  SHAKE digest mechanism and `C_DigestInit` answers `CKR_MECHANISM_INVALID`
  for it. SHA-3 is that family's row; the `SLH-DSA-SHAKE-*` signature rows
  remain the real SHAKE workload.

  First results (2026-09-26): at 64 B every algorithm on a board costs about
  the same — the call path dominates — while at 16 KiB SHA-256 is 4–8× SHA-3 on
  Cortex-A53/A55 (SHA-256 instructions present, none for SHA-3). They also
  exposed that the engine's **AES ran its software backend on every aarch64
  target**: `aes 0.8` and `polyval 0.6` include their ARMv8 backends only under
  `--cfg aes_armv8` / `--cfg polyval_armv8`, which no build set. With both
  flags, A-B-A-B on the same boards: AES-CBC 16 KiB **7.4–12.9×**, AES-GCM
  **3.0–5.8×**, with ACVP-AES-GCM-1.0 (60 cases) and the SP 800-38A KATs
  passing. The flags live in the appliance recipes (pqctoday-cacp#36) and the
  bench sidecar (pqctoday-sandbox#83), not here: Yocto always exports
  `RUSTFLAGS`, which would silently override a `.cargo/config.toml` entry.
  GCM's smaller gain is consistent with `GcmState` feeding GHASH one byte at a
  time once AES itself is fast — not yet measured.

## [0.31.0] — 2026-09-25

### Added

- **`bench-harness`: secp256k1 and a minimum-op-count measurement mode.**

  `ECDSA-K256` (secp256k1, OID 1.3.132.0.10) joins the benchmark's signature
  matrix — deliberately *not* a NIST curve, because it is what Bitcoin,
  Ethereum and most of the wider blockchain estate sign with, so the cost of
  migrating that estate becomes measurable. It is paired with the same
  `CKM_ECDSA_SHA256` mechanism and the same L1 security class as ECDSA-P256, so
  the two together read as the cost of the *curve* rather than of the hash. Its
  `CKA_EC_PARAMS` bytes are byte-identical to what `ffi.rs` already emits for
  `CURVE_K256` and what `crypto/handlers.rs::decode_ec_params` already accepts,
  so nothing in the engine changed. Measured 2.2–3.6× faster than P-256 across
  four aarch64 targets, including both appliance boards running their own
  shipped engines.

  `--min-ops N` / `--max-secs S` extend a measured point from "T seconds" to "at
  least T seconds AND at least N operations, never longer than S". This is what
  makes the slow SLH-DSA parameter sets measurable at all: at a 5-second window,
  `SLH-DSA-SHA2-128s` signing completed 12 operations and
  `SLH-DSA-SHAKE-256s` completed **zero**, so an ops/sec or a p99 derived from
  them was noise. With `--min-ops 20`, SHAKE-256s returns 28 operations in
  15.4 s (1.82 ops/s, p50 3,061 ms). `--min-ops 0` is the default and reproduces
  the previous pure fixed-duration behaviour exactly; the KMIP and
  gRPC/REST transport arms pass 0 and are unchanged, being network-bound and
  never sample-starved. The op counter the controller polls is a single
  `fetch_add` on the workers' hot path, and the hard ceiling means a
  pathologically slow or wedged point returns a short sample instead of hanging
  the run.

- **Behaviour event ring** (`behaviour/`, `PQC_BEHAVIOUR_RING`): every
  producer on the appliance — both PKCS#11 engines at their evidence-log call
  sites, the KMIP server (one record per response, plus policy deny / warn /
  rekey / activation, TLS handshakes and admin routes) and the auth-failure
  sink — writes one bucketed 8-byte record per operation into a shared
  multi-producer ring file for an out-of-process behaviour monitor. Off unless
  the variable is set; the id tables both engines use are generated from one
  `behaviour/ids.json` and both test suites assert the same golden vectors.
- **`dur=<µs>` on every `PQCEV` operation record**, both engines: the wall
  time of the dispatch, measured in the function that emits it.

- **AWS-LC constant-time RSA and NIST-curve ECDH fast path** (Rust engine,
  native targets only). RSA PKCS#1 v1.5 sign/verify, RSA-OAEP encrypt and
  PKCS#1 v1.5 encrypt/decrypt, RSA key generation, and P-256/384/521 ECDH now
  run through AWS-LC (`aws-lc-rs`) instead of the pure-Rust `rsa`/`p256`
  crates. (OAEP **decrypt** is listed separately under Fixed below — it was
  claimed here before it was actually wired.) The
  wasm32 build is byte-for-byte unchanged — it keeps the pure-Rust path, which
  also remains the conformance reference for every mechanism AWS-LC does not
  expose (raw `CKM_RSA_X_509`, all RSA-PSS, deterministic ECDSA, the legacy
  hash variants, sub-2048-bit keys). The KMIP server and both remoting
  services link this engine, so they inherit the fast path with no source
  change of their own. See `rust/src/crypto/awslc.rs`.
- **Much faster ML-DSA on ARM boards: 3,150+ signatures/s on the KV260's
  CPU alone** (Rust engine, native targets only, feature `awslc-pq`, on by
  default). ML-DSA key generation, hedged pure and external-µ signing, pure
  and external-µ verification, and ML-KEM decapsulation now run on AWS-LC's
  mldsa-native / mlkem-native, whose hand-written AArch64 NEON code the
  pure-Rust crates lack.
  - Measured on the KV260 (4× Cortex-A53): ML-DSA-65 sign went from 404/s to
    3,150-3,190/s (0.96 ms), and verify reached 8,400/s.
  - Deterministic output and keys are byte-identical to the old path; hedged
    signatures cross-verify both ways.
  - Deterministic and explicit-rnd ML-DSA, HashML-DSA and the internal
    interface stay on fips204 (AWS-LC's public API cannot do them).
  - ML-KEM key generation and encapsulation stay on ml-kem by default. The
    opt-in feature `awslc-pq-mlkem-seeded` routes them to AWS-LC too, but it
    needs aws-lc-sys's per-target bindings, which Yocto's
    `aarch64-amd-linux-gnu` does not have.
  - A loaded ML-DSA-65 FPGA signer keeps precedence for ML-DSA-65 signing,
    and the wasm32 builds are unchanged.
  - `PQC_AWSLC_PQ_DISABLE=1` puts everything back on fips204 / ml-kem. The
    coverage matrix is in `rust/src/crypto/awslc_pq.rs`.
- **Hash-based signatures are many times faster on the CPU** (Rust engine,
  all builds).
  - Measured on the KV260 CPU: SLH-DSA-SHA2-128s sign went from 9.4 s to
    191 ms (about 49x), and SLH-DSA-SHAKE-128s from 12.3 s to 2.1 s (about
    5.8x).
  - What changed:
    - hash-signature crates compiled for speed (opt-level 3, also in WASM);
    - the Armv8 SHA-256 instructions;
    - the PK.seed block hashed once per operation;
    - SLH-DSA subtrees built on all cores under one shared core budget
      (`FIPS205_THREADS` caps it);
    - no more full keygen on every SLH-DSA `C_Sign` (the key is checked once
      when it enters the token, and each signature against PK.root).
  - LMS/HSS and XMSS signing no longer rebuild the whole tree per signature.
    Per-key in-memory node caches make XMSS_16 go from 19.6 s to 2.5 ms and
    LMS H15 from 1.2 s to 0.6 ms (container measurements). The key format and
    the "persist state before releasing the signature" order are unchanged.
    `xmss` is now vendored as `rust/xmss-patched`.
- **KV260 hash-signature FPGA engine support** (`--features hw-accel`).
  - SLH-DSA-SHAKE-128s/192s/256s signing and key generation run on the
    `hashsig` FPGA profile: 69 ms per SHAKE-128s signature on the KV260,
    against 2.1 s on its CPU and 1.06 s on the i.MX 95.
  - Every FPGA signature is checked on ARM against PK.root before release.
  - Routing is set by `PQC_HASHSIG_ROUTE` (default `shake=fpga,sha2=cpu`).
    Anything the engine does not claim runs on ARM.
  - LMS/XMSS tree hooks (`MERKLE_SUBTREE`) are in place for a future
    bitstream.
- **ML-DSA FPGA signing nearly doubled.**
  - With the `mldsa` profile the KV260 now signs ML-DSA-65 at 975/s with 8
    bench threads (was 521/s) and about 1,260/s with 12.
  - How: each key is decoded and its matrix expanded once instead of on
    every signature; inputs are written straight into the DMA buffer; cache
    syncs take one ioctl; and signer lanes sleep on the UIO interrupt instead
    of spinning a core.
- **Parsed-RSA-key cache on the AWS-LC fast path** (`rust/src/crypto/awslc_keycache.rs`).
  Every RSA private-key operation used to call `from_pkcs8` on the caller's
  DER, which inside AWS-LC re-runs `RSA_check_key`, rebuilds three Montgomery
  contexts and creates a fresh blinding factor — once per operation. The
  parsed key is now cached (keyed by SHA-256 of the PKCS#8 DER, so the same
  key reached over PKCS#11, `native::sign`, or KMIP shares one parse), and
  dropped wholesale on every lifecycle event that ends a key's accessibility
  (`C_Finalize`, `C_Logout`, `C_CloseSession`, `C_CloseAllSessions`,
  `C_InitToken`, `C_DestroyObject`, `C_SetAttributeValue`). Measured on the
  FRDM-IMX95 (6× Cortex-A55 @ 1.8 GHz), RSA-2048 sign through the PKCS#11 C
  ABI rose from 80.8 to 105.4 /s single-threaded and from 356 to 481 /s across
  six cores.

### Changed

- The optional KV260 whole-signature ML-DSA-65 path now schedules concurrent
  requests across two independently mapped FPGA signing engines. Each lane has
  its own UIO controls, DMA buffer, process lock, cached matrix context, and
  failure recovery. Contending workers try the other lane and fall back to ARM
  only when neither FPGA lane is available.
- The KV260 resident ML-DSA-65 diagnostic now retains its UIO and DMA mappings
  across a benchmark session, serializes ownership with a process lock, and
  synchronizes and scrubs only the 41,984-byte live command region. Per-stage
  timings separate encoding, DMA ownership transfers, FPGA execution,
  decoding and zeroization. The one-shot API remains as a compatibility
  wrapper around the session. A diagnostic cached-matrix mode retains the
  30,720-byte public matrix and transfers and scrubs only the per-operation
  vector/output region.
- The optional KV260 Rust ML-DSA-65 path now routes key-generation and signing
  matrix/vector products through the resident cached session. Hardware failure
  discards the session and recomputes the complete operation in software. The
  slower standalone FPGA `ExpandA` hook is no longer installed while the two
  accelerators share one DMA allocation.

### Security

- **RSA PKCS#1 v1.5 decryption is now constant-time on native targets**
  (RUSTSEC-2023-0071, the Marvin attack). The pure-Rust `rsa` crate's v1.5
  decrypt leaks key material through a timing side channel and is unpatched
  upstream; the KMIP server that exposes RSA on `:5696` statically links this
  engine. That operation, and the OAEP and sign paths alongside it, now run on
  AWS-LC's constant-time implementation. The `rsa` crate stays only on the
  wasm32 build (no network timing oracle inside a browser tab) and as the
  fallback for the mechanisms AWS-LC does not implement.
- **rustls 0.23.45** (RUSTSEC-2026-0285: TLS 1.3 handshake messages accepted
  across encryption-level boundaries) in every lock file that links a TLS
  listener or client — the engine workspace, the KMIP server, the shared
  `tls` crate and both remoting services. The weekly Rust dependency audit
  had been red since 2026-08-31 behind five unrelated denied warnings, so
  this advisory sat unseen for a week; all five were fixed rather than
  ignored, and the audit now also scans `kmip/Cargo.lock` (the lock the
  shipped server binary is built from), which had drifted to 0.23.40.
  Alongside: the unmaintained `rustls-pemfile` is replaced by
  `rustls-pki-types`' PEM API (RUSTSEC-2025-0134), `scraper` 0.20 → 0.27
  drops the unmaintained `fxhash` (RUSTSEC-2025-0057), and `chacha20`,
  `der`, `spin` move off yanked releases.

### Fixed

- **RSA-OAEP decrypt now actually runs on AWS-LC** (Rust engine, native
  targets). `awslc::rsa_oaep_decrypt` shipped fully written, cached and
  error-mapped — but with **no production callers**, so every OAEP decrypt
  still ran the pure-Rust `rsa` unpad, which is the Marvin timing side channel
  (RUSTSEC-2023-0071, unpatched upstream). That path is reachable from
  `pqctoday-kmip`'s Decrypt on :5696, i.e. over the network, where the timing
  is observable — while `CHANGELOG.md` and `SECURITY.md` both stated the
  opposite. All four decrypt sites now probe AWS-LC first: `C_Decrypt`,
  `C_UnwrapKey`, `CKM_RSA_AES_KEY_WRAP`, and `native::encrypt` (the KMIP and
  native path). An absent `mgf` field is normalized to MGF1-over-`hashAlg`
  first, so the common default-parameter case reaches AWS-LC rather than
  declining on a technicality. Error-code precedence is unchanged — the probe
  sits *after* each site's existing key-parse and parameter validation, so
  `CKR_KEY_TYPE_INCONSISTENT`, `CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT`,
  `CKR_MECHANISM_PARAM_INVALID` and `CKR_WRAPPED_KEY_INVALID` all still win
  exactly where they did. OAEP with a hash ≠ MGF1 hash, a PKCS#1
  `RSAPrivateKey` DER key, and wasm32 keep the pure-Rust fallback by design.
  A unit test pins the probe *engaging*, because a silent fallback returns
  identical plaintext and no functional test can distinguish the two — which
  is exactly how this went unnoticed.
- **C++ engine: five NIST ACVP findings fixed** (ACVP gap-closure plan
  2026-09-25), each with a NIST ACVP-Server@975de31e known-answer suite in
  `p11test` (`src/lib/test/`, vectors with provenance in `tests/acvp/`):
  - **HashSLH-DSA signatures now interoperate.** `CKM_HASH_SLH_DSA_*`
    signed and verified a doubly wrapped message, so no valid NIST (or
    other implementation's) pre-hash signature verified. Pure SLH-DSA was
    not affected.
  - **ML-KEM keys are checked on import.** `C_CreateObject` refuses a key
    of the wrong length, an unknown parameter set, or one failing the FIPS
    203 modulus / hash check with `CKR_ATTRIBUTE_VALUE_INVALID`; a
    ciphertext of another parameter set's length now returns
    `CKR_WRAPPED_KEY_LEN_RANGE`.
  - **KMAC honours its parameter.** `CKM_KMAC_128/256` now read
    `CK_PQCTODAY_KMAC_PARAMS` (customization string and output length), as
    the Rust engine does; before, any non-default MAC failed to verify.
  - **HMAC key sizes are advertised truthfully.** `C_GetMechanismInfo` no
    longer claims a digest-length minimum key the engine never enforced.
  - **PBKDF2 refuses fewer than 1000 iterations** with
    `CKR_MECHANISM_PARAM_INVALID`, the same policy the Rust engine applies.

- **HashML-DSA and HashSLH-DSA signatures from KMIP / remoting now verify**
  (Rust engine). `native::sign_pqc`, the signing path behind KMIP and the
  gRPC/REST remoting services, signed every pre-hash mechanism
  (`CKM_HASH_ML_DSA_*`, `CKM_HASH_SLH_DSA_*`) as *pure* ML-DSA / SLH-DSA,
  while `verify_pqc` checked them as pre-hash signatures, so they never
  verified. It now hash-signs them, in the hedged, deterministic and
  explicit-`<Random>` modes. The deterministic form is byte-identical to the
  `C_Sign` path. `C_Sign` itself was not affected.

- **C++ engine error codes now match PKCS #11 v3.2 on five error paths**
  found by the Hub's error-path probes, so callers that branch on the return
  value get the one the specification names:
  - a key of the wrong type (an AES key for ECDSA, EdDSA, RSA, HSS or XMSS; an
    EC key as an HKDF base key) is refused with `CKR_KEY_TYPE_INCONSISTENT`
    instead of being accepted, and that code now wins over
    `CKR_KEY_FUNCTION_NOT_PERMITTED` as §5.1.6 requires (sign/verify-recover
    and `C_EncapsulateKey` answered the latter);
  - `C_UnwrapKey` with a wrong AES-CBC unwrapping key returns
    `CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT`, not the `C_WrapKey`-only code;
  - `C_SignMessage` into a too-small buffer no longer ends the message-signing
    session, so the retry with the right size succeeds (§5.14.2);
  - a malformed or unsupported mechanism parameter returns
    `CKR_MECHANISM_PARAM_INVALID` instead of `CKR_ARGUMENTS_BAD` (102 checks,
    every init, wrap/unwrap and derive path);
  - `CKM_RIPEMD160` is dispatched only in builds that advertise it.

  Known and not yet fixed: a second `C_SignMessage` under one
  `C_MessageSignInit` still returns `CKR_OPERATION_NOT_INITIALIZED`.

- The OpenMLS interop workflow checks out submodules again, so its pqctoday
  image builds since Classic McEliece made `liboqs` a hard CMake dependency
  (red on every nightly run 2026-09-12 → 09-21). It now runs on push / PR to
  the provider, the C++ engine or `CMakeLists.txt`, weekly, and on demand —
  not nightly — with the OpenSSL 3.6.3 and softhsmv3 image stages kept in
  the GitHub Actions layer cache between runs. Both it and the dependency
  audit open (and later close) a single "<workflow> is red" issue, so a red
  scheduled run is no longer silent.
- The cross-engine PKCS#11 gate now builds and runs inside the Linux
  validation container, honors `CARGO_TARGET_DIR`, and selects the native
  shared-library format. This prevents a mounted worktree from loading a stale
  host-format Rust library during release validation.
- **Auth-failure clients were counted by address *and port*.** The behaviour
  ring bucketed a failing peer by `ip:port`, so seventeen refused handshakes
  from one machine looked like seventeen different clients — the opposite of
  what a brute-force signal should show. Found on the emulator under a forced
  load; the bucket is now the address alone.
- **KMIP `latency_ms` was always 0.** Every `KmipResponseSent` audit event
  hard-coded `latency_ms: 0` at all nine emit sites; the dispatcher now times
  each request from the moment it mints the correlation id and every emit site
  reads that figure.
- **The wasm no-C-crypto guard matched on filesystem paths, not crate names.**
  `wasm_dependency_graph_has_no_c_backed_crypto` asserted on
  `tree.contains("aws-lc-rs")` over raw `cargo tree` output, whose root line
  carries the checkout path — so it failed in a worktree named after a banned
  crate and matched `ring` inside unrelated crate names like `stringprep`. It
  now compares the package-name token from each line, with a test pinning both
  directions.

## [0.30.0] — 2026-09-09

### Added

- **PKCS#11 v3.2 KEM template attributes.** `CKA_ENCAPSULATE_TEMPLATE` and
  `CKA_DECAPSULATE_TEMPLATE` are now implemented and enforced on both engines.
- **`CKO_TRUST` objects** implemented on both engines.
- C++ gains `CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS` (engine, provider, and JavaJCE
  proof).
- A per-`CKM_*` mechanism ledger (`docs/pkcs11-mechanism-ledger.json`) pins
  every shared mechanism's key-size range against its own spec citation, with
  a gate step that ratchets against drift.

### Changed

- **Rust engine reaches full PKCS#11 mechanism parity with C++** (41
  mechanisms, delivered in three waves).
- Spec precedence rule adopted: PKCS#11 v3.2 is the baseline; the unpublished
  v3.3 draft fills gaps or corrects plain errors, with every v3.3-derived
  constant correction registered and cited (see `CLAUDE.md`).

### Fixed

- **Rust private keys now export a real PKCS#8 `PrivateKeyInfo`** instead of a
  malformed wire encoding (D-2).
- `CKA_VALUE` is no longer exposed on RSA keys; SPKI is now mirrored to the
  matching private key. `CKA_VALUE` on stateful-hash private keys corrected.
- `CKM_ECDSA_SHA1` on P-256 could never verify — fixed.
- Stateful-hash verify (HSS/XMSS/XMSS-MT) now routes `C_VerifySignatureInit`
  through `StatefulVerifyInit` on C++, matching the Rust engine.
- `CK_ULONG` cap and a payload-vs-key size ambiguity on AES key wrap resolved.
- `local-gate.sh`: four steps that ran their full suite twice, an
  `--javajce-remote` crash on an unbound variable, two stale
  openssl-provider assertions, and a missing `SeedableRng` import in the
  wasm+acvp build.
- **Rust engine: Classic McEliece, all 10 parameter sets** (`348864`,
  `348864f`, `460896`, `460896f`, `6688128`, `6688128f`, `6960119`,
  `6960119f`, `8192128`, `8192128f` — BSI TR-02102-1 §2.4.2), up from the
  single `mceliece6688128` variant this engine shipped before. Backed by a
  new vendored fork, `rust/classic-mceliece-multi/`, which compiles every
  parameter set into one build instead of the upstream `classic-mceliece-
  rust` crate's one-per-Cargo-feature limit — see that crate's own
  `README.md` and
  `docs/implementation-plan-classic-mceliece-all-parameter-sets-2026-09-08.md`
  for the design. `CKA_PARAMETER_SET` values `0x2`–`0xA` (`0x1`, unchanged,
  stays `mceliece6688128`) join the PKCS#11 vendor mechanisms already
  shipped (`CKM_PQCTODAY_CLASSIC_MCELIECE_KEY_PAIR_GEN`/`_ENCAPSULATE`,
  unchanged codepoints); `C_GetMechanismInfo`'s key-size range widens from a
  single point (1,044,992 B) to the full span across all ten sets
  (261,120–1,357,824 B). Verified against the official Round-4 KAT vectors
  (all 10, byte-for-byte), against liboqs (bidirectional cross-validation,
  the previously-shipped variant), and through the full PKCS#11 FFI path.
  C++ engine parity (liboqs-backed, since `oqs-provider` dropped Classic
  McEliece in 0.8.0+) is tracked separately as Phase 2 of the same plan.

### Changed

- `C_GetMechanismInfo` for `CKM_PQCTODAY_CLASSIC_MCELIECE_KEY_PAIR_GEN`/
  `_ENCAPSULATE` now reports `ulMinKeySize`/`ulMaxKeySize` as `261,120`/
  `1,357,824` (public-key bytes across all 10 sets) instead of the single
  hardcoded `1,044,992` the one-variant build reported.

## [0.29.0] — 2026-09-08

### Changed — BREAKING

- **The KMIP server's default TLS posture is now `basic`, not `permissive`.
  Existing TLS 1.2 clients will fail to connect after this upgrade.**

  KMIP 3.0 Profiles §3.1.2 lists the cipher suites a conformant server may
  offer and closes with "SHALL NOT support any cipher suite not listed
  above". The previous `permissive` default offered TLS 1.2 and
  `TLS13_AES_128_GCM_SHA256`, which that clause forbids — so the posture the
  server SHIPPED with was not the posture its Baseline Server conformance
  claim was measured under. It now is.

  **To restore the previous behaviour**, start the server with
  `--tls-profile permissive` (or set `KMIP_TLS_PROFILE=permissive`, which is
  how the distroless container images flip posture without a rebuild). That
  configuration is NOT §3.1.2-conformant, and is now a deliberate choice
  rather than a silent default.

  `basic` is TLS 1.3 only. §3.1.2's TLS 1.2 list is static-RSA CBC, which
  rustls does not implement, and §3.1.1 makes TLS 1.2 a SHOULD rather than a
  SHALL — so 1.3-only is the conformant posture actually available.

### Added

- **The KMIP server now conforms to the Baseline Server profile and
  advertises it** via `Query Profiles` (`Profile Name` = 0x12b), and only
  that profile. **Two caveats that belong with the claim:** KMIP 3.0 is not
  a ratified standard — this is measured against CSD02, whose public review
  closed 13 August 2026 — and no KMIP 3.0 implementation exists to interop
  against, so the evidence is the official OASIS transcripts rather than
  another vendor agreeing with us. Conformant to those transcripts; not
  "interoperable". Conformance replay is 99 PASS / 0 FAIL / 3 SKIP; the three
  skips are 3DES, which belongs to the Symmetric Key Foundry for FIPS
  profile this server does not claim.

- Classical **DSA is accepted for STORAGE ONLY** (§11.12 codepoint 0x05), so
  the Baseline mandatory Register tests (`BL-M-12-30`, `BL-M-13-30`) pass. It
  maps to no PKCS#11 mechanism: the server holds and returns a DSA key but
  can neither generate one nor sign or verify with it.

- `EC` (0x1a), `X25519` (0x5a), `X448` (0x5b) and `XMSS` (0x32) are accepted
  on their standard codepoints. All four were compatibility gaps where the
  server could already perform the operation but refused the spec's
  algorithm-value form — `XMSS` most notably, where the engine had supported
  the algorithm all along with no way to name it over KMIP.

- **Four HMAC mechanisms that were implemented but unreachable.**
  `CKM_SHA512_224_HMAC`, `CKM_SHA512_256_HMAC`, `CKM_SHA3_224_HMAC` and
  `CKM_SHA3_384_HMAC` had working implementations in the Rust engine's
  `sign_hmac` and in its SP 800-108 PRF paths, but were missing from the
  advertised mechanism list, from `C_GetMechanismInfo` and from the
  `C_Sign`/`C_Verify` dispatch arms — so `C_SignInit` rejected all four and no
  caller could reach the working code. Each is now advertised and routed, and
  cross-checked against the RustCrypto reference implementation rather than
  only against itself.

### Fixed

- **`Object Group` (0x420056) is no longer emitted: that codepoint is
  (Reserved) in KMIP 3.0.** Group membership now uses §7.24's repeated
  `Group Link` (0x4201b3), which also makes membership genuinely
  multi-valued as the clause requires. Records written before this still
  load, and searches still find objects that stored their group the old way.

- The §4.27 `Fresh` attribute was inverted — it defaulted to False for every
  object and silently discarded a client-supplied value at Register.


- **A key recovered with `C_UnwrapKey` — or produced by `C_EncapsulateKey` /
  `C_DecapsulateKey` — came back non-extractable in the C++ engine unless the
  caller explicitly asked otherwise.** PKCS#11 v3.2 says the opposite for all
  four of these functions: `C_UnwrapKey`/`C_UnwrapKeyAuthenticated` state "the
  `CKA_EXTRACTABLE` attribute is by default set to CK_TRUE", and the two KEM
  functions set it "to the value of the input template with a default of
  CK_TRUE if not provided". The engine applied one class-wide default of
  `CK_FALSE` to every object-creation path instead, so a conforming
  application that omitted the attribute silently received a key it could
  never wrap or export again — and the key material had come from outside the
  token in all four cases, so the conservative default protected nothing. The
  Rust engine already behaved correctly. The cross-engine differential
  harness had recorded this divergence as *legal*, citing "§5.18.4
  `C_UnwrapKey` imposes no value"; the specification text vendored in this
  repository says the opposite, so that exception has been deleted rather
  than re-worded.

- **A key derived with `CKM_CONCATENATE_BASE_AND_KEY` reported the wrong
  provenance in the C++ engine.** The derivation computed
  `CKA_NEVER_EXTRACTABLE` correctly and then stored the result into
  `CKA_ALWAYS_SENSITIVE`, overwriting the value computed for it one line
  earlier and leaving `CKA_NEVER_EXTRACTABLE` at its class default of
  `CK_TRUE`. A derived key could therefore claim it had never been
  extractable while being extractable — a false security attribute, not just
  a cosmetic one. Nothing exercised it: the harness has no
  `CKM_CONCATENATE_BASE_AND_KEY` scenario and the C++ compliance suite makes
  no `CKA_NEVER_EXTRACTABLE` assertion at all.

- **The Rust engine advertised a real generating mechanism on keys it had not
  generated.** `CKA_KEY_GEN_MECHANISM` "contains a valid value only if the
  `CKA_LOCAL` attribute has the value CK_TRUE. If `CKA_LOCAL` has the value
  CK_FALSE, the value of the attribute is `CK_UNAVAILABLE_INFORMATION`", and
  §5.18.8/§5.18.9 mandate `CKA_LOCAL=FALSE` for encapsulated and decapsulated
  keys. All six KEM arms (ML-KEM, ECDH-as-KEM and the vendor FrodoKEM /
  Classic McEliece paths) stored the producing mechanism anyway. The engine's
  own `C_UnwrapKey` path already had this right, so this was an internal
  inconsistency. The harness exception that called the divergence legal has
  been deleted; its citation was also wrong.

- **Objects that describe the token could be created by an application.**
  Only Storage Objects may be created — "other kinds of object are generally
  built-in and attempting to create new objects of those kinds will result in
  an error" — and the specification's "Other Objects" table names four
  non-storage classes: `CKO_HW_FEATURE`, `CKO_MECHANISM`, `CKO_PROFILE` and
  `CKO_VALIDATION`. Only `CKO_PROFILE` was refused. `CKO_VALIDATION` is the
  sharpest case: validation objects are read-only token objects describing
  third-party validations the module holds, and this software token holds
  none, so an application could create one and fabricate a FIPS 140-3 /
  Common Criteria validation claim against the module. Both engines now
  refuse all four with `CKR_ATTRIBUTE_READ_ONLY` (the class value is valid,
  it simply is not the caller's to write).

## [0.28.2] — 2026-09-04

### Security

- **HSS/XMSS/XMSS-MT private keys could be copied, and in the Rust engine
  could be made extractable, defeating the one-time-signature protections
  PKCS#11 v3.2 requires for these key types.** These keys hold hash-based
  one-time-signature state; a duplicate object (via `C_CopyObject`) or an
  exported value can independently advance or replay the same leaf,
  producing two valid signatures over the same one-time key — the exact
  forgery hazard the standard's `CKA_SENSITIVE`/`CKA_EXTRACTABLE`/
  `CKA_COPYABLE` rules exist to prevent.
  - **Rust engine** (the production KMIP/CACP backend): `CKA_COPYABLE` was
    never forced `FALSE` for any of the three key types, and worse, a
    caller's own `C_GenerateKeyPair`/`C_CreateObject` private-key template
    could silently override the engine's `CKA_SENSITIVE`/`CKA_EXTRACTABLE`
    defaults with no rejection. Fixed: both attributes plus `CKA_COPYABLE`
    are now enforced at every creation path — a template may restate the
    mandated values, never override them (`CKR_ATTRIBUTE_VALUE_INVALID`
    otherwise) — with a defense-in-depth force in the engine's universal
    object-defaults choke point as a second, independent guarantee.
  - **C++ engine**: `CKA_COPYABLE=FALSE` was already forced for HSS
    (PKCS#11 v3.2 §6.65.3 names it explicitly) but not for XMSS/XMSS-MT
    (§6.66.4-5 do not repeat the sentence for these two, even though the
    underlying hazard is identical). Extended the existing enforcement to
    all three key types.
  - **Also fixed**: the two engines defaulted to different LMOTS
    one-time-signature parameters (C++: W8, Rust: W4) when a caller
    generated an HSS key pair without an explicit
    `CK_HSS_KEY_PAIR_GEN_PARAMS` — neither PKCS#11 v3.2 nor RFC 8554
    mandates a default, so this was silent non-interoperability rather
    than a security defect; C++ is now aligned to Rust's W4 default.
  - **Cross-engine differential harness**: added scenarios exercising
    `CKM_HSS_KEY_PAIR_GEN` and `CKM_XMSSMT_KEY_PAIR_GEN` — neither had any
    coverage before this fix, which is why the original divergence went
    undetected (the existing XMSS scenario's `CKA_COPYABLE` check couldn't
    catch it either, since both engines agreed on the wrong default).

## [0.28.1] — 2026-09-04

### Fixed

- **Rust engine: 9 of the 18 XMSS parameter sets from NIST SP 800-208 were
  either missing or silently broken.** Three sub-families were affected:
  SHAKE256/256 (Table 14) was missing its 10-tree id; SHAKE256/192 (Table
  16) had its 16- and 20-tree ids missing and its 10-tree id **dispatched
  but non-functional since introduction**; SHA-256/192 (Table 12) was
  entirely absent from both engines. Root cause of the `_192` breakage:
  the keygen seed buffer was hardcoded to 96 bytes for every parameter
  set, but n=24 (`_192`) sets need 72 bytes per `SEED_LEN = 3×n` —
  confirmed against both the `xmss` crate's own trait constant and the
  C++ engine's independent RFC 8391 implementation. Fixed generically via
  `SEED_LEN` instead of a hardcoded constant, and wired all 9 param sets
  into keygen/sign/verify/max-signatures dispatch and the CKM_XMSS
  signature-length estimator.

- **Rust engine: `C_DeriveKey(CKM_ECDH1_DERIVE)` rejected roughly 1 in 256
  valid raw SEC1 peer public keys with `CKR_ARGUMENTS_BAD`.** The ECDH
  arm decided whether `pPublicData` was DER-wrapped by checking whether it
  started with `0x04` — but a raw uncompressed SEC1 point *also* starts
  with `0x04` (that's its own "uncompressed" marker), so the code then read
  the next byte — the first byte of the X coordinate — as a DER length.
  Whenever X started with `0x3F` (P-256), `0x5F` (P-384) or `0x83` (P-521),
  two real bytes were stripped off a perfectly valid point and the
  truncated remainder failed to parse. PKCS#11 v3.2's
  `CK_ECDH1_DERIVE_PARAMS.pPublicData` row makes the raw form the **MUST**
  case and DER the optional **MAY** — the mandatory path was the broken
  one. Same mistake, same fix, as the `CKA_EC_POINT`-import bug fixed in
  0.28.0 (#212) — that fix covered the attribute-read path only; this
  arm, and the analogous `C_EncapsulateKey`/`C_DecapsulateKey`
  ECDH-as-KEM paths, carried independent copies of the same tag-first
  logic. All three now go through one curve-anchored
  `unwrap_peer_ec_point()`, which decides by length against the base
  key's known curve rather than by sniffing the leading byte. Found via
  an intermittent (~25% of runs) failure in a downstream HPKE test suite
  exercising real random keys; reproduced deterministically here by
  retrying keygen until the exact byte pattern occurs.

## [0.28.0] — 2026-09-02

**Consolidated release: a cross-provider PKCS#11 validation pass and the
defects it exposed.** Every PKCS#11 integration surface — the OpenSSL
provider, KMIP/CACP, strongSwan, OpenPGP, MLS, JavaJCE — was validated
against the engines' current mechanism surface rather than assumed correct,
and the failures that surfaced were fixed with independent oracles (NIST
ACVP vectors, RFC KATs, live OpenSSL processes, from-spec references)
rather than against the code under test.

The defects worth knowing about, because several were **silent**: EdDSA
context strings were discarded, producing signatures that verified here and
nowhere else; two of MLS's four ciphersuites did their HPKE in software,
bypassing the HSM entirely; imported X25519/X448 keys were mis-detected as
P-256 and derived a **wrong shared secret with no error**; imported EC
points were mangled roughly 1 time in 256 by a tag byte that cannot mean
what the code assumed; AES-CCM, AES-XTS and AES-GMAC had no working
multi-part path; and several HMAC digests were unimplemented beneath the
layer that claimed to offer them.

Alongside the engine work, two pieces of the *evidence chain* itself were
repaired: concurrent validation-gate runs shared one cargo build directory
with no locking, which let cargo link a wrong-feature-variant artefact and
produce failures unrelated to the code under test; and the PQC
interoperability suite had been skipping silently on CI since it was
written, so that claim had no automated evidence behind it at all. Both are
fixed, the second with a guard that makes recurrence loud rather than
silent.

**Contains one BREAKING change** — `CKM_SP800_108_DOUBLE_PIPELINE_KDF` on
the C++ engine no longer mixes in a counter the caller did not ask for,
correcting a spec violation and a divergence from the Rust engine. Keys
derived with no explicit `CK_SP800_108_COUNTER` must be re-derived; see the
entry below for the full disposition. See `RELEASING.md`'s evidence
checklist for what is regenerated alongside this release.

### Added

- **Rust engine: new `CKM_HPKE` mechanism family — full RFC 9180 HPKE
  (all 4 modes) plus the draft-ietf-hpke-pq/draft-irtf-cfrg-hybrid-kems
  PQ/T hybrid KEMs, entirely inside the engine with no private key or
  intermediate shared secret ever crossing the FFI boundary in clear.**
  `CKM_HPKE_KEM_KEY_PAIR_GEN` generates a uniform `CKK_HPKE_KEM` key
  object (classical or hybrid, selected by `CKA_PARAMETER_SET`);
  `CKM_HPKE` drives Encap/Decap + KeySchedule + AEAD key/exporter-secret
  derivation in one call via `C_EncapsulateKey`/`C_DecapsulateKey` and a
  new `CK_HPKE_PARAMS` struct. Hybrid suites (MLKEM768-X25519,
  MLKEM768-P256, MLKEM1024-P384) use the CG-framework combiner
  (`SHA3-256(ss_PQ‖ss_T‖ct_T‖ek_T‖Label)`, PQ-first) from
  draft-irtf-cfrg-hybrid-kems/-concrete-hybrid-kems, matching
  draft-ietf-hpke-pq's registered KEM IDs. Native to this engine —
  PKCS#11 v3.2 has no HPKE mechanism, and v3.3's draft `CKM_COMP_KEM`
  targets the structurally-similar-but-spec-distinct
  draft-ietf-lamps-pq-composite-kem combiner instead. Provisional vendor
  codepoints (`0x80000013`/`0x80000014`/`0x80000003`), full mechanism
  semantics, and the FIPS/security rationale are in
  `docs/proposals/pkcs11-ckm-hpke-mechanism-proposal.md`. Rust engine
  only; C++ engine parity is a separately gated follow-on. Verified via
  the native `native::hpke` test suite (54-case hybrid cross-product +
  classical RFC 9180 A.3-aligned round trips), all asserting
  non-extractability of every intermediate handle.

- **OpenPGP: standalone (non-composite) Ed448 signing, RFC 9580 algorithm
  28.** Ed448 was previously reachable only inside the `MLDSA87_Ed448`
  composite, so a caller wanting plain Ed448 had no path at all. The
  composite's Ed448-signing logic is factored into a shared `ed448_sign()`
  helper rather than duplicated, so both paths sign through one
  implementation, and `generate_ed448_in_hsm()` mirrors the composite's
  keygen. The private key stays inside the token throughout — signing goes
  through `C_Sign` like every other algorithm here. Verified with a real
  live-HSM generate → sign → verify round trip, not a mock.

- **KMIP: Ed448 (`KmipAlgorithm::Ed448`, wire `0x38`) and six further hash
  algorithms.** The engine had gained Ed448 but the KMIP layer never
  offered it, and `compute_hash()`/`hmac_prf()` exposed only 3 of the 8
  digests the engine supports — now widened to SHA-512/224, SHA-512/256
  and SHA3-224/256/384/512. Fixing the dispatch surfaced a deeper gap
  behind it: `sign_hmac`/`verify_hmac` in `rust/src/crypto/handlers.rs`
  and `native::sign`'s dispatch were themselves missing SHA-512/224,
  SHA-512/256 and SHA3-384 arms, so several of those digests were not
  merely unexposed by KMIP but unimplemented anywhere. Both layers fixed.

- **OpenSSL provider: `CKM_AES_GMAC` as a real `EVP_MAC`.** GMAC was
  supported by both engines but unreachable through the vendored
  `pkcs11-provider`, so no OpenSSL caller could use it. Implemented as
  `MAC_ALGO_GMAC` following the existing CMAC/KMAC pattern in
  `src/vendor/pkcs11-provider/src/mac.c`.

- **strongswan-pkcs11: Ed448 IKEv2 authentication.** `SIGN_ED448` /
  `KEY_ED448` already exist in strongSwan 6.0.7 core but were never wired
  to this connector's `CKM_EDDSA` path, so Ed448 could not be used for VPN
  peer authentication at all. Cross-checked against an independent OpenSSL
  oracle rather than only against this engine's own verify.

- **strongswan-pkcs11: a real automated ML-KEM-768 key-exchange test.**
  The `key_exchange_t` path had never been exercised by an automated test —
  only manually, once, in a browser. `tests/test_pkcs11_kem.c` drives it
  natively and, in doing so, documented two genuine deployment
  preconditions that were previously undiscovered: `plugins.pkcs11.use_dh =
  yes` is required, and the token must already be logged in before key
  exchange (`C_Login` was never called on native builds, only under
  `__EMSCRIPTEN__`).

- **CI: `REQUIRE_PQC_INTEROP=1` turns a silently-skipped interop suite into
  a hard failure.** `kmip/tests/openssl_kem_interop.rs` cross-checks
  ML-KEM-768 and X25519MLKEM768 against a real OpenSSL process, and skips
  when the `openssl` on `PATH` is too old. Skipping is correct on a
  developer machine without a PQC-capable build; it is wrong where the
  interop claim is meant to be *evidenced*. CI was in the second category
  while behaving like the first — `ubuntu-24.04` ships OpenSSL 3.0.13,
  which predates ML-KEM, so all four tests skipped on every run and this
  project's PQC-interoperability claim had no CI evidence behind it: a
  green tick asserting nothing. CI now builds a pinned OpenSSL 3.6.3 for
  that job and sets this variable, so a future regression (cache miss,
  version bump, `PATH` change) fails loudly instead of silently.

### Fixed

- **Rust engine: EdDSA context strings were silently discarded, producing
  signatures no other implementation accepts.** `parse_sign_mech_params`
  in the FFI dispatch had no `CKM_EDDSA` branch at all, so
  `CK_EDDSA_PARAMS.pContextData` / `ulContextDataLen` were never read and
  Ed25519ctx/Ed448 signing silently fell back to context-free signing. The
  result verified perfectly against this engine's own verify — and was
  rejected by every independent implementation, which is precisely the
  failure mode a self-consistency test cannot see. Caught by cross-checking
  against a real OpenSSL process; the C++ engine's identical cross-check
  already passed. Not a maths bug: a missing dispatch arm.

- **Rust engine: `CKM_AES_CCM` and `CKM_AES_XTS` had no multi-part
  dispatch whatsoever.** `build_multipart_cipher()` carried no arm for
  either mechanism, so any caller feeding data through
  `C_EncryptUpdate`/`C_EncryptFinal` — the normal path for streaming or
  large payloads — got a generic data-length error rather than a result.
  Both are structurally not "online" ciphers, so each now buffers its
  `Update` input and runs the existing, unmodified one-shot primitive at
  `Final`, leaving the verified primitives untouched.

- **Rust engine: `CKM_AES_GMAC` could not stream.** `sign_gmac()` itself
  was correct, but `CKM_AES_GMAC` was absent from
  `sign_mech_supports_multipart()`'s whitelist, so `C_SignUpdate` returned
  `CKR_OPERATION_NOT_INITIALIZED`. A one-line omission that made a working
  primitive unreachable through its streaming interface.

- **openmls-provider: two of the four MLS ciphersuites did their HPKE
  entirely in software, bypassing the HSM.** Key material that was
  supposed to stay inside the token was handled in ordinary process
  memory instead, which defeats the purpose of backing MLS with an HSM at
  all. All four ciphersuites now route HPKE through the engine. The most
  security-relevant fix in this release.

- **Rust engine: three key-import defects, none of which any existing test
  could see** — every prior test generated keys in-engine rather than
  importing them:
  - `CKK_ML_DSA` / `CKK_ML_KEM` private keys supplied as PKCS#8 DER were
    stored verbatim instead of unwrapped to the raw FIPS array, so every
    sign or decapsulate on an *imported* PQC key failed.
  - X25519/X448 curve detection defaulted any unrecognised OID to P-256
    instead of using the `decode_ec_params()` decoder `C_GenerateKeyPair`
    already used. `CKM_ECDH1_DERIVE` then computed a **wrong shared secret
    using the wrong curve's maths, and returned no error** — a silent
    wrong answer rather than a failure.
  - `strip_ec_point_der` decided whether `CKA_EC_POINT` was DER-wrapped by
    testing `ec_point[0] == 0x04`. A *raw* uncompressed SEC1 point also
    begins `0x04` — that is its uncompressed marker, not a DER tag — so
    for a raw 65-byte P-256 point the code compared `ec_point[1]`, which
    is simply the first byte of the X coordinate, against `len - 2` (63).
    Whenever X began with byte 63 it stripped two bytes off a valid point
    and returned 63 bytes of garbage, surfacing as a spurious
    `CKR_ARGUMENTS_BAD`: roughly **1 imported P-256 key in 256**. The same
    trap applied to the bare Edwards/Montgomery values the function also
    serves. Now decided on length, which is unambiguous — raw sizes
    (32/56/57/65/97/133) and DER-wrapped totals (34/58/59/67/99/136) are
    disjoint, so the encodings are distinguished exactly rather than
    guessed at. Covered by a regression test that generates real keypairs
    until it finds the triggering byte, and asserts the old code's output
    is *rejected*, so it cannot pass vacuously.

- **Validation gate: concurrent runs in different worktrees shared one
  cargo build directory, and cargo linked the wrong feature-variant of the
  engine crate as a result.** The container image sets a single global
  `CARGO_TARGET_DIR=/cargo-target` used by every worktree and every crate,
  and nothing serialized concurrent access to it — cargo's "Blocking
  waiting for file lock on build directory" message appears in **0 of 26**
  gate logs on the reference machine, and no `/cargo-target/.cargo-lock` is
  held. On 2026-09-02, with three gates running at once, a `kmip cargo
  test` step failed with `error[E0425]: cannot find function
  reset_all_engine_state_for_test in crate softhsmrustv3`. Root cause, read
  off the cache's own bookkeeping: **no** `softhsmrustv3` fingerprint was
  written during that build (a gap from 05:42 to 08:14) and the compiler
  warnings in the log were *replayed from cache* — cargo judged the
  dependency fresh and reused an artifact built **without** the dev-only
  `test-support` feature that `kmip`'s `#[cfg(test)]` `engine_lock()` needs.
  The identical command run alone minutes later built the correct variant
  and passed, and no source file involved (`rust/Cargo.toml`'s
  `test-support` declaration, `kmip/Cargo.toml`'s dev-dependency, the
  `#[cfg(any(test, feature = "test-support"))]` gate, the call site) differed
  from `main` by a single byte. **Fix:** `scripts/local-gate.sh` now derives
  a per-worktree build directory (`/cargo-target/worktrees/<name>`) and
  passes it via `docker exec -e CARGO_TARGET_DIR`, so two gate runs can
  never share a fingerprint database; the main tree keeps `/cargo-target`
  unchanged so its warm cache is not discarded. Treated as a correctness
  issue rather than a flake to retry, because a cache that can fabricate a
  **failure** can equally fabricate a **pass** — which is disqualifying for
  the one script this project relies on to decide whether a change is safe
  to push. No shipped-code behavior changes.
- **Rust engine: `CKM_HKDF_DERIVE`'s expand-only mode silently
  re-extracted instead of treating the base key as the PRK.** With
  `bExtract=0, bExpand=1`, the dispatch fell through to the
  extract-and-expand path and ran `Hkdf::new(salt, ikm)` against the
  caller's base key, instead of treating it as an already-extracted PRK
  via `Hkdf::from_prk`. Found by cross-checking HPKE KeySchedule output
  against a pure-JS HKDF reference (`hpkeService.ts`'s header comment)
  — every HPKE Expand call in the hub had been silently going through
  `C_Sign(HMAC)` instead of `C_DeriveKey(CKM_HKDF_DERIVE, bExpand)`, an
  invisible correctness gap since both paths compute RFC 5869 HKDF-Expand
  and happened to agree on the vectors exercised so far. Fixed by
  restructuring the dispatch on `(bExtract, bExpand)` into its own
  four-way match, with `CKR_MECHANISM_PARAM_INVALID` for the
  neither-set case rather than a silent fallthrough. The C++ engine's
  equivalent path was already correct — this was Rust-only.

- **KMIP: `Encrypt`/`Decrypt`'s `is_aead` tag-splitting didn't recognize
  `CKM_AES_CCM`.** KMIP 3.0 §6.1.21 requires an AEAD mechanism's
  authentication tag to ride in its own `AuthenticatedEncryptionTag`
  response field, not embedded in `Data`; `is_aead` (in
  `kmip/src/ops/encrypt.rs`) matched only `CKM_AES_GCM` and
  `CKM_CHACHA20_POLY1305`, so a CCM `Encrypt` left its tag tacked onto
  the end of `Data` instead — a real protocol-conformance gap flagged
  (not silently patched) when 0.27.0's CCM round-trip test was written.
  Added `CKM_AES_CCM` to the match; confirmed against the engine's own
  `crypto::multipart::ccm_encrypt`/`ccm_decrypt` that CCM's output shape
  (`ciphertext ‖ tag`, 16-byte default per SP 800-38C) is identical to
  GCM's, so the existing split/recombine logic needed no other change.
  `Decrypt`'s wire-layer recombination (`wire.rs::decode_decrypt_req`)
  already worked for any mechanism generically, so only the `Encrypt`
  response side was affected. Verified with a real round trip
  (`Data` now exactly `plaintext.len()` bytes, tag in its own field) and
  a tamper check against the split `AuthenticatedEncryptionTag` field
  specifically.
- **BREAKING (C++ engine): `CKM_SP800_108_DOUBLE_PIPELINE_KDF` no longer
  silently mixes a counter into the round PRF input when the caller
  didn't ask for one.** `SoftHSM_keygen.cpp`'s Double-Pipeline handler
  (inside `SoftHSM::C_DeriveKey`, the `CKM_SP800_108_DOUBLE_PIPELINE_KDF`
  arm) declared `int dpCounterBits = 32;` and used it unconditionally in every
  round's PRF input (`A(i) || counter(dpCounterBits bits) ||
  fixedInput`), regardless of whether the caller's `CK_PRF_DATA_PARAM`
  array contained a `CK_SP800_108_COUNTER` entry at all. Per the PKCS#11
  v3.3 draft's own SP 800-108 KDF spec
  (`docs/refs/pkcs11-v3.3-draft-git-snapshot-20260828/working/doc/spec/sp800-108_key_derivation.md`,
  "Double Pipeline Mode KDF" data-field table): "`CK_SP800_108_COUNTER` —
  This data field type is optional... If specified, only one instance of
  this type may be specified" — the ONLY mandatory field for this mode is
  `CK_SP800_108_ITERATION_VARIABLE` (the A(i) chaining value, NIST SP
  800-108 §5.3). That table's wording is byte-for-byte identical to
  Feedback Mode's own `CK_SP800_108_COUNTER` row (same file, "Feedback
  Mode KDF" section), and this engine's `CKM_SP800_108_FEEDBACK_KDF`
  handler treats an absent counter correctly there — Double-Pipeline was
  the outlier, not a deliberate design choice. The Rust engine
  (`rust/src/ffi.rs`) was already spec-correct: `sp800_108_run_double_pipeline`
  reuses `sp800_108_feedback_input`, which only emits a counter segment
  when the caller's data-param array actually contains one — so identical
  inputs produced genuinely different derived key material on the two
  engines (caught by this session's `T36`/`T36b` coverage-sweep cases in
  `scripts/test-openssl-provider.sh`, added 2026-09-02).
  **Fix:** a new `dpCounterRequested` boolean tracks whether the caller
  actually supplied `CK_SP800_108_COUNTER`; the round loop now mixes in
  the counter bytes only when it's `true`. `dpCounterBits` keeps its
  original, narrower job — the *width* to use once a counter is known to
  be wanted — and is never read as an implicit "a counter was requested"
  signal, so the pre-existing with-explicit-counter code path (width
  parsing, byte order) is untouched.
  **Compatibility: this is a breaking fix, deliberately with no
  transitional flag.** Anyone who called `CKM_SP800_108_DOUBLE_PIPELINE_KDF`
  on the C++ engine with NO `CK_SP800_108_COUNTER` in their
  `CK_PRF_DATA_PARAM` array will get different derived key material after
  this fix (now correctly counter-free, matching both the spec and the
  Rust engine); any such existing derived keys must be re-derived. Calls
  that DID supply an explicit `CK_SP800_108_COUNTER` are unaffected —
  same width parsing, same byte placement, verified byte-identical to the
  documented construction with an independent reference (below).
  **Verification (native, no Docker):** built this worktree's own CMake
  tree (`OPENSSL_ROOT_DIR=$(brew --prefix openssl@3)`, `-DBUILD_TESTS=ON`)
  and ran the full `p11_v32_compliance` ctest suite — 0 regressions,
  including the Counter Mode and Feedback Mode KDF checks and their KCV
  oracle cross-checks (`SP800_108_Counter_*`, `SP800_108_Feedback_*`, all
  PASS). Wrote a standalone probe (`scripts/dp-kdf-counter-probe.cpp`)
  that talks directly to the C++ engine's PKCS#11 API (no OpenSSL
  provider — Apple's linker doesn't support the `-l:exact-filename` trick
  `composite_sig_probe` needs) and derives both a no-counter and an
  explicit-counter key from a fixed, known 32-byte base key. Built an
  independent, from-scratch Python implementation of NIST SP 800-108
  §5.3 directly from the spec text (not from either engine's source):
  the fixed C++ engine's output matched byte-for-byte for BOTH the
  no-counter case (`bd6b1f88af8814a4c0148e9de138a6a521fcdc5c034e154c4edfc7d61652ffb0208520ac29e082cc4b16747870a97a16`)
  and the explicit-counter case
  (`6eac2bf4afb8861530ebf2bb1722b8757ec5cdbbf89c317a05557cbbdcc51a51e2054bb0c97d0daaf1baa36daae699d3`).
  Added a matching `#[test]` to `rust/src/ffi.rs`
  (`sp800_108_double_pipeline_no_counter_matches_cpp_and_reference`,
  under `cargo test`) that calls the Rust engine's own
  `sp800_108_double_pipeline_kbkdf` directly with the identical key/fixed
  input and asserts the same two hex strings — genuine three-way parity
  (independent Python reference, fixed C++ engine, Rust engine) for the
  no-counter case, and no change for the explicit-counter case. Updated
  `scripts/test-openssl-provider.sh`'s `T36`/`T36b` Python oracles (which
  used to hard-code the counter, matching the old bug) to the same
  counter-free construction, and flipped `T36b` from `XFAIL` to `PASS`;
  running that harness end-to-end against a real `.so` build is a
  separate, later step (this fix's own verification above is fully
  native and Docker-free). **Also checked, found already correct and
  left untouched:** `CKM_SP800_108_COUNTER_KDF` (Counter Mode) — its
  counter is mandatory per spec, so a default there is legitimate, not a
  bug — and `CKM_SP800_108_FEEDBACK_KDF`, confirmed structurally
  consistent with the fixed Double-Pipeline handler (see above). Separately
  noted, NOT fixed here (out of this fix's scope): C++'s Feedback Mode
  delegates to OpenSSL's own `KBKDF` provider (`mode=FEEDBACK`), whose
  documented parameters (`EVP_KDF-KB(7ssl)`) offer no way to omit the
  counter at all — only `"r"` (width, default 32 if unset) — so a
  caller-omitted `CK_SP800_108_COUNTER` may *still* get a counter mixed
  in on the Feedback Mode path, for a structurally different reason (an
  OpenSSL provider limitation, not a hand-rolled default like
  Double-Pipeline's). Flagged for a follow-up audit, not addressed by
  this change.

## [0.27.0] — 2026-08-31

**Consolidated release: closes the WS-0/WS-8 PKCS#11 v3.2 coverage
remediation (both engines), a real Rust engine correctness bug
(`CKM_HKDF_DERIVE`'s silent PRF substitution), a security-relevant EdDSA
mechanism-gating bypass in the OpenSSL provider, a full JDK 27 JCA/JCE
provider gap-closure pass, and the KMIP/CACP coverage audit that ties the
KMIP protocol layer and the crypto-agility policy engine to everything the
PKCS#11 engines gained this round.** See `RELEASING.md`'s evidence
checklist for what's regenerated alongside this release.

### Added

- **KMIP/CACP: closed a full audit's worth of gaps between the engine's
  PKCS#11 mechanism surface and what KMIP/CACP could actually reach.** A
  2026-08-30 coverage audit found that several mechanisms already live in
  the PKCS#11 engines had zero path through KMIP or CACP's policy
  registry — real capability, invisible to the product's own
  crypto-agility control plane. Closed, each with independent evidence
  (byte-exact against real NIST ACVP vectors or a separately-generated
  reference, not self-consistency):
  - **HMAC-SHA3-256/512 via the `Mac` op** — the engine has supported
    `CKM_SHA3_{256,512}_HMAC` since before this crate existed; the op
    layer only ever dispatched SHA-2. Wired both `KmipAlgorithm` and the
    `Mac` op's dispatch; verified against an independent Python
    `hashlib`/`hmac` computation.
  - **`CKM_AES_KEY_WRAP_KWP`** — every registry (CACP's policy grammar,
    the `CKA_ALLOWED_MECHANISMS` builder) already knew the name; the one
    op that would use it, `wrap_key_value`/`unwrap_key_value`, hard-
    rejected anything but plain `NISTKeyWrap` before reaching the engine.
    New engine-level `aes_key_wrap_kwp`/`_unwrap_kwp` (RFC 5649),
    verified against Python `cryptography`'s
    `aes_key_wrap_with_padding` on a 60-byte, non-8-aligned plaintext
    (proving KWP's real benefit over plain AES-KW).
  - **EdDSA context-string (RFC 8032), both curves.** Three independent
    reads of the engine's own `SoftHSM_sign.cpp` (this session's, and
    two concurrent provider-layer fixes below) converged on the same
    finding: `CKM_EDDSA_PH` is a parameterless legacy shorthand — real
    mode selection goes through `CKM_EDDSA` + `CK_EDDSA_PARAMS`. Ed448
    uses `ed448-goldilocks`'s own `sign_ctx`/`verify_ctx` directly.
    **Ed25519ctx had no equivalent in the pinned `ed25519-dalek` 2.2.0
    at all** — implemented from RFC 8032 §5.1 using only that crate's
    public API (`ExpandedSecretKey`'s documented key expansion,
    `curve25519-dalek`'s public `Scalar`/`EdwardsPoint`), mirroring the
    crate's own internal dom2-prefixed scheme with the one corrected
    domain flag. Verified byte-exact, both sign and verify, against
    PyCryptodome (`Crypto.Signature.eddsa`, `mode='rfc8032'`) — a
    different Ed25519 implementation entirely. Threaded through KMIP's
    `Sign`/`SignatureVerify` via the same `context_string` field the
    PQC-signing branch already populated.
  - **`DeriveKey`'s HASH method now reaches the real engine.** Its
    sibling HMAC method already preferred the engine (`hmac_prf`) when a
    handle was available, software fallback only for KMIP-store-only
    keys; the HASH method never tried the engine at all. Wired to the
    engine's own `digest_key_derivation` (`CKM_SHA*_KEY_DERIVATION`,
    itself unused by any caller before this despite existing
    specifically for this seam) — reads the resulting derived-secret
    object's value, then destroys the transient object.
  - **`DeriveKey`'s SP 800-108 Double-Pipeline mode.** Same
    architecture as Counter mode (no dedicated engine primitive needed —
    built on the existing engine-first `hmac_prf`), construction
    verified against this repo's real ACVP vectors and the engine's own
    `sp800_108_run_double_pipeline`.
  - **`CKM_AES_CCM` and `CKM_AES_OFB` via `Encrypt`/`Decrypt`.** The
    engine's WS-8 cipher work (below) had no `native::`-level entry
    point for either — only inline FFI dispatch. Extracted thin
    key-bytes wrappers reusing the same clean `crypto/multipart.rs`
    primitives the FFI path already calls (`ccm_encrypt`/`_decrypt`,
    `OfbState`), so nothing is duplicated between the two call paths.
    Each verified byte-exact against real NIST ACVP KATs, plus
    tamper-detection and AAD-authentication checks for CCM. CFB
    (128/8/1) got the same engine-level wrappers but is **not** wired
    through KMIP: KMIP's own Block Cipher Mode wire enum has exactly one
    generic CFB codepoint, no width distinction — picking a default
    silently would be a real design decision, not a coding task, and is
    left open pending one.
  - A non-fatal loader-time warning for policy rules that name a
    mechanism/mode CACP's grammar recognizes but the op layer can't yet
    execute (e.g. `XTS`, `CFB`) — previously such a rule loaded silently
    and looked like it was enforcing something.
  - Deliberately left as documented, permanent KMIP-unreachable gaps
    (not implementation debt): `CKM_AES_GMAC` (KMIP 3.0 has no wire
    representation for GMAC at all) and MAC general-length/truncated-tag
    requests (no field anywhere in the MAC Request Payload for it).
    `CKM_ML_DSA_EXTERNAL_MU_GEN` similarly has no KMIP path — closing it
    would need a new client-facing operation, not a registry entry.

- **CACP: modular crypto-agility policies — several small, non-conflicting
  files instead of one that keeps growing.** A single enterprise-wide policy
  governing signing AND key-establishment AND encryption AND every
  mechanism constraint becomes one file nobody wants to touch, because a
  change to one team's signing rules risks breaking another team's
  encryption rules three hundred lines away. Schema v3 lets a policy
  declare `metadata.scopes: [signing]` (or `key-establishment` /
  `encryption` / `mac-hash` / `ingress` / `lifecycle` / `global`), and
  several such files can now be active on the engine **at once** — each
  owning its own slice of the request surface, verified at load time
  (`check_scope_containment`) so a signing-scoped file can't sneak in an
  encryption rule. `Engine::activate`/`deactivate`/`set_module_enabled`/
  `clear_modules` manage the set; a scope can only ever be claimed by one
  named module at a time (deactivate the incumbent to swap it), so modules
  compose instead of needing a priority order. The original single-policy
  `Engine::activate` is renamed `replace_all` and stays fully supported,
  indefinitely, as the simpler path for a policy that doesn't need
  splitting. New native-server flags: `--module <name>` (repeatable) and
  `--uncovered-ops deny|allow` (an op no active module's scope covers is
  denied by default, same fail-closed posture as no policy loaded at all).
  New admin routes: `GET/POST/DELETE /api/v1/active-modules`,
  `DELETE/PATCH /api/v1/active-modules/{name}`, `GET/PUT
  /api/v1/config/uncovered-ops` (`kmip/cryptopolicy-manager/openapi.yaml`).
  Eleven of the shipped example policies (`classical`, `pqc`,
  `auto-migrate-on-use`, the three `migration-*` estates,
  `pqc-migration-2030`, `hybrid-migration-window`, `cnsa-2.0`, `fips-only`,
  `bsi-tr-02102`) now ship both as their original single file and as a
  per-scope module set, and the in-browser playground's policy catalog can
  activate either form — picking a preset backed by modules composes them
  atomically and the UI reports it exactly like a single-file activation
  (catalog highlighting, dry-run, disposition matrix, Compare all work
  unchanged; the Visual graph editor shows a multi-file preset read-only
  rather than silently mis-merging four files' worth of rules into one).
  Full reference: `kmip/policies/README.md`'s "Modular policies" section;
  `kmip/docs/CACP_GUIDE.md` §2.8 for the short version.

- **Rust engine: real Ed448 support (keygen, sign, verify, both pure and
  pre-hash).** Previously the only Rust-engine gap against the C++ engine's
  full Ed25519/Ed448 coverage: `CKM_EC_EDWARDS_KEY_PAIR_GEN` explicitly
  rejected an Ed448 request with `CKR_CURVE_NOT_SUPPORTED` (§6.3.14 permits
  supporting only one of the two curves; this engine had chosen Ed25519
  only), and `CKM_EDDSA`/`CKM_EDDSA_PH`'s sign/verify paths were hardcoded
  to Ed25519's fixed 32-byte key / 64-byte signature sizes with no Ed448
  branch anywhere. An externally-imported Ed448 public key hit an
  incidental (not curve-aware) `CKR_SIGNATURE_LEN_RANGE` rejection in
  `C_Verify`'s §5.12.6 fixed-length precheck, since `get_sig_len` also
  hardcoded 64 bytes for `CKM_EDDSA`/`_PH` regardless of curve — mirrors a
  bug the ECDSA arm two cases above it had already been fixed for
  ("size MUST come from the key's curve, not the hash mechanism").
  `ed448-goldilocks` was already a transitive dependency (pulled in by
  `x448`, used there only for its Montgomery/X448 arm) and mirrors
  `ed25519-dalek`'s API closely enough that `sign_eddsa`/`verify_eddsa`/
  `_ph` now dispatch on the stored key's length (32B Ed25519 vs 57B Ed448)
  rather than threading curve identity through every call site. Ed448ph
  pre-hashes with SHAKE256 to a 64-byte output (RFC 8032 §5.2), not
  SHA-512 — a different algorithm from Ed25519ph, not just a different key
  size. New conformance coverage: `w2_edwards_keygen_reads_ec_params`
  flipped from asserting Ed448 keygen fails cleanly to asserting it
  succeeds and produces a genuinely 57-byte key (not a silently-substituted
  Ed25519 one); a new round-trip test proves Ed448 and Ed25519 keys don't
  cross-verify through the shared length-based dispatch.
- **Rust engine (browser WASM target): real `C_GetFunctionList`.** WS-11's
  Tier A conformance runner caught this as a genuine Baseline Provider
  §5.1 gap specific to the `wasm32-unknown-unknown` build — no
  `_C_GetFunctionList` export existed at all, while the C++ engine and the
  Rust engine's own native/`wasm32-unknown-emscripten` builds (via the
  pre-existing `ck_abi.rs`) already had one. §5.4.4's own worked example
  dereferences and calls a returned `CK_FUNCTION_LIST` entry directly
  (`pC_Initialize = pFunctionList->C_Initialize; (*pC_Initialize)(NULL_PTR)`),
  so a spec-faithful implementation needs real, callable function
  references, not a struct of placeholder values. `wasm-bindgen` doesn't
  let Rust code hand a C function pointer to JS, but raw
  `wasm32-unknown-unknown` output does export a real call target: each
  function's address is an index into the module's WASM indirect-call
  table (`__indirect_function_table`), retrievable and invocable from JS as
  `table.get(idx)(...)` — a standard WASM/JS interop mechanism,
  independent of wasm-bindgen. The gap was that `wasm-bindgen-cli`'s own
  postprocessing pass strips that table's export even when the raw
  `rustc`/`wasm-ld` output correctly includes it (`-C
  link-arg=--export-table`, added in both `rust/.cargo/config.toml` and
  `build-wasm-bundle.sh`'s `RUSTFLAGS` — the two don't merge, so both
  needed it independently); `build-wasm-bundle.sh` now runs a new
  disassemble/patch/reassemble step (`patch_export_table.py`, via the
  project's existing Binaryen toolchain) to restore the export post
  wasm-bindgen. `_C_GetFunctionList` returns a cached 68-entry
  `CK_FUNCTION_LIST` (v2.40 layout, field order matching `ck_abi.rs`)
  built from real table indices, is legal to call before `C_Initialize`
  per §5.4.4, and is covered by `tests/c-get-function-list.mjs` — a
  full Initialize→InitToken→OpenSession→Login→InitPIN→Login→Digest→Finalize
  session driven entirely through `table.get(idx)(...)` calls, with the
  digest result cross-checked against Node's own `crypto` module as an
  independent oracle. (Release builds legitimately fold
  `C_GetFunctionStatus`/`C_CancelFunction` — byte-identical bodies per
  §5.21 — onto one shared table index via normal identical-code-folding;
  the test asserts this is the only collision.)

- **C++ engine: general-length HMAC (`CKM_*_HMAC_GENERAL`) — MACs you can
  ask for a shorter answer from.** SP 800-107 lets a protocol truncate an
  HMAC to fewer bytes than the hash produces, and PKCS#11 gives every HMAC
  a second mechanism for exactly that: it takes a `CK_MAC_GENERAL_PARAMS`
  output length and returns that many bytes from the start of the full MAC
  (v3.2 §6.20.3 and its per-hash siblings). The engine had none of them, so
  a caller with a 20-byte MAC to verify — the length NIST's own ACVP-HMAC
  reference vectors use — had no mechanism to verify it with. Implemented
  for real, sign and verify, single-part and multi-part: `MacAlgorithm`
  gained a truncation length that `OSSLEVPMacAlgorithm` applies to both
  `signFinal` (truncate) and `verifyFinal` (compare only the requested
  prefix), and `kMacMechTable` gained one column pairing each HMAC with its
  general-length twin. The rule is one line and has no exceptions: the
  general-length variant is now supported exactly where the plain variant
  is (SHA-1, SHA-224/256/384/512, SHA3-224/256/384/512, plus MD5 in
  non-FIPS builds and RIPEMD-160 in legacy-provider builds), so nobody
  finds `CKM_SHA256_HMAC_GENERAL` working while `CKM_SHA_1_HMAC_GENERAL` is
  rejected. A missing, zero, or over-length parameter answers
  `CKR_MECHANISM_PARAM_INVALID` rather than quietly returning a full-length
  MAC, and verify enforces the requested length (`CKR_SIGNATURE_LEN_RANGE`)
  rather than accepting the untruncated one.

- **C++ engine: `CKM_AES_KEY_WRAP_KWP` — the current name for RFC 5649 key
  wrap.** PKCS#11 v3.2 §6.16.3 states plainly that `CKM_AES_KEY_WRAP_PAD`
  "is deprecated. `CKM_AES_KEY_WRAP_KWP` … shall be used instead", and both
  denote the same construction. The engine implemented the padded wrap
  correctly but only answered to the deprecated name, so any caller written
  against v3.0 or later — which no longer names the old one — could not
  reach a working implementation. `CKM_AES_KEY_WRAP_KWP` is now accepted
  everywhere its deprecated twin is (advertised in the mechanism list and
  `C_GetMechanismInfo`, wrap and unwrap, with the same key-type checks),
  running the identical `EVP_aes_*_wrap_pad()` path; a new conformance test
  asserts the two produce byte-identical output.

- **C++ engine: 6 new `*_KEY_DERIVATION` mechanisms
  (`CKM_SHA{256,384,512,3_256,3_384,3_512}_KEY_DERIVATION`, WS-6.2).**
  `C_GetMechanismList` never advertised any of them and `C_DeriveKey`
  answered `CKR_MECHANISM_INVALID` for all six — Rust already had the
  identical set, ACVP-proven. Ported into `SoftHSM_keygen.cpp` mirroring
  the existing `CKM_SHAKE_256_KEY_DERIVATION` arm's four touch points
  (mechanism-accept switch, generic-secret-default condition, key-class
  check, parameter-shape validation), registered in the mechanism table
  and `C_GetMechanismInfo`. Each derive is cross-checked against this
  same engine's own `C_Digest` output for the same hash (per spec the
  two must be byte-identical), grounding correctness in evidence already
  proven elsewhere rather than a new external oracle. ACVP: 180 → 186
  PASS.

- **C++ engine: SHA-512/224 and SHA-512/256 (WS-6.3) — digest, HMAC,
  HMAC_GENERAL, and `*_KEY_DERIVATION`, all four.** FIPS 180-4's
  truncated SHA-512 variants (distinct standardized initial hash
  values, not SHA-512 output truncated post-hoc — via OpenSSL's
  `EVP_sha512_224()`/`EVP_sha512_256()`) were entirely absent from C++;
  Rust already partly had them. `CKM_SHA512_T` (arbitrary
  caller-specified truncation length) is deliberately NOT implemented —
  OpenSSL has no generic parameterized `EVP_MD` for it, would need a
  from-scratch FIPS 180-4 §5.3.6 IV computation — documented, not
  silently skipped. Wired against real Tier-1 ACVP digest and HMAC
  KATs. ACVP: 209 → 219 PASS.

- **Both engines: the WS-8 cipher-mechanism set — AES-GMAC, AES-XTS
  (+`CKM_AES_XTS_KEY_GEN`), AES-OFB/CFB128/CFB8/CFB1, and the SP800-108
  Double-Pipeline KDF — landed in C++ first this session, then ported to
  Rust for parity, each backed by real ACVP vectors.** C++: new
  `CKK_AES_XTS` key type threaded through the object model wherever
  `CKK_AES` was hardcoded (`P11Attributes.cpp` check-value computation,
  `SoftHSM_objects.cpp`'s object factory, `OSSLAES.cpp`'s AES bit-length
  gate); GMAC via OpenSSL's `EVP_MAC` "GMAC" (required a new `setIV()`
  virtual on `MacAlgorithm` and a `setTruncatedMacSize()` override,
  caught by real ACVP evidence after the first pass silently failed
  every truncated call). Rust: `CKM_AES_GMAC`/`CKM_SP800_108_DOUBLE_PIPELINE_KDF`
  needed zero new dependencies; `CKM_AES_CCM` (`ccm` crate),
  `CKM_AES_XTS`/`_KEY_GEN` (`xts-mode` crate, incl. a 5909-byte
  ciphertext-stealing case), and `CKM_AES_OFB`/`CFB128`/`CFB8`/`CFB1`
  (RustCrypto crates, `CFB1` hand-rolled — no published crate exists for
  it) each added one; also closes `CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS`
  (FIPS 186-5 A.2.2, P-256/384/521 — `secp256k1` isn't governed by
  FIPS 186-5, so no ACVP evidence exists for it under this mode). C++
  ACVP: 314 PASS after landing; Rust full regression suite
  (`rust/test_p11_conformance.js`) 978/0 → **995/0**. See
  `docs/remediation-plan-rust-pkcs11-v32-gaps-2026-08-30.md` for the
  Rust side's per-item evidence table. `CKM_ECMQV_DERIVE` is
  deliberately held back in both engines (protocol-risk gated).

### Fixed

- **C++/test-harness: corrected the HashML-DSA/HashSLH-DSA pre-hash OID
  encoding (WS-3.3) — a same-engine-blind-spot bug, not a test gap.**
  `buildPreHashEncoding()` (`OSSLMLDSA.cpp` and its `OSSLSLHDSA.cpp`
  twin) wrapped the FIPS 204/205 hash OID in a full X.509
  `AlgorithmIdentifier` SEQUENCE instead of the raw OID both specs
  actually call for in `M' = 0x01 || ctxLen || ctx || OID || PH(M)`.
  Sign and verify used the same wrong bytes, so a same-engine round trip
  stayed self-consistent — invisible until compared against the
  vendored `fips204-patched`/`fips205-patched` reference crates. Real
  deterministic sigGen KATs added for both ML-DSA (5 cases,
  tgId 2/4/6/10/12) and SLH-DSA (7 cases, one per parameter set) —
  byte-exact match isn't achievable for SLH-DSA sigGen (this engine's
  OpenSSL backend and the ACVP reference generator make different,
  individually FIPS-205-compliant randomness choices even in
  deterministic mode — documented, verified via round-trip instead).
  ACVP: 186 → 201 PASS across the three commits.

- **Test harness: closed all 13 of WS-4's originally-orphaned ACVP
  vector files** (real provenance on disk, zero test coverage) —
  SHA-384/512 digest, ECDSA P-521, and a KMAC-128 negative KAT were the
  final 6. Wiring P-521 surfaced a real bug in `importECPublicKey()`:
  it hand-built the `CKA_EC_POINT` DER OCTET STRING with a single
  length byte, correct only under 128 bytes — P-521's 133-byte point is
  the first case to exceed that, silently corrupting the point and
  failing every P-521 verify. Fixed with a real DER encoder (`asn1js`)
  instead of patching the one-off overflow. ACVP: 201 → 209 PASS.

- **Test harness: RSA signature KATs, 1/22 → 9/22 real evidence
  (WS-5.1), plus a silent-wrong-answer bug in the test helper itself.**
  `rsaVerify()` was a 3-case if/else hardcoding SHA-256/384 and silently
  defaulting any other hash to SHA-256 with `sLen=32` — a wrong-but-
  passing verify waiting to happen for any caller that hit the
  fallback. Replaced with a full 9-hash PSS lookup table and removed
  the silent salt-length default (PSS has no universal salt length).
  ACVP: 219 → 227 PASS.

- **Test harness: real X25519/X448 derive KAT via the actual spec
  mechanism, `CKM_ECDH1_DERIVE` (WS-5.3) — `CKM_X448` had been
  advertised and dispatched but never once executed.** The engine's
  `CKM_X25519`/`CKM_X448` are vendor-range convenience aliases;
  PKCS#11 v3.2 §6.3.11 defines exactly one derive mechanism for
  Montgomery curves — `CKM_ECDH1_DERIVE` with a `CKK_EC_MONTGOMERY`
  key — and that spec-compliant path had zero evidence too. Added
  Montgomery-key import/derive helpers and the RFC 8410 `CKA_EC_PARAMS`
  OIDs; vectors are RFC 7748 §5.2's iteration-1 case. ACVP: 227 → 229
  PASS.

- **Cross-engine differential harness: 6 new exhaustive scenarios**
  giving full per-parameter-set coverage of ML-KEM keygen/encapsulate,
  ML-DSA keygen/sign-verify, and SLH-DSA keygen/sign-verify across both
  engines, plus a fix to the SP800-108 Double-Pipeline scenario (it was
  driving `CK_SP800_108_ITERATION_VARIABLE`, not the
  `CK_SP800_108_COUNTER` segment type C++ actually recognizes for that
  mode). 4693 observations compared, 0 uncovered divergences.

- **BREAKING (C++ engine): `C_WrapKey`/`C_UnwrapKey` under
  `CKM_RSA_PKCS_OAEP` now use the `hashAlg` you asked for, instead of
  silently substituting SHA-1.** This is a correctness fix with a
  compatibility consequence, so read the second paragraph before upgrading.
  `MechParamCheckRSAPKCSOAEP` has long accepted — and returned `CKR_OK`
  for — `hashAlg` values of SHA-224/256/384/512 and SHA3-224/256/384/512,
  but the two helpers that actually perform the operation,
  `WrapKeyAsym` and `UnwrapKeyAsym` (`src/lib/SoftHSM_keygen.cpp`), never
  read `pParameter` at all: both hardcoded `AsymMech::RSA_PKCS_OAEP`, whose
  OpenSSL default OAEP digest is SHA-1, next to a comment reading "SHA-1 is
  the only supported option" and a message-length bound hardcoded to
  SHA-1's `2 * 160 / 8`. A caller who correctly requested OAEP-SHA-256 got
  OAEP-SHA-1 and was never told. Nothing in the test suite could see it:
  wrap and unwrap made the *same* substitution, so every round trip agreed
  with itself, and the only vector file that could have caught it
  (`tests/acvp/rsa_oaep_test.json`) was loaded by no harness — and was
  itself Node-generated rather than NIST-sourced. `C_EncryptInit`/
  `C_DecryptInit` (`src/lib/SoftHSM_cipher.cpp`) already mapped `hashAlg`
  onto the right `AsymMech`; the wrap path had simply never adopted that
  switch. Both paths now share one resolver (`resolveOAEPHash`), the
  RFC 8017 §7.1.1 input bound `k - 2 - 2*hLen` is derived from the selected
  hash, and `MechParamCheckRSAAESKEYWRAP` — which previously validated only
  `mgf ∈ 1..5` and never looked at `hashAlg` — now validates its inner
  `CK_RSA_PKCS_OAEP_PARAMS` through exactly the same rule, closing the last
  path by which an unvalidated `hashAlg` could reach the wrap helpers.
  `CKM_RSA_AES_KEY_WRAP` inherits the fix, since it wraps its ephemeral AES
  key through those same helpers. A *third* gate had to be widened as well,
  and only the new KAT found it: `AsymmetricAlgorithm::isWrappingMech`
  (`src/lib/crypto/AsymmetricAlgorithm.cpp`) is a whitelist every wrap and
  unwrap passes through, and it admitted only the bare `RSA_PKCS_OAEP`.
  While the helpers above hardcoded that same value the omission was
  invisible; the moment they began honouring `hashAlg` it would have turned
  the silent SHA-1 substitution into a hard `CKR_GENERAL_ERROR` /
  `CKR_WRAPPED_KEY_INVALID` for every non-SHA-1 OAEP wrap. All eight
  hash-qualified variants are now admitted — v3.2 §6.1.8 ticks
  `CKM_RSA_PKCS_OAEP` for Wrap&Unwrap without restricting `hashAlg`.
  **Compatibility: this is a breaking fix, deliberately with no
  transitional flag and no legacy opt-in.** Any blob wrapped by an earlier
  build under a *non*-SHA-1 `hashAlg` was in fact wrapped under SHA-1, and
  this build will not unwrap it under the `hashAlg` it was nominally
  created with — such blobs must be re-wrapped. (They can still be
  recovered by this build by asking for `CKM_SHA_1`/`CKG_MGF1_SHA1`
  explicitly, which is what they actually are.) Blobs wrapped under
  SHA-1 are unaffected. The old behaviour was not interoperable with any
  conforming PKCS#11 module in either direction, so preserving it behind a
  flag would only have kept a silent wrong answer permanently reachable.
  New evidence, replacing the orphaned Node-generated file: real NIST ACVP
  `KTS-IFC-Sp800-56Br2` key-transport vectors (pinned at ACVP-Server commit
  `975de31`, `source_sha256` recorded, 20 cases across OAEP-SHA-512 and
  OAEP-SHA-1, each independently re-verified before adoption), driven
  through `C_WrapKey`/`C_UnwrapKey` — not `C_Encrypt`/`C_Decrypt`, which
  were always correct — plus a negative case that wraps under SHA-512 and
  proves the resulting blob is *not* unwrappable under SHA-1. On the old
  code that negative case succeeds, which is the whole bug in one
  assertion.

- **C++ engine: `CKM_EDDSA` now reads `CK_EDDSA_PARAMS`, so Ed25519ph,
  Ed448ph and RFC 8032 context strings are reachable the standard way.**
  PKCS#11 v3.2 §6.3.14 Table 73 maps the presence, `phFlag` and context data
  of `CK_EDDSA_PARAMS` onto RFC 8032's five signature schemes. The structure
  was declared in this repo's own `pkcs11t.h` and read nowhere:
  `AsymSignInit`/`AsymVerifyInit`'s `CKM_EDDSA` case left `param` NULL, and a
  guard a hundred lines below then rejected any non-NULL `pParameter` with
  `CKR_MECHANISM_PARAM_INVALID`. Two consequences, both of them a conforming
  caller being refused rather than a wrong answer: requesting Ed25519ph the
  way the spec defines it (`CKM_EDDSA` + `phFlag=CK_TRUE`) failed outright —
  only the vendor-range `CKM_EDDSA_PH` worked — and Ed25519ctx and
  context-carrying Ed448 signatures could be neither produced nor verified at
  all. `parseEdDSAParams` (`src/lib/SoftHSM_sign.cpp`) now parses the
  structure for both sign and verify, and `OSSLEDDSA::resolveInstance`
  resolves key curve + `phFlag` + context into the OpenSSL instance name
  (`Ed25519` / `Ed25519ctx` / `Ed25519ph` / `Ed448` / `Ed448ph`) and context
  string. The parameters are also carried through `signInit`→`signFinal`, so
  a `C_SignUpdate`/`C_SignFinal` sequence keeps its context instead of
  silently emitting a pure-mode signature. `CKM_EDDSA_PH` is deliberately
  left parameterless — everything it expresses is now reachable through the
  standard mechanism. Two readings of Table 73 are recorded in the code
  rather than left implicit: `phFlag=CK_FALSE` with an *empty* context on an
  Ed25519 key resolves to plain Ed25519, not Ed25519ctx (RFC 8032 §5.1: "For
  Ed25519ctx … The context input SHOULD NOT be empty", and OpenSSL 3.6
  refuses to sign that combination); and Ed448 with no parameter at all stays
  plain Ed448, as this engine already behaved. New evidence: 61 known-answer
  cases across nine vector sets, Tier 1 from NIST ACVP `EDDSA-SigGen-1.0`
  (pinned at `975de31`) for Ed25519/Ed25519ph/Ed448/Ed448ph, Tier 3 from
  RFC 8032 §7.1-§7.5 — including Ed25519ctx, for which ACVP's sample set
  publishes no case at all. Both vector files were re-sourced: the Ed448 one
  previously declared "Generated via Node.js crypto (OpenSSL backend)", and
  neither was loaded by any harness. Sign and verify are both exercised, plus
  a negative set proving a context is genuinely bound into the signature (a
  different context and no-parameters-at-all must both fail to verify) and
  that `CKM_EDDSA` + `phFlag` produces byte-identical output to
  `CKM_EDDSA_PH` and to RFC 8032 §7.3.

- **Cross-engine differential harness: `CKA_VALUE` sensitivity is now
  asserted on asymmetric private keys, and a defect entry that overstated a
  divergence is corrected.** The only prior probe of the §4.9 note-7 rule
  ("cannot be revealed if `CKA_SENSITIVE` is true or `CKA_EXTRACTABLE` is
  false") used an AES secret key, even though the EC and Edwards private-key
  tables define `CKA_VALUE` as the private scalar — the single most
  sensitive byte string either engine holds. New scenario
  `security.private_key_value_sensitivity` covers a generated EC key, a
  generated Ed25519 key and a key recovered through `C_UnwrapKey`, under
  both legs of the rule. Result: both engines answer
  `CKR_ATTRIBUTE_SENSITIVE` with `CK_UNAVAILABLE_INFORMATION` in all six
  cases. Consequently `DEFECT-RUST-CKA_VALUE-ON-ASYMMETRIC-KEYS` has had its
  sensitivity sub-claim withdrawn: it read "on the unwrapped private key it
  is readable in the clear where C++ answers `CKR_ATTRIBUTE_SENSITIVE`",
  which framed an enforcement failure that does not exist. The divergence
  that sentence described comes entirely from the probing scenario's own
  template (`CKA_SENSITIVE=CK_FALSE`, `CKA_EXTRACTABLE` unset) meeting two
  different token-specific defaults — already adjudicated as
  `LEGAL-UNWRAPPED-KEY-EXTRACTABLE-DEFAULT`. The entry keeps its
  attribute-presence claim and its E5 deferral unchanged. No engine code
  changed for this item.

- **Rust engine: `C_Finalize` no longer wipes token state.** WS-11's Tier A
  conformance runner caught this with a standalone probe: one slot present
  before `C_Finalize`, zero slots after `C_Finalize` + a re-`C_Initialize`
  with no intervening `C_InitToken` call. Neither §5.4.1 (`C_Initialize`)
  nor §5.4.2 (`C_Finalize`) says anything about token contents — those
  functions govern the library session, and a token is meant to behave
  like persistent storage (a smart card that stays inserted across a
  driver unload/reload); the C++ engine, run through the identical
  sequence, already retains the token correctly. Fixed by removing the
  blanket `TOKEN_STORE.clear()` from `C_Finalize` and replacing it with the
  narrower, already-correct per-slot behavior `C_CloseAllSessions` uses:
  `reset_login_state_if_no_sessions` resets only session-scoped login
  state, leaving each `TokenState`'s persistent identity (label, PINs)
  untouched. All other `C_Finalize` cleanup (zeroizing `OBJECTS`, clearing
  every operation-state map, clearing `SESSIONS`) is unchanged. Verified
  with two independent standalone probes (token persistence; per-slot
  login-state reset) plus the full native (`cargo test`) and WASM ACVP
  suites. Several existing native tests turned out to rely on the old
  wipe as their de facto isolation mechanism between runs (their own
  `reset_engine()` helpers were just `C_Finalize` + `C_Initialize`); fixed
  centrally by having the existing `#[cfg(test)]` `native::test_lock`
  (already acquired by ~100+ tests to serialize access to the engine's
  genuinely global — not `thread_local!` — `Mutex`-backed state) perform a
  full state reset on every acquisition, plus adding the lock to the two
  tests that had no prior serialization at all. The same de facto reliance
  turned up in a second, separate location after this landed: `kmip/`'s own
  test fixtures share slot 0 across two different PIN literal conventions
  (`certify.rs`/`create.rs`/`register_import_export.rs` use `"so-pin"`/
  `"user-pin"`; the other engine-touching test modules use `"so"`/`"user"`),
  and used to get a de facto clean slate between them the same way — once
  removed, whichever convention initialized slot 0 first made every test
  using the other one fail `CKR_PIN_INCORRECT` (correctly, per §5.5.7:
  reinitializing an already-initialized token requires the *existing* SO
  PIN — a separate, earlier fix, not new). Deterministic per test-binary
  scheduling, not a true data race, which is why it surfaced as ~31
  failures under the default parallel `cargo test` and 0 under
  `--test-threads=1`. Fixed the same way: `rust`'s
  `reset_all_engine_state_for_test` is now also `pub`, gated by a new
  opt-in `test-support` feature (`cfg(any(test, feature = "test-support"))`
  — `cfg(test)` alone cannot cross a crate boundary) so kmip's own
  `helpers::engine_lock()` can call it on every acquisition, mirroring
  `native::test_lock::acquire()` exactly. `test-support` is a dev-
  dependency-only feature enable in `kmip/Cargo.toml` — never reaches the
  production `[dependencies]` entry or the shipped `pqctoday-kmip` binary.
  Verified with two consecutive full `cargo test` runs in `kmip/` (688
  passed / 0 failed each) plus a full `local-gate.sh` core-gate rerun.

- **C++ engine: closed real evidence-integrity gaps in the ACVP/WASM test
  harness (WS-0, WS-3.2/3.3/5.4).** Several checks that looked green were
  either not running the vectors they claimed to, or would have failed
  silently instead of loudly:
  - `getMechanismSet` returned an empty `Set` on `C_GetMechanismList`
    failure, indistinguishable from a healthy engine that legitimately
    advertises nothing — every caller's `mechs.size > 0 && !mechs.has(...)`
    skip-guard read a broken engine as "advertises nothing, skip" instead
    of failing loudly. Now throws immediately with the real `CKR_*` code.
  - `tests/parity-wasm.mjs` (the cross-engine C++/Rust parity check) had
    never actually run — it looked for WASM bundle paths that don't exist
    (path drift), always hit its `existsSync` guard and exited 0 SKIPPED.
    Repaired to reuse the proven `loadEngine()`; its first-ever real run
    surfaced and fixed a genuine test bug (a malformed Rust ML-KEM keygen
    template) and confirmed cross-engine ML-KEM/ML-DSA parity for real.
  - `smoke-wasm.mjs` had declared an ML-DSA-65 keygen→sign→verify check in
    its header since it was written, but the test body never implemented
    it. Now implemented for real.
  - New provenance-enforcement gate (`scripts/check_acvp_provenance.py`,
    wired into `local-gate.sh`) verifies every `tests/acvp/*.json` file
    carries a real `_provenance`/`_provenance_tier3` block whose
    `source_sha256` matches a live re-fetch of `source_url` — closing 9
    files (AES-CTR/GCM/KW, ECDSA P-256/384/521, KMAC, PBKDF2, RSA-PSS)
    that were self-generated or fabricated with real NIST ACVP material;
    29/29 vector files now pass. One P-521 ECDSA vector is real but
    deliberately left unwired (`importECPublicKey`'s DER length encoding
    can't yet represent its 133-byte point) — documented, not papered
    over.
  - SLH-DSA SigVer/SigGen now iterates all 12 `slhdsa_ctx_test.json`
    parameter sets instead of 1; SHA3-256/512 now check real ACVP cases
    instead of a single hand-typed constant; ML-DSA context-mode SigVer
    (FIPS 204 tr1) is wired in via a new `verifyBytesMLDSAContext()`
    helper. C++ ACVP harness total: 150 → 180 PASS, 0 FAIL, 0 SKIP.
  - Removed ~69 dead DES/DES3 references (functions, KAT blobs, mechanism
    case-labels) from the legacy CppUnit suite — DES was never in this
    fork's retained-algorithm set.

  Known gaps surfaced, not fixed here: Rust has no PBKDF2-SHA224 PRF arm;
  running the ACVP harness against Rust for the first time also surfaced
  15 pre-existing failures (all 5 EdDSA variants, both RSA-OAEP unwrap
  KATs) — real defects for the Rust WS-2 gap-remediation pass, not this
  branch's scope. KMAC has real Tier-1 evidence but no harness helper yet.
  SHA3-384 still has no ACVP vector file at all.

- **BREAKING (Rust engine): `CKM_HKDF_DERIVE` no longer silently
  substitutes SHA-256 for an unrecognized PRF.** Unlike a missing-mechanism
  gap, which fails loudly with a `CKR_*` error, this one didn't: a caller
  requesting HKDF with any PRF other than SHA-384/512/SHA3-256/512 (found
  by real ACVP KAT, not inspection alone) silently got SHA-256 HKDF output
  instead — same shape of bug as the C++ engine's OAEP hash substitution
  fixed earlier this release. Now rejects an unrecognized PRF with the
  correct `CKR_*` error instead of guessing.
- **Rust engine: SP800-108 Counter/Feedback KDF was missing SHA-1,
  SHA-224, SHA3-224, and SHA-512-224/256 as PRF options** — a coverage
  gap that failed safely (`CKR_MECHANISM_PARAM_INVALID`) rather than
  silently, but was invisible without real ACVP vectors exercising those
  PRFs. All five now supported, verified against real ACVP KATs.

- **CACP: `Activate`/`Revoke`/`Destroy`/`Get`/`Locate` and the other
  `Scope::Lifecycle` ops were refused under every named modular policy.**
  Found via the hub's CACP playground: `Create` succeeds under the
  `Classical` preset, then `Activate` is refused with `"No active module
  covers op Activate; denying by default (uncovered-ops=deny)"`. Root
  cause: none of the ~15 shipped presets declare `metadata.scopes:
  [lifecycle]` — every one covers `signing`/`encryption`/
  `key-establishment`/`global` only, since a crypto-agility policy has
  never had anything to say about ops with no algorithm dimension. Under
  the engine's default `uncovered-ops: Deny`, an op with no owning module
  is refused outright, so basic key housekeeping was unreachable the
  moment any named preset (not just `Classical`) was active — not a
  deliberate policy choice, just no preset author having written the
  necessarily-empty `lifecycle` module. Fixed structurally in
  `Engine::evaluate_modular`: the whole `Lifecycle` scope is now exempt
  from the uncovered-ops default, rather than requiring every current and
  future preset to remember an empty scope declaration. Considered
  leaving the attribute-write ops (`AddAttribute`/`ModifyAttribute`/
  `SetAttribute`/etc.) gated as a hedge against post-creation tampering
  with a `require_custom_attribute`-tagged key, but the one attribute
  that would actually matter for crypto-agility — `CryptographicAlgorithm`
  — is already protocol-level read-only
  (`ops::attribute_mutate::attribute_is_read_only`), independent of
  policy, so gating these ops here would not have protected anything
  real. Two new engine tests pin the exemption's exact boundary (all 13
  lifecycle ops allow through an otherwise-uncovered policy; a genuinely
  uncovered op from any other scope still denies). `kmip/` full suite:
  762 passed / 0 failed.

## [0.26.1] — 2026-08-27

**Patch release: fixes a real SEGFAULT that `v0.26.0`'s own tagged commit
carries.** `v0.26.0` was tagged and merged before this defect was found —
anyone building from that tag gets a crashing `p11_v32_compliance` test.
No feature changes; this release exists solely to carry the fix.

### Fixed

- **`p11_v32_compliance` SEGFAULT in `test_bip32_wallets`, real and
  deterministic, not an environment flake.** `HDWalletDerivation::hmacSha512`
  passed `(size_t*)&macLen` to `EVP_MAC_final()`, but `macLen` was declared
  `unsigned int` (4 bytes) while OpenSSL's real signature writes through a
  `size_t*` (8 bytes on any LP64 target) — a genuine stack buffer overflow
  that stomped the adjacent `EVP_MAC*` local, corrupting it before
  `EVP_MAC_free()` dereferenced it. Reproduced 3/3 under CI's exact config
  (`CMAKE_BUILD_TYPE=Debug`, OpenSSL 3.6.3) and 0/3 under the Release +
  OpenSSL 3.5.6 config `local-gate.sh --cpp` had validated `v0.26.0` with —
  which is why that release's own "100% passing" C++ ctest figure and
  GitHub's red CI were both true statements about the same commit. Fixed by
  declaring `macLen` as `size_t` and dropping the cast; verified 5/5 clean
  on the previously-crashing test and 8/8 on the full C++ ctest suite, both
  in CI's exact config, on both arm64 and real amd64 (QEMU). Introduced in
  `cc559f3` (the BIP32/SLIP-0010 feature), unrelated to `v0.26.0`'s remoting
  work — the only occurrence of this cast pattern anywhere in the repo.
- A single post-fix CI run additionally showed `[BIP32] Child_Derive: FAIL
  (RV=6)` — investigated rather than dismissed: this exact code path had
  never once executed on CI before (dead/untested until 2026-08-23, then
  blocked by the SEGFAULT above ever since), so this may have been its
  first real execution anywhere. A true SLIP-10 rejection here is
  statistically near-impossible (~2⁻¹²⁸); ruled out as a deterministic bug
  via 15/15 clean reproductions across arm64 and real amd64 (QEMU) in CI's
  exact build config, then confirmed as a one-off by a clean CI re-run.
  Tracked as a known flake, not fixed further — no reproducible cause
  found.

## [0.26.0] — 2026-08-26

**A new `Pkcs11V32` gRPC+REST service mirrors PKCS#11 v3.2 1:1 — 99 of 104
`pkcs11f.h` functions live as RPCs, plus 2 vendor RPCs for Split Key —
alongside the existing legacy 9-verb remoting service, which is unchanged.**

### Added

- **`Pkcs11V32` gRPC + REST service** (`remoting/`): unlike the legacy
  `Pkcs11Remote` service (9 hand-picked verbs, `ck_rv` mapped through a
  translation layer), this mirrors the C ABI directly — one unary RPC per
  `C_*` function, server-held FSM state, raw `CKM`/`CKA`/`CKR` codepoints on
  the wire, `ck_rv` as a response FIELD (never a transport error). 99 of 104
  `pkcs11f.h` functions are live; the remaining 5
  (`C_Initialize`/`C_Finalize`/`C_GetFunctionList`/`C_GetInterface`/
  `C_GetInterfaceList`) are genuinely N/A over a network and documented as
  such, not silently dropped. The legacy service is untouched and still
  frozen byte-for-byte — every commit that touched the new service also ran
  its own parity tests against the old one.
- **`SplitKey`/`JoinKey` vendor RPCs** — explicitly labeled as a vendor
  extension outside `pkcs11f.h` (there is no `CKM_PQCTODAY_SPLIT_KEY` `C_*`
  dispatch arm in the engine to mirror), wrapping the same
  `native::split`/`native::join` calls that back KMIP 3.0's Create/Join
  Split Key. `method`/`polynomial` use the KMIP 3.0 §11.54/§11.55
  enumeration codepoints verbatim, so a caller driving both surfaces sees
  one wire vocabulary.
- **A coverage ledger with a real ratchet**, not a static table:
  `remoting/coverage_ledger.json` maps every category in the C++ engine's
  own compliance report to a disposition (RPC / N/A-local) and the exact
  test(s) that prove it, cross-checked by `remoting/scripts/
  check_coverage_ledger.py` against the real proto service and the real
  test files — a case_id naming a function that doesn't exist, or an RPC
  with zero ledger mention, fails the gate. Regenerates
  `remoting/REMOTE_P11_V32_COVERAGE.md` deterministically.
- **A live-binary gRPC smoke-test tool** (`remoting/grpc/examples/
  smoke_client.rs`): pins the real server's TLS certificate as a trusted CA
  root (genuine certificate verification, not a bypass) and drives a real
  `OpenSession → GenerateKeyPair → Sign → Verify → CloseSession` sequence
  against the actual compiled binary — the "run the app, not the test
  suite" check the service never had before.

### Verification

- Real findings caught and fixed during development, not shipped: XOR
  secret-sharing reconstruction has no per-share-count check at join time
  (only enforced at split time, KMIP 3.0 §13.1) — the negative test for it
  had to use a different method; FIPS 205's SLH-DSA "s"/"f" parameter-set
  suffix governs signing SPEED specifically (not keygen cost as first
  assumed), which turned an intended-to-be-fast test case into a measured
  227-second one before the fix; the engine's own compliance evidence
  showed the "ChaCha20" test categories actually exercise the
  Poly1305-AEAD variant, not the plain stream cipher the initial plan
  assumed.
- Whole remoting workspace: **82 passed, 0 failed** (2 posture + 7
  legacy-parity + 27 three-transport parity cases, 1 `#[ignore]`d (XMSS/HSS
  sign/verify — ~326s at this engine's smallest parameter set, run
  on-demand, not in the routine gate) + 46 core unit tests), stable across
  repeated runs.
- Full release gate (`bash scripts/local-gate.sh --all`) green end to end:
  kmip 894 passed, rust engine 417 passed, OASIS KMIP 3.0 replay 97 PASS /
  0 FAIL / 5 SKIP_DEPRECATED, cross-engine PKCS#11 differential harness 49
  scenarios / 3945 observations / 0 uncovered divergences, C++ ctest suite
  (incl. the v3.2 compliance harness, 779 pass / 0 fail / 36 documented
  skip) 100% passing, 20-suite ACVP wasm harness 133 pass / 0 fail / 1
  skip, XMSS/XMSS^MT vs release wasm 18 passed, §3.3.3 hybrid TLS groups
  vs real OpenSSL 3.6 passing, JavaJCE provider suite 208 passed, and
  JavaJCE-remote gRPC provider suite (against a live `pqc-grpc`) 14
  passed.

### Fixed

- **README.md's checked-in compliance figures had drifted well behind the
  actual reports** they cite — the C++ compliance validator's own report
  now reads 779 pass / 0 fail / 36 documented skip, not the 193 / 0 / 1
  README still quoted (which also mis-described the single skip as
  "legacy RIPEMD-160" — that mechanism now passes outright); the Rust
  engine's conformance evidence now reads 976 passed / 0 failed across 51
  sections, not the 257/257 across 40 sections figure previously
  published. Neither drift was introduced by this release; both predate
  it. Reconciled here per this repo's own `RELEASING.md` checklist, which
  exists specifically so a reviewer greps the release diff and finds one
  figure per suite, not three disagreeing ones.

## [0.25.0] — 2026-08-25

### Fixed

- **`scripts/local-gate.sh --cpp`** never actually ran any tests on a
  fresh checkout — `CMakeLists.txt` defaults `BUILD_TESTS` to `OFF` and
  the step's own `cmake` invocation never turned it on; it only ever
  worked because a stale, undocumented `build/` directory from long ago
  happened to have it cached. Found running the real `--all` gate for
  this release, not hypothesized. Separately, `src/vendor/pkcs11-provider`'s
  ML-KEM CMS-decrypt code needs real OpenSSL RFC 9629 KEMRecipientInfo
  support (`OSSL_PKEY_PARAM_CMS_RI_TYPE`/`CMS_RECIPINFO_KEM`), which
  landed in OpenSSL 3.6 — this environment's system OpenSSL is 3.5.6,
  which doesn't declare either symbol at all. Both fixed: `-DBUILD_TESTS=ON`
  added explicitly, and the step now points at an OpenSSL >= 3.6 build
  via the same `OPENSSL_ROOT_DIR`/`OPENSSL_LIB_DIR` env-var pattern
  `--tls-interop` already established. Neither issue is related to any
  work in this release — both are pre-existing gaps in opt-in
  infrastructure this release's own changes never touched.

### Removed

- **`JavaJCE/`** — a placeholder module that never worked, removed while
  starting a real Java JCA/JCE provider (see
  `docs/implementation-plan-jdk27-jca-provider-2026-08-24.md`) to bridge
  JDK 27's `javax.crypto`/`java.security` APIs to this engine's PKCS#11
  v3.2 surface. Audit (2026-08-24) found: `MLDSASignatureSpi.engineSign()`
  returned a hardcoded 2-byte array instead of a real ML-DSA-65 signature
  (3309 bytes); `engineInitVerify()`/`engineVerify()` both threw
  `UnsupportedOperationException`; `MLKEMKeyAgreementSpi.engineGenerateSecret()`
  returned a hardcoded fake secret and `engineDoPhase()` returned the
  input key unchanged (no encapsulation ran); `SoftHSMJCEProvider`
  registered several services (`ClassicalSignatureSpi`,
  `ClassicalCipherSpi`, `ClassicalKeyAgreementSpi`,
  `ClassicalMessageDigestSpi`) whose implementing classes did not exist
  as files; the design doc's claim of "we successfully patched the JVM
  core (SunPKCS11 JNI)" and its `playground-physics`/`Dockerfile.physics`
  container referenced infrastructure that did not exist anywhere in the
  repo; `MLKEMKeyAgreementSpi` also hardcoded the wrong `CKM_ML_KEM` value
  (`0x1058` instead of this repo's own `0x17`). None of it is carried
  forward — the replacement is FFM-based (`java.lang.foreign`, no
  JDK-internal APIs), generalizing the proven `P11Ffm.java` pattern
  already verified live in pqctoday-sandbox.

### Added

- **A real Java JCA/JCE provider** (`JavaJCE/`, `com.pqctoday.hsm.jce.SoftHSMv3Provider`)
  replacing the placeholder documented under Removed above — FFM-based
  (`java.lang.foreign`, no JDK-internal APIs), targeting JDK 24+ (JDK 27
  for TLS specifically, see below). Real, working coverage: `SecureRandom`
  (token DRBG), digests (SHA-2/SHA-3), signatures (ML-DSA-44/65/87,
  SLH-DSA — all 12 FIPS 205 parameter sets, Ed25519/Ed448, EC P-256/384/521,
  RSA PKCS#1 v1.5 and RSASSA-PSS), `KeyPairGenerator`/`KeyFactory` for every
  algorithm above plus ML-KEM-512/768/1024 (public-key import; private-key
  import is refused by FIPS 140-3 L3 policy — keys are generated on-token),
  `KEM` (ML-KEM, including under the bare `"ML-KEM"` name JDK 27's own JEP
  527 hybrid-TLS path requests), `Cipher` (RSA-OAEP, AES-GCM/CBC/CTR,
  AES-KeyWrap/KeyWrapPad), `KeyAgreement` (ECDH), `KeyGenerator`/`Mac`
  (AES, HMAC-SHA-2/SHA-3, KMAC128/256, AES-CMAC), `KDF` (HKDF-SHA256/384/512,
  JEP 478), `SecretKeyFactory` (PBKDF2, SP 800-108 counter/feedback),
  `KeyStore` (full read/write/delete, real PKIX trust-path validation
  against it), and `AuthProvider` (real `login()`/`logout()`). Every
  generated/derived key is opaque (`getEncoded()` returns `null`) except a
  small, disclosed set of deliberate exceptions where the whole point of
  the primitive is to leave the token (ML-KEM's decapsulated secret,
  ECDH's derived secret); `Destroyable` is implemented on every key type
  with real `C_DestroyObject` behind it, not just a Java-side flag. A full
  pre-operational self-test battery (real published KATs, a DRBG check,
  and pairwise-consistency checks per asymmetric family) runs before any
  service is exposed and fails closed. See `JavaJCE/README.md` for the
  full algorithm table and known limitations, and
  `docs/jdk27-jca-provider-security-posture.md` for the section-by-section
  FIPS 140-3 area mapping. Deliberately excluded by FIPS 140-3 L3 policy
  (never registered, not merely discouraged): SHA-1/MD5/RIPEMD-160/
  Keccak-256, raw/PKCS#1-v1.5-as-Cipher, ChaCha20, AES-ECB, X25519/X448,
  BIP32, standalone CONCATENATE/SHAKE-256-KDF, and stateful HSS/XMSS/
  XMSS-MT (deferred pending their own state-management design, not an
  oversight).
- **gRPC and REST PKCS#11 remoting** (new `remoting/` standalone workspace:
  `proto`/`core`/`grpc`/`rest`/`acceptance`) — two new network-facing access
  paths to the engine (`pqc-grpc-pkcs11`, `pqc-rest-pkcs11`), alongside the
  existing in-process and KMIP paths. 8 verbs: OpenSession, CloseSession,
  GenerateKeyPair, Sign, Verify, Encapsulate, Decapsulate,
  GetSelfSignedCertificate (added 2026-08-25 — see below). Both services
  share the KMIP listener's quantum-safe TLS posture through a new
  `pqctoday-tls` crate — `SecP384r1MLKEM1024` (locally composed, since
  rustls 0.23 lacks it natively) extracted verbatim out of `pqctoday-kmip`
  rather than reimplemented, so the two listeners can never drift on wire
  format. `--tls-interop` against real OpenSSL 3.6.3 confirms the group:
  handshake using the composed group, refusal of a classical-only client,
  negotiation of all three KMIP 3.0 §3.3.3-mandated hybrid groups. A
  derived v3.2 acceptance suite (`remoting/acceptance`) proves exact
  `CKR_*` parity across in-process/gRPC/REST for 5 cases — not a port of
  the full 492-assert conformance suite (that stays a property of the
  engine/C-ABI), described accordingly as "v3.2-derived acceptance
  coverage of the exposed verb subset" everywhere it's documented,
  including the new `docs/PKCS11_REMOTING.md` coverage table.
- `bench-harness transport` subcommand — benchmarks the new gRPC
  (persistent-channel and per-request-channel variants) and REST arms
  against the same algorithm matrix as the existing KMIP arm, sharing its
  twin-container interleaved A/B comparison mechanism (`--compare-tls`,
  real min/max spread across repeats, `interleaved:true` per row).
- **`GetSelfSignedCertificate`, an 8th remoting verb** (`remoting/core/src/cert.rs`) —
  a real, self-signed X.509 certificate for a signature-capable keypair
  already on the token (Ed25519, ML-DSA-44/65/87), reading the genuine
  `SubjectPublicKeyInfo` via `CKA_PUBLIC_KEY_INFO` and signing through the
  already-proven `Sign` path. Closes a real gap found live while building
  the gRPC Java client (`JavaJCE-remote/`, below): none of the original 7
  verbs return a public key's bytes at all, so a remote-generated key had
  no way to leave the server as usable material. ML-KEM keys are rejected
  with `CKR_ARGUMENTS_BAD` (a KEM key cannot sign its own certificate).
  Two new `three_way_parity.rs` cases re-verify the embedded signature
  across all three transports, not just DER-parse it.
- **`JavaJCE-remote/`** — a second, separate Java provider module
  (`com.pqctoday.hsm.jce.remote.SoftHSMv3RemoteProvider`, JCA name
  `SoftHSMv3-Remote`) bridging `javax.crypto`/`java.security` to the
  engine over the gRPC remoting surface above, rather than the local FFM
  path `JavaJCE/` uses — a separate artifact by design, so the core
  provider keeps zero network dependencies. Covers the remote surface's
  narrower algorithm set (Ed25519, ML-DSA-44/65/87, ML-KEM-512/768/1024;
  no SLH-DSA/EC/RSA/symmetric — a real proto contract limit, not an
  omission) plus certificate export via the new verb above. mTLS is
  mandatory at construction (fail-closed, no plaintext fallback), reusing
  the same `/admin-certs` material every other admin-facing client in
  this repo already uses. Verified with a 14-case JUnit suite against the
  real running `pqc-grpc` container (not a mock): per-algorithm
  sign/verify/tamper-rejection, per-algorithm certificate round trip
  validated with real `PKIXParameters`/`CertPathValidator`, per-algorithm
  KEM round trip, and real-error-code assertions (`CKR_PIN_INCORRECT`,
  the mTLS fail-closed path). `scripts/local-gate.sh` gained a matching
  opt-in `--javajce-remote` step (network-dependent, separate from the
  local-only `--javajce` step).
- **`CKM_HKDF_DERIVE` now supports `CKF_HKDF_SALT_KEY`** (salt supplied
  as a key handle rather than raw data) — previously rejected outright
  with `CKR_MECHANISM_PARAM_INVALID`. Needed so a caller can chain a
  previous derived (opaque/non-extractable) secret back in as the next
  HKDF-Extract's salt without exporting it — the exact shape JDK 27's
  JEP 527 hybrid TLS 1.3 key schedule requires, and the gap the
  `JavaJCE` provider's own live TLS handshake spike found directly.
  Proven correct by equivalence (salt as `CKF_HKDF_SALT_DATA` vs the
  identical bytes as `CKF_HKDF_SALT_KEY` → byte-identical output),
  including through a private/sensitive salt key (exercises the
  existing decrypt-on-read path). New C++ unit test coverage
  (`DeriveTests::testHkdfDerive`) — `CKM_HKDF_DERIVE` had no prior
  native test coverage at all. The Rust engine (`softhsmrustv3`)
  already implemented this correctly; no cross-engine divergence.
- **`JavaJCE` completes real, live TLS 1.3 handshakes through this
  provider**, both FIPS-profile hybrid groups (`SecP256r1MLKEM768`,
  `SecP384r1MLKEM1024`), proven against a live `pqc-rest` endpoint with
  token-side (`P11Debug`) proof — not just key agreement in isolation.
  New opt-in flag `-Dsofthsmv3.jce.callerGcmIv=true` (default off,
  non-FIPS): JDK 27's TLS 1.3 record cipher must supply its own RFC
  8446 deterministic per-record nonce, which this provider's GCM
  `Cipher` refuses by default under SP 800-38D §8.2 policy — confirmed
  from JDK's own `SSLCipher.java` that this is mandatory protocol
  structure, not caller laziness, before adding the flag.
  `CKM_HKDF_DERIVE`-derived keys can now be requested as `"AES"` and
  come back as a genuine, usable `CKK_AES` object (re-imported from the
  engine's own always-`CKK_GENERIC_SECRET` HKDF output) rather than
  failing the record cipher with `CKR_KEY_TYPE_INCONSISTENT` — needed
  because JDK 27's key schedule genuinely requests `"AES"` for the
  traffic key. New benchmark spike
  (`JavaJCE/spikes/W6TlsHandshakeBenchmark.java`, N=50 real handshakes
  per arm): token-backed adds a 1.48x mean-latency ratio over stock
  JDK (6.2ms vs 4.2ms mean) — in line with this module's own
  documented FFM-overhead expectation.
- **`JavaJCE`'s native (off-heap) memory now scrubs secret material
  before release, closing the one disclosed gap in the security
  posture doc's SSP-management area.** `P11Library` previously
  allocated every native buffer — mechanism parameters, key material,
  plaintext, the PIN — from one `Arena.ofShared()` that lived for the
  whole session, freed without zeroing only when the provider itself
  closed; real secrets could sit mapped and readable for as long as
  the session stayed open. Every operation now opens its own
  short-lived confined arena, and every buffer carrying real byte
  content — including decrypted plaintext, the PIN, and any raw key
  bytes passing through an import template — is explicitly zero-filled
  before that arena closes. Purely an internal refactor: behaviorally
  invisible, no test needed to change, no measurable performance
  regression (1.47x vs the prior 1.48x TLS-handshake latency ratio).
- **`JavaJCE`'s `RSASSA-PSS` now supports the full SHA-3 family**
  (`SHA3-224`/`256`/`384`/`512`), confirmed dispatched for real by the
  engine (mechanism table and actual `C_SignInit`/`C_VerifyInit`
  dispatch, not just capability flags) before extending it — not
  assumed from the existing SHA-2 support. Cross-verified against JDK's
  own `SunRsaSign`.

### Fixed

- **A JVM shutdown-hook race in `JavaJCE`'s own zeroization work
  (`1ed4965`) crashed the JVM outright** — one hook `Thread` per
  constructed `SoftHSMv3Provider`, all run concurrently by the JVM at
  exit, meant 100+ concurrent native `C_CloseSession` calls in this
  module's own test suite, corrupting engine-internal state
  (`SIGSEGV` in `std::_Rb_tree_increment` inside `libsofthsmv3.so`)
  despite each engine-side manager already holding its own mutex.
  Fixed with a single JVM-wide lock serializing every `close()` call —
  teardown-only, never a hot path, so free in practice. Found live
  while pursuing the TLS-handshake item above, not introduced by it.
- **`JavaJCE`'s `engineGetOutputSize` for AES-GCM/CBC/CTR returned a
  padded upper bound instead of the exact output size**, invisible to
  every byte[]-based caller in this module's existing 200+ tests but a
  hard failure (`"Cipher buffering error"`) against JDK 27's own
  `ByteBuffer`-based `Cipher.doFinal` bridging, which strictly checks
  the real written length against it. Now returns the exact size for
  GCM/CBC/CTR; only CBC+PKCS5 decrypt keeps a safe upper bound (the
  true unpadded length isn't knowable before decrypting).
- **Engine: `C_EncryptInit`/`C_DecryptInit` rejected every SHA-3 OAEP
  combination with `CKR_ARGUMENTS_BAD`** — found while building the
  `JavaJCE` provider's RSA-OAEP support and fixed at the root (not
  worked around) per explicit instruction. Root cause:
  `SoftHSM_keygen.cpp`'s `MechParamCheckRSAPKCSOAEP` hardcoded a
  `validCombo` allow-list covering only `{SHA-1, SHA224, SHA256, SHA384,
  SHA512}`. Verified against the real OASIS PKCS#11 v3.2 Standard PDF
  (§6.1.8) that `CK_RSA_PKCS_OAEP_PARAMS.hashAlg` has no spec-mandated
  hash-family restriction and `CKG_MGF1_SHA3_224/256/384/512` sit in the
  same normative MGF table as the SHA-2 variants — a genuine engine
  completeness gap, not a spec restriction. Fixed across four sites in
  three files (`AsymmetricAlgorithm.h`'s `AsymMech::Type` enum,
  `OSSLRSA.cpp`'s encrypt/decrypt padding-check and MD-selection logic,
  `SoftHSM_cipher.cpp`'s mechanism-to-`AsymMech` mapping,
  `SoftHSM_keygen.cpp`'s `validCombo` check), reusing the same
  `EVP_sha3_*()` pattern already proven elsewhere in this engine
  (ECDSA, HMAC). Note: SHA-3 OAEP cannot be cross-verified against the
  JDK at all — `SunJCE`'s OAEP transformation-string parser doesn't
  recognize a `SHA3-*` digest name and throws `NoSuchPaddingException`
  unconditionally — so `JavaJCE`'s SHA-3 OAEP coverage is a self-round-trip
  test plus a Bouncy Castle cross-check, not a JDK cross-verify.

- **`bench-harness`'s keygen templates for Ed25519/X25519/RSA-with-
  parameter-set had gone stale against two already-shipped engine
  correctness fixes** — `da449bc` (2026-08-13, `CKA_EC_PARAMS` now
  required for Edwards/Montgomery keygen) and `e8b4129` (2026-08-14,
  native `CK_ULONG` width now strictly enforced instead of a hardcoded
  4-byte value). The harness was still building the old template shape,
  so its own default 26-algorithm matrix run had quietly stopped working
  independent of anything above. Fixed; full matrix runs clean again.

- **`id-MLDSA65-ECDSA-P384-SHA512` composite-signature profile (.46)** —
  the last gap against the full draft §6 profile set, at vendor codepoint
  `0x8000006d`. Cross-verified against the shared external KAT vector
  fixture, same mechanism that caught the 2026-08-17 traditional-hash bug
  in the two other ECDSA profiles.

### Changed

- **`Register`/`Import` now reject non-canonical certificate DER at accept
  time.** Previously a certificate with a non-canonical top-level INTEGER
  (e.g. a serial number with a redundant leading byte) could be
  successfully registered/imported, then refused — loudly, with no
  warning at accept time — the moment it was designated a CA or touched by
  Re-certify. Both operations now check the same strict parser up front,
  so a bad certificate is caught at the point an operator can still act
  on it.

### Fixed

- Corrected a stale test comment claiming composite profiles `.40` and
  `.46` were unimplemented and `.49` had an "upstream-inconsistent"
  vector — `.40` was already implemented, `.49`'s hash bug was already
  fixed (2026-08-17), and `.46` is now implemented (see Added above).
- **Compliance-testing evidence audit (2026-08-23).** Several published
  numbers had drifted from the code they describe: this changelog's 0.23.0
  entry cited a "52-entry exception list" for the PKCS#11 differential
  harness — it is 38 today (14 closed by subsequent harness-defect fixes).
  `tests/differential/README.md` cited 48 scenarios; `scenarios.inc` has
  49. `kmip/src/kmip30/ops.rs`'s `Operation` enum carried a comment saying
  it covers "64 published Operation values" — it covers all 66
  (Encapsulate/Decapsulate, added for the PQC KEM operations, sit outside
  the 0x01–0x40 range the comment described). `cpp_compliance_report.*`
  and `rust/RUST_P11_V32_CONFORMANCE_REPORT.md` were stale by one and two
  remediation waves respectively, with three mutually-inconsistent C++
  pass counts published across README/CHANGELOG/the report itself; both
  are regenerated at HEAD as part of this pass (see this repo's
  compliance-testing remediation plan, 2026-08-23, for the full account
  and the follow-on coverage-closure work). Four orphaned evidence files
  with no producer or consumer (`kat_dump.txt`,
  `softhsmv3_compatibility_report.md`, `test_results/compliance_proof.*`)
  are removed; history retains them.

---

## [0.24.0] — 2026-08-18

**All six §10.4-recommended composite signature profiles, and two conformance
failures closed.**

### Added

- **Four composite-signature profiles**, bringing the KMIP engine to seven and
  to parity with the hub: `id-MLDSA44-Ed25519-SHA512` (.39),
  `id-MLDSA44-ECDSA-P256-SHA256` (.40), `id-MLDSA65-RSA3072-PSS-SHA512` (.41)
  and `id-MLDSA65-Ed25519-SHA512` (.48), at vendor codepoints
  `0x80000069`–`0x8000006c` (KMIP 3.0 §11.12). Together with the existing .45
  and .49 this covers every profile
  `draft-ietf-lamps-pq-composite-sigs` §10.4 recommends.
- **Ed25519 as a composite classical half** — a genuinely new signing path;
  previously only ECDSA and RSA were supported.
- **RSA size enforcement.** §6 fixes "RSA size" per profile and §3.3 step 2
  makes a component key "not of the correct type or length" an invalid
  signature, so a certificate claiming .41 while carrying a 2048-bit modulus is
  now rejected rather than accepted.

### Changed

- **`CompositeSigProfile` states its classical family explicitly.**
  `classical_ec_field_width: Option<usize>` had doubled as the discriminator,
  with `None` meaning RSA. That held only while RSA was the sole non-EC family:
  Ed25519 is also non-EC, so .39/.48 would have been routed into the RSA keygen
  path and generated an RSA key. The same arm hard-coded 2048 bits, which .41
  fixes at 3072. Replaced by a `CompositeClassical` enum; `match` exhaustiveness
  now makes the compiler reject a new family a consumer has not handled, which
  is how the remaining wiring sites were found.

### Fixed

- **`Create Split Key` had been failing for every key** with
  "mechanism not supported by the engine", while `Query` continued to advertise
  the operation as supported. Enforcement of `CKA_ALLOWED_MECHANISMS` was added
  to the split path on 2026-08-13, but the whitelist builder was never taught
  about the split mechanism. Advertising an operation that can never succeed is
  a conformance failure against both specs, not merely a bug.

  PKCS#11 v3.2 defines `CKA_ALLOWED_MECHANISMS` as "a list of mechanisms allowed
  to be used with this key", so the compliant fix is to make the list state what
  the key may actually do — not to stop enforcing it, which would be fail-open.
  KMIP 3.0 defines Create Split Key with no usage-mask precondition (there is no
  split bit in Cryptographic Usage Mask), so splittability follows key type.

  Note the gate only ever bit the keys it was meant to protect: the check
  returns OK when the attribute is absent, and raw-PKCS#11-created keys have no
  such attribute — so only KMIP-created keys were blocked, the inverse of the
  bypass it was written to close.

### Verification

- All seven profiles were issued through this engine and verified by the hub's
  **independent TypeScript implementation** — both halves, all seven valid.
  Every composite defect found in this work surfaced because two
  implementations disagreed, never because one tested itself.
- 686 library tests plus the full integration suite pass; the hub's
  `gate:cacp` is 175/175, up from 173/175.

---

## [0.23.0] — 2026-08-14

**PKCS#11 v3.2 conformance, adjudicated against the Standard rather than against
the other engine.** Both engines were audited against the v3.2 OASIS Standard
(03 June 2026) and its two normative references, which the repo did not have —
`docs/refs/` now vendors all three. That absence had been producing wrong
answers: conformance is defined by the **Profiles** document (§7 of the spec
contains no technical requirement at all), and the session/login/object-access
model lives in the **Usage Guide**.

Two conclusions reversed as a result. **The profiles this engine claims mandate
no mechanism** — Baseline, Extended, Authentication Token and Public
Certificates Token each say "Supports the following mechanisms: a. None
specified" — so the 47 mechanism differences between the engines are product
decisions, not defects. *Corrected 2026-08-14: an earlier wording claimed no
profile mandates any mechanism. That is wrong — Complete Provider (§5.2
condition 6) requires "Supports all mechanisms [PKCS11_Spec] Section 6", and
under that profile these divergences WOULD be defects. Neither engine claims
it, deliberately.* And **a token declares conformance by publishing a profile
object**, which the C++ engine did not, so it could not claim conformance to
anything.

### If you are upgrading, read these three

- **AES-CTR ciphertext from the native Rust library was wrong.** `CK_AES_CTR_PARAMS`
  was decoded assuming a 4-byte `CK_ULONG`; on 64-bit that placed the counter
  block four bytes early, so every AES-CTR ciphertext the native library ever
  produced is not decryptable by OpenSSL, the C++ engine, or any conformant
  implementation. Confirmed against **NIST SP 800-38A** vectors, not against the
  other engine. Data encrypted through that path is unrecoverable without the
  old code — no consumer in this repo is affected (KMIP calls the streaming API
  directly; wasm genuinely has a 4-byte `CK_ULONG`), but an external application
  loading the native library for `CKM_AES_CTR` is.
- **EdDSA `phFlag` was read as four bytes over a one-byte `CK_BBOOL`.** A caller
  setting `CK_FALSE` on an un-zeroed struct got Ed25519**ph** where it asked for
  pure Ed25519 — a silently wrong signature from a valid call. This one was
  never wasm-safe either.
- **Stored and wire formats changed to match the spec.** Post-quantum private
  keys are raw FIPS bytes rather than PKCS#8-wrapped; the ECDH-as-KEM ciphertext
  is the raw ephemeral public key (65 bytes for P-256, not 67); Edwards and
  Montgomery public points are bare little-endian rather than DER-wrapped; EC
  keys now carry `CKA_EC_PARAMS`. Old artefacts will not parse. Both engines
  still *accept* the old forms on read.

### Fixed — security

- **Token takeover.** Rust `C_InitToken` re-initialised an initialised token
  without verifying the existing SO PIN (§5.5.7 MUST), and destroyed nothing.
- **`CKA_WRAP_TEMPLATE`/`CKA_UNWRAP_TEMPLATE` did not exist in Rust.** A
  wrapping key an application believed was partitioned was not (§5.18.3 SHALL).
- **`CKA_WRAP_WITH_TRUSTED` and `CKA_COPYABLE` were not one-way**, so both locks
  could be cleared and the protection bypassed.
- **Stateful signature keys were rewindable.** LMS/XMSS state sat in a vendor
  attribute exempt from mutation policy; rewinding a one-time key permits
  forgery. Moved to the engine-private range; the snapshot format is bumped and
  **old-format keys are refused**, never silently reinterpreted.
- **C++ hash-based private keys were extractable** — §6.65.3/§6.66.4/§6.66.5
  MUST sensitive + non-extractable (+ non-copyable for HSS).
- **`CKA_ALLOWED_MECHANISMS` was parsed at the wrong element width**, so on
  64-bit every restricted key silently also permitted mechanism 0. The KMIP
  server packed it at the same wrong width — a key restricted to one mechanism
  **permitted a different one**, and its existing "enforcement" test was vacuous.
- **Logout invalidated nothing** in Rust, close-all-sessions did not log out,
  five functions had no read-only-session gate, and security officers could read
  private objects (Usage Guide §2.6.3).
- **The KMIP-facing native surface enforced no mechanism restrictions at all**
  on derive/agree/hybrid/split-key — the lock was on one of two doors.

### Fixed — silent wrong results

- Unrecognised or absent EC curves returned **a P-256 key with `CKR_OK`**; Ed448
  requests silently yielded Ed25519; XMSS parameter sets were read from the
  wrong place in **both** engines, in opposite directions; searches widened to
  match everything; `C_GetMechanismInfo` ignored `slotID`; the ChaCha20 block
  counter could not be set.

### Added

- **A cross-engine differential harness** (`tests/differential/`, run via
  `scripts/run-differential-harness.sh`): 49 scenarios, 3991 observations, and a
  52-entry exception list where every legal divergence carries a spec citation.
  It found the AES-CTR defect on its first real run.
- **Fork-tolerant semantics** are now explicit and advertised via
  `CKF_INTERFACE_FORK_SAFE`, with the RNG reseeded in the child — a hazard the
  Standard does not mention. The claim tracks configuration: `reset_on_fork`
  clears the flag.
- Profile object (`CKO_PROFILE` / `CKP_BASELINE_PROVIDER`) on the C++ engine.

### Verified

| Gate | Result |
|---|---|
| C++ v3.2 reference suite | 503 pass / 0 fail (from 349) |
| C++ unit suite | 8/8, 182 cases |
| Rust suite | 390 pass / 0 fail (from 346) |
| KMIP suite | 860 pass / 0 fail |
| OASIS main replay | 97 pass / 0 fail / 5 deprecated-skip |
| OASIS PQC corpus | 42 / 42 |
| Differential harness | 0 uncovered |

Every fix ships with a test demonstrated failing **before** it. Several existing
tests had encoded the defects and were corrected rather than accommodated.

### Known open

19 recorded harness defects remain a worklist. The harness drives the Cryptoki
surface only, so the native path KMIP uses is untested. The engines disagree on
`CKA_CHECK_VALUE` for unwrapped private keys and the spec does not cover the
case — it needs a human ruling. A shared typed reader that would make the
`CK_ULONG`-width class unrepresentable is recommended and unbuilt.

### Added — from the KMIP item-10 work merged into this release

- **KMIP 3.0 Baseline Server profile: all 13 conditions now met.** Item 10 names
  five server-to-client operations. `Notify` and `Put` were built earlier; the
  remaining three — `Discover Versions`, `Query` and `Set Endpoint Role`, issued
  *by the server* — are now implemented on the same §6.1.61 role-swapped
  channel, closing the last open Baseline condition.

  They were built under a rule worth stating, because this repo has already had
  to remediate a round of operations whose results were silently discarded:
  **each exists only because the server behaves differently depending on the
  answer.** A peer sharing no protocol version is sent nothing at all (and its
  notifications stay queued rather than being consumed by the refusal); a peer
  whose `Query` answer omits an operation is not sent that operation; and a
  session ends by handing the role back, so "the server is done" is an event
  rather than something inferred from a socket that went quiet.

  Silence is read as *unknown*, not *incapable* — a conformant §6.2-only client
  answers an unexpected request with the empty acknowledgement §6.2.2 defines,
  and withholding notifications it can plainly handle would invent a requirement
  the spec does not make. An explicit empty list means the opposite, and the two
  stay distinguishable through the decoder.

  Proven end to end against a real Python client over TLS, and each behaviour
  proven non-vacuous by disabling it and confirming exactly the matching tests
  fail — four sabotage runs, each recompiled first.

- **The OASIS corpus now carries machine-checked provenance.** Nothing recorded
  which OASIS download the 102 transcripts came from, so answering "is this
  corpus current?" meant fetching both revisions of the profiles package and
  diffing them by hand. `kmip/conformance/corpus_provenance.json` records the
  source zip, its SHA-256 and a digest per transcript;
  `verify_corpus_provenance.py` re-derives all of it and, when the zip is
  present, extracts it to assert byte-identity with what OASIS published. It
  runs on the local gate ahead of the replay step — if the corpus is not the
  corpus we think it is, the replay figure is measuring something else.

  It also prints a REVISIT line once the pinned revision's public review has
  closed, which is the seam that was missing: CSD02 was published in May 2026
  and the conformance report still described CSD01 in August, because nothing
  routed a new OASIS revision to the document carrying the claim.

- **`SecP384r1MLKEM1024` — KMIP Profiles v3.0 CSD02 §3.3.3 is now met in
  full.** The Quantum Safe Authentication Suite requires all three of
  `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`; the server
  offered two, so the clause was partial and the posture had to be described as
  *measured against* the suite rather than *conformant to* it.

  rustls 0.23 has no `0x11ed` — no `NamedGroup` variant, no `kx_group` entry,
  and the generic hybrid combinator behind the other two is private. No
  cryptography was missing though: both halves and the `hybrid_component()`
  seams are public API, so the group is composed in
  `kmip/src/server/secp384r1mlkem1024.rs` from primitives already in use.

  **Proven against OpenSSL 3.6, not against itself.** A locally-composed hybrid
  that only round-trips with itself proves nothing about the wire — reverse the
  combiner and both ends reverse it identically. `--tls-interop` on the local
  gate handshakes with OpenSSL 3.6.3, asserts the negotiated group by name (so
  falling back to the bare P-384 component cannot pass), requires application
  data to flow, and runs a negative control where a classical-only client must
  be refused.

### Changed

- KMIP conformance documentation now states the **CSD02** baseline it has
  tracked since 0.16.0. `kmip/docs/CONFORMANCE_REPORT.md` still described
  CSD01 + WD19 and stamped itself "current as of v0.13.0", and claimed the
  corpus replay was gated by `cargo test` — it is gated by the three Python
  scripts (`dispatcher_replay.py` → `assert_replay_report.py` →
  `check_report_fresh.py`). Adds explicit deviation sections for the
  deprecated-algorithm skips, the server-to-client operations, and third-party
  interop.
- `kmip/spec/README.md` gains a "Spec watch" checklist for the next OASIS
  revision; the KEM crossref fact sheet was re-verified against CSD02 by hand
  (every fact held — only page numbers moved).
- The staged conformance corpus now carries provenance (`hsmCommit`,
  `builtAt`, `specBaseline`, tier counts), so it can no longer drift from the
  wasm bundle that replays it without a test failing.
- `scripts/local-gate.sh` reported the replay as "92/0/10" while asserting
  97/0/5, and the Rust PKCS#11 conformance as 188 checks where the committed
  report records 257.

PKCS#11 v3.2 audit remediation (2026-08-13; findings N1–N15 from the
audit at `786d56e`).

### Fixed

- **XMSS SHAKE parameter-set numbering collision (N1, HIGH).** The Rust
  engine defined `CKP_XMSS_SHAKE_10/16/20_256` as `0x11/0x12/0x13` and ran
  the SHAKE128-based RFC 8391 sets under them — but in the IANA "XMSS
  Signatures" registry (the numbering the C++ engine's xmss-reference uses
  raw) those ids mean XMSS-**SHAKE256**_16_256 / SHAKE256_20_256 /
  SHAKE256_10_192, and the SHAKE128 sets are `0x07/0x08/0x09`. Rust now uses
  the standard numbering, and `0x11–0x13` are **implemented as the real
  SHAKE256 parameter sets** (not rejected).
  - **Token migration impact:** Rust-engine XMSS keys generated under the
    old `0x11–0x13` ids will FAIL sign/verify after this upgrade (the stored
    key material's embedded OID no longer matches the algorithm the id now
    selects — a clean error, never a silent wrong-algorithm run). Re-label
    such keys' `CKA_PARAMETER_SET`/`CKA_XMSS_PARAM_SET` to `0x07–0x09` to
    keep using them. SHA2-based XMSS keys (`0x01–0x03`) are unaffected.
  - **Hub note:** the pqctoday-hub's vendored wasm engine must be rebuilt
    to pick this up (not done here).
- **C++ ECDH-as-KEM not advertised (N3).** `C_GetMechanismInfo` for
  `CKM_ECDH1_DERIVE` now reports `CKF_ENCAPSULATE|CKF_DECAPSULATE` alongside
  `CKF_DERIVE`, matching what `C_EncapsulateKey`/`C_DecapsulateKey` actually
  dispatch. The cofactor variant stays derive-only.
- **`CKA_ALLOWED_MECHANISMS` now enforced on every KEM path (N5).** C++
  routed no KEM arm through the shared `isMechanismPermitted` gate; Rust's
  FrodoKEM/Classic-McEliece vendor arms returned before its shared check.
  All arms (ML-KEM, ECDH, vendor KEMs) now refuse a disallowed mechanism
  with `CKR_MECHANISM_INVALID`, with negative tests on both engines.
- **Constants-gate blind spots (N9).** `scripts/check_pkcs11_constants.py`
  now validates `src/lib/vendor_mechanisms.h` and sha256-pins
  `src/lib/pkcs11/pkcs11f.h` against a newly vendored canonical OASIS v3.2
  function header (`docs/refs/pkcs11f-canonical-v3.2.h`); its docstring no
  longer overstates coverage.
- **`constants.js` was missing the ChaCha20 mechanisms (N10).**
  `CKM_CHACHA20_KEY_GEN`/`CKM_CHACHA20`/`CKM_CHACHA20_POLY1305` added
  (values from the canonical header) and gate-validated.
- **Stale documentation (N2/N6/N15).** Rust conformance report's false
  `C_SignRecoverInit` stub row and mechanism count corrected;
  `docs/rust-engine.md`'s export count (45 → 102 wasm + 104-function C ABI)
  and six wrongly-"Not implemented" rows corrected; spec citations moved to
  the PKCS#11 v3.2 OS (2026-06-03); `CLAUDE.md` release pointer and
  hybrid-KEM attribution fixed.

### Added

- **Rust ECDH-as-KEM (N4, parity restored).** `CKM_ECDH1_DERIVE` under
  `C_EncapsulateKey`/`C_DecapsulateKey` for P-256/P-384/P-521,
  wire-compatible with the C++ engine (DER-wrapped ephemeral point as the
  ciphertext, raw SEC1 accepted on decapsulation, raw X-coordinate shared
  secret); advertised via `CKF_ENCAPSULATE|CKF_DECAPSULATE` and covered by
  per-curve round-trip + negative tests. secp256k1 and X25519/X448-as-KEM
  remain C++-only (recorded divergence).
- **Engine-divergence record (N4/N11/N12)** appended to
  `docs/gap-analysis-cpp-rust-realignment-2026-07-25.md`: C_DigestKey /
  C_SeedRandom behavior differences (both spec-legal) and the
  non-portable hybrid-combiner building blocks between the two engines.

---

## [0.22.0] — 2026-08-12

**Post-quantum MLS works.** Ciphersuite `0x004D` (X-Wing: ML-KEM-768 + X25519,
Ed25519 signatures) runs end to end through the IETF MLS working group's own
test runner, between two instances of our client:

| Ciphersuite | Cases | Failures |
|---|---|---|
| 1, 2, 3 | 96 each | 0 |
| **77 (X-Wing)** | **96** | **0** |

384 scripts across CreateGroup, CreateKeyPackage, AddProposal, Commit,
HandlePendingCommit, ExternalPSKProposal and JoinGroup.

### Added

- **X-Wing (`0x004D`) — the only post-quantum ciphersuite the released
  `openmls_traits` 0.5.0 defines.** Declared in `supports()` and
  `supported_ciphersuites()`, and advertised by the interop client.

  **Both directions verified against `draft-connolly-cfrg-xwing-kem`'s own
  published vectors, byte for byte.** The encapsulation check matters
  disproportionately: `C_EncapsulateKey` takes no randomness parameter, so on a
  PKCS#11 C path encapsulation can only be round-tripped against our own
  decapsulation — which is blind to a construction that is wrong in both
  directions at once. The Rust engine's `encapsulate_deterministic` accepts
  explicit coins, so the draft's own `eseed` goes in and its own ciphertext
  comes out for comparison.

- **`CKM_SHAKE_256_KEY_DERIVATION` in the C++ engine.** X-Wing expands a 32-byte
  seed to 96 bytes with SHAKE-256; the engine had SHAKE only inside ML-DSA and
  SLH-DSA, never as a callable mechanism. Uses `EVP_DigestFinalXOF`, not
  `EVP_DigestFinal_ex` — the latter emits SHAKE's nominal 32 bytes and ignores
  the requested length, which would produce a short key and still report
  success.

- **HPKE generalised over the KEM.** Suite parameters were hard-coded constants
  and `encap`/`decap` were typed `[u8; 32]`. Fine for one DH suite, impossible
  for a KEM with 1120-byte ciphertexts. Now a `Suite` is data and the KEM
  dispatches on shape — DH derives from a scalar and a peer key, X-Wing
  encapsulates against a public key alone.

### Changed

- **The post-quantum path now runs on `softhsmrustv3`, not the C++ module.**

  Every blocker on the C++ path was a *binding* problem: `C_EncapsulateKey` is a
  PKCS#11 v3.2 function and `cryptoki` 0.10 stops at v3.0; SHA3-256, SHAKE-256
  and ChaCha20-Poly1305 are absent from its mechanism allowlist, which is an
  exhaustive `match` that rejects rather than passes through unknown values; and
  its session cannot be borrowed because `Session::handle()` is `pub(crate)`.

  The workaround — a second PKCS#11 session over hand-written FFI — also
  crashed under parallel tests. The Rust engine is a native `rlib` with its own
  conformance evidence (257 + 301 tests), plain Rust APIs and process-global
  state behind a real `Mutex`. **~700 lines of `unsafe` C ABI deleted, and the
  crash with it.** Not fixed: removed.

- **ChaCha20-Poly1305 moved off software onto the engine.** `crypto.rs` carried
  a comment saying the engine could not do it — true when written, and the
  engine gained `CKM_CHACHA20_POLY1305` in June. Ciphersuite 3, which ships,
  had been encrypting in software ever since because a stale comment made the
  fallback look deliberate.

### Known limits

- **Cross-vendor post-quantum interop is impossible today.** openmls and mls-rs
  have chosen non-overlapping code points (`0x0042`/`0x0051`/`0x0906` versus
  `65001`–`65100`). This resolves upstream when the registry settles, not here.
  Self-interop is the available result.
- Two pre-existing defects found and filed rather than fixed: #163
  (`integration.rs` crashes under parallel test execution) and #164 (two
  `rfc9420_kats` assertions fail). Both reproduce on `main` without any of this
  work, and both are invisible in a default environment because the tests skip
  silently when `PKCS11_MODULE` is unset.

## [0.21.2] — 2026-08-10

CI was measuring this project against the wrong OpenSSL. The headline is that a
week of intermittent `p11test` failures, investigated as a bug in our EdDSA
code, was **not our code at all** — CI built OpenSSL from `master` and ran the
C++ suite against unreleased OpenSSL 4 development code.

### Fixed

- **OpenSSL is now pinned to the 3.6.3 release in both workflows** (#160).
  `ci.yml` and `openmls-provider.yml` installed OpenSSL via
  `git clone --depth 1 https://github.com/openssl/openssl.git` — no tag, no
  branch — into a directory named `/opt/openssl-3.6`. That directory actually
  held **OpenSSL 4.1.0-dev**, linking `libcrypto.so.4`. The job was additionally
  *titled* "OpenSSL 3.3". Three versions claimed in one file, none of them the
  one that ran.

  Measured in an amd64 container matching CI — same tree, same OS, same
  compiler, same target, same test loop, only the linked `libcrypto` differing:

  | OpenSSL | `p11test` |
  |---|---|
  | 4.1.0-dev (what CI built) | 18 passed, **7 failed** |
  | 3.5.0 release | 25 passed, **0 failed** |
  | 3.6.3 release | 25 passed, **0 failed** |

  Across all runs the development build failed **36 of 140**; two release builds
  went 50 for 50. Every failure was the same event — `EVP_PKEY_CTX_new_id()`
  returning NULL at `OSSLEDDSA.cpp:293`, before any cryptography — surfacing
  under whichever EdDSA/X-curve test reached it first. That is why the failing
  case appeared to wander between X448, X25519 and Ed25519, and why it read as
  three separate faults instead of one.

  3.6.3 rather than the 3.5.0 `Dockerfile.pqctoday` pinned: `pkcs11-provider`
  needs `OSSL_PKEY_PARAM_CMS_RI_TYPE`, absent before 3.6, so 3.5.0 cannot build
  the full tree. That Dockerfile is now aligned to 3.6.3 as well, so the repo
  names one OpenSSL everywhere — the divergence between it and CI is precisely
  what let CI drift unnoticed.

  Two supporting changes, both of which had to exist for the fix to hold:
  the **cache key now carries the version**, without which the stale
  `Linux-openssl-3.6-master-v1` entry would have survived and kept serving
  4.1.0-dev; and the **verify step asserts rather than prints**. It printed
  `OpenSSL 4.1.0-dev` on every run for weeks and nobody read it.

- **EdDSA key generation could not report failure** (#159).
  `OSSLEDDSA::generateKeyPair` returned `true` unconditionally.
  `setFromOSSL` returned `void` and had four early-exit paths, so a failed key
  extraction produced an empty key object reported as a successful generation.
  Not the cause of the above, but the reason it surfaced three call frames from
  where it happened. `setFromOSSL` now returns `bool` on both the public and
  private key classes, and the caller checks both — deliberately not
  short-circuited, so a failure names which side failed.

- **The stderr log switch was unreachable on Linux** (#159).
  `DEBUG_LOG_STDERR` sat inside the `#ifdef _WIN32` block of
  `config.h.in.cmake`, whose `#endif` is the last line of the file, so on every
  non-Windows build the define was never emitted and `ERROR_MSG` went only to
  syslog — which no CI runner reads and no container runs a daemon for. Every
  error message the engine produced during a test failure was discarded. Now
  driven by a `LOG_TO_STDERR` cmake option, defaulting ON for `BUILD_TESTS` and
  OFF otherwise. Turning it on is what produced the message that located the
  fault.

- **`local-gate.sh --cpp` could never run.** The `pqc-rust` container it
  executes in has no `cmake`, `ctest` or cppunit, so the step died during setup
  without reaching a test, presenting as an ordinary build error. Now
  preflighted. Note the limit, recorded in the script: that container is arm64
  and links a release OpenSSL while CI is amd64, so it could not have caught
  this fault under any circumstances.

### Added

- **Ciphersuite 3 is now declared** (#158).
  `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` was implemented and
  working — `crypto.rs` has ChaCha20Poly1305 specifically for it — but absent
  from both `supports()` and `supported_ciphersuites()`. It passed 32/32 in
  interop only because the IETF runner uses the union of both peers' advertised
  suites; a peer negotiating honestly would never have selected it. A shipped,
  working ciphersuite was unreachable in any real deployment. The unit test that
  pinned the count at 2 now asserts the relation instead — every advertised
  suite must be accepted by `supports()` — because a count cannot catch the two
  lists drifting apart, which is exactly what had happened.

### Note on versioning

`package.json` remains at 0.12.0. It versions the `@pqctoday/softhsm-wasm` npm
package and has moved independently of the changelog and tags since 0.11.0;
releases 0.13 through 0.21 did not touch it. Flagged rather than silently
changed — given the OpenSSL finding above, a third divergent version number in
this repo is worth someone deciding about deliberately.

## [0.21.1] — 2026-08-09

Follow-ups to 0.21.0's KMIP benchmark work. The headline is a retraction: with
the crypto-provider confound removed, **the quantum-safe TLS premium does not
resolve, and no premium should be quoted in either direction** — including
against the 0.21.0 table below, which was measured under conditions that cannot
support a comparison.

### Added

- **`TlsProfile::ClassicalBaseline`, on both server and client** (`kmip/src/server/listener.rs`).
  Identical to `quantum-safe` in provider, TLS version and cipher suites,
  differing ONLY in the key exchange groups. It exists because
  `permissive`-vs-`quantum-safe` is not a migration comparison: `permissive`
  runs on `ring`, `quantum-safe` on `aws-lc-rs`, so that pairing varies the
  crypto provider too — and read as *"PQC TLS is 46% faster than classical"*.

- **Mutual TLS, interleaving, `--compare-host` and batching in `bench-harness kmip`**
  (`rust/bench-harness/src/kmip.rs`). `--compare-tls` interleaves the arms
  A,B,A,B within one session so drift hits both equally; sequential arms put
  −65% / +60% on the same change. `--compare-host` was found by the first real
  container run — the comparison overrode the port but not the host, so with two
  postures on 5696 it dialled the primary server with the comparison profile and
  got a `HandshakeFailure`, a configuration mistake wearing a TLS fault's
  clothes. `--batch N` gives 3.8x throughput at batch=8; batch=32 is worse, so
  bigger is not better, and batched p50/p99 describe the BATCH, never an
  operation.

- **`decapsulate_and_get` is now actually exercised** — encapsulate returns the
  ciphertext and the live test recovers the secret (ct 1088 B, secret 336 B).
  It was the untested half of the KEM.

### Fixed

- **The ML-DSA-65 wire-vs-control "inversion" was a single-sample artefact.**
  An earlier commit reported the wire arm as 13% faster than the in-process
  control and flagged it as needing explanation. It needed none: three repeats
  put in-process at mean 157.8 ops/s against wire's 138.3, so the control is
  ~12% faster, which is what a floor should be. The inversion came from one
  in-process sample of 113.2 — almost certainly first-run engine bootstrap
  landing in the first cell despite the warmup. The companion hypothesis (two
  threads serialising on one engine session) is also dead: in-process scales
  1.85x from 1 to 2 threads.

### Changed — read before quoting any benchmark number

- **The 0.21.0 throughput table below is not comparable across postures, and
  its figures came from debug builds.** Release artefacts — what the sandbox
  images actually ship — are 10-50x faster and far less noisy. Run-to-run
  spread is 15-40%, wider than most effects being reported as findings.
  The rules, now recorded in the code where the next person meets them: same
  crypto provider on both arms; release builds only; repeats, reporting median
  and spread; interleave the arms; and treat consistent sign across independent
  algorithms as the evidence rather than any single percentage. Measure on a
  quiet machine — that is a precondition, not an optimisation.

- **Say "measured against" the Quantum Safe Authentication Suite, never
  "conformant to" it.** The server offers 2 of §3.3.3's 3 groups;
  `SecP384r1MLKEM1024` does not exist in rustls 0.23.

## [0.21.0] — 2026-08-08

### Added

- **KMIP 3.0 quantum-safe TLS profile (`--tls-profile <permissive|quantum-safe>`,
  default `permissive`).** Profiles §3.3 "Quantum Safe Authentication Suite" is a
  set of SHALL / SHALL NOT clauses on the client channel, not a preference — and
  the listener could not meet any of them. It installed the `ring` rustls
  provider, which has no ML-KEM at all, so no hybrid group could ever be
  negotiated; and all three config constructors used a bare
  `ServerConfig::builder()`, leaving TLS 1.2, AES-128-GCM and every classical
  group enabled, each of which §3.3 forbids.

  Under `quantum-safe`:

  | Clause | Enforced as |
  |---|---|
  | §3.3.1 | TLS 1.3 only (TLS 1.2 is a SHALL NOT) |
  | §3.3.2 | exactly `TLS13_CHACHA20_POLY1305_SHA256` + `TLS13_AES_256_GCM_SHA384`; AES-128-GCM dropped |
  | §3.3.3 | exactly `X25519MLKEM768` + `SecP256r1MLKEM768` — classical groups are **refused**, not deprioritised |
  | §3.3.4 | refuses to start with neither `--auth-user` nor `--tls-client-ca` |

  It is a profile rather than a global tightening because the suites genuinely
  differ: Basic §3.1.1 says servers SHOULD support TLS 1.2. The profile is
  applied in ONE place (`profile_builder`) that `tls_from_pem` /
  `tls_self_signed` / `tls_mtls` all route through — which of those runs depends
  on startup flags, so per-constructor enforcement would have been three chances
  to get it wrong. `KMIP_TLS_PROFILE` works as an env fallback for the flag.

- **KMIP Python client: `§8.1.2` Username/Password credentials, `SignatureVerify`,
  mTLS, and a proof that the channel is actually quantum-safe.**

  `SignatureVerify` (§6.1.63) closes the six-operation matrix the benchmark
  needs, and closes a trap with it: a failed verification is **not** a KMIP
  error. A forged signature returns a SUCCESSFUL response carrying
  `ValidityIndicator = Invalid`, so a client that reads `ResultStatus` scores a
  forgery as passing. `validity()` therefore returns the verdict as a *name*
  ("Valid"/"Invalid"/"Unknown") rather than a bool — folding Unknown into either
  answer is wrong in a security check. Demonstrated against a real ML-DSA-65 key
  pair (3309-byte signature) over `X25519MLKEM768`: good → `Valid`, forged →
  `Invalid`, wrong data → `Invalid`, with `call_ok=True` in all three.

  `assert_quantum_safe_channel()` proves the channel by **exclusion**, because
  pinning is not available: `SSLContext.set_groups` landed in Python 3.13, and
  `set_ecdh_curve` rejects hybrid names outright (it uses the legacy EC-curve
  lookup, so `"X25519MLKEM768"` raises "unknown elliptic curve name"). The
  client cannot state what it offered — so it opens a deliberately
  classical-only TLS 1.3 connection and REQUIRES it to fail. If the server
  refuses classical key exchange, any connection that succeeds necessarily used
  a hybrid. It refuses to certify at all below OpenSSL 3.5, where no hybrid
  group exists. Verified to **discriminate**, not merely pass: pointed at a
  permissive server it raises "accepted a classical-only handshake, so this
  channel is NOT quantum-safe".

- **`bench-harness kmip` — the KMIP arms, over a real TLS client or a
  no-network control.** The subcommand is optional: with none, the binary
  behaves exactly as before, so the sandbox job runner's argv keeps working.

  Live wire arm, quantum-safe, 2 threads, against a real server:

  | Algorithm | Operation | Throughput | p50 | p99 |
  |---|---|---|---|---|
  | Ed25519 | sign | 2429.9 ops/s | 0.80 ms | 1.09 ms |
  | ML-DSA-65 | sign | 164.6 ops/s | 10.07 ms | 39.22 ms |
  | ML-KEM-768 | encapsulate+get | 604.6 ops/s | 3.28 ms | 3.71 ms |

  Two new schema fields make a KMIP row interpretable on its own: `transport`
  (wire-per-op vs in-process — without it nobody can tell whether a number
  includes a TLS handshake) and `tls` + `negotiated_group` (a row that cannot
  say which group it used cannot claim to have measured PQC-TLS). The run
  refuses to start if a quantum-safe run negotiates anything without MLKEM in
  the name, or if the group cannot be determined — one clear error instead of
  thousands of confidently mislabelled rows.

- **PKCS#11 operation-evidence log (`SOFTHSM3_OP_LOG`)** — a new, separate
  logging facility (`src/lib/common/OpLog.{h,cpp}`) that emits one
  machine-parseable line per completed cryptographic operation, so a consumer
  can prove *after the fact* which mechanism ran inside the token, on which
  key, with what result:

  ```
  PQCEV v=1 ts=… pid=… op=C_Sign sess=3 mech=CKM_ML_DSA mech_id=0x0000001d \
    key=ssh-host-mldsa-65 keytype=CKK_ML_DSA paramset=ML-DSA-65 out=3309 \
    probe=0 rv=CKR_OK rv_id=0x00000000
  ```

  Instrumented: `C_SignInit` / `C_Sign` / `C_SignFinal`, `C_EncapsulateKey` /
  `C_DecapsulateKey` (ciphertext **and** shared-secret lengths — the latter is
  the one number the caller never sees, because the secret goes into a key
  object), and `C_GenerateKeyPair` (mechanism, parameter set, and the
  `CKA_EXTRACTABLE` / `CKA_SENSITIVE` / `CKA_NEVER_EXTRACTABLE` /
  `CKA_ALWAYS_SENSITIVE` / `CKA_LOCAL` custody attributes that decide whether
  "generated in-HSM and non-extractable" is true).

  This is **not** `log.h`. `log.h` is diagnostic: syslog-bound, prose, and
  dominated by error paths — `SoftHSM_sign.cpp` carried 73 `ERROR_MSG` calls
  and *no* success-path logging at any level, so `log.level = DEBUG` told you
  when signing broke, never which mechanism signed what. Every "HSM-backed
  ML-DSA" claim was unverifiable except by reading the source.

  Three properties are load-bearing:

  - **Runtime gating, never a compile-time feature.** `SOFTHSM3_OP_LOG` is
    unset by default (disabled); `stderr` or `-` writes to stderr — the only
    retrieval path in a distroless container — and any other value is a file
    path, opened append so several processes in one run can share it. The
    artifact evidence is collected from is byte-identical to the shipped one.
  - **Stable output grammar**, because things parse it. Unknown keys may be
    added over time; a parser must ignore keys it does not recognise.
  - **Correct labels on private keys.** Every byte-string attribute of a
    private object, `CKA_LABEL` included, is stored encrypted at rest
    (`P11Attribute::updateAttr`), so the label is decrypted through the token
    exactly as `C_GetAttributeValue` does. Reading it raw yielded 48 bytes of
    ciphertext — caught and fixed before this shipped.

  Mechanism naming covers the pre-hash ML-DSA and SLH-DSA variants
  (`CKM_HASH_ML_DSA_*`, `CKM_HASH_SLH_DSA_*`) alongside the pure ones: those
  are still PQC signatures, and leaving them unnamed would let a consumer
  conclude no PQC signing happened when it did. Classical mechanisms are named
  too, so "no classical fallback where PQC is claimed" is assertable rather
  than merely hoped for.

  `C_EncapsulateKey` / `C_DecapsulateKey` / `C_GenerateKeyPair` keep their
  original bodies as private `*Impl` methods with thin logging wrappers around
  them, rather than restructuring working code with many early returns around
  a log statement.

  Verified: `p11_v32_compliance_test` reports **324 PASS / 0 FAIL** both with
  the log enabled and with it unset, and produces no output at all when unset.

- **The same operation-evidence log in the Rust engine (`rust/src/oplog.rs`).**
  The shipped Rust library previously emitted **nothing at all** — the only
  `println!`/`eprintln!` in the tree live in a KAT generator — so the two
  scenarios it backs (`hsm-perf-bench`, `pqctoday-kmip`) could assert that
  ML-DSA ran inside the token but never show it.

  It emits the **same record grammar** as the C++ engine, so one consumer parses
  both without knowing which produced a line. `C_SignInit` / `C_Sign` /
  `C_SignFinal` / `C_GenerateKeyPair` / `C_EncapsulateKey` / `C_DecapsulateKey`
  keep their original bodies as `*_impl` functions with thin wrappers around
  them — the same shape used on the C++ side, for the same reason.

  Deliberately **not** the `log` facade, despite the plan calling for it: a
  facade routes through whatever logger the host installs and formats records
  however that logger sees fit, which would break the one property that makes
  this useful. A self-contained sink is closer to the requirement and one
  dependency lighter; "zero cost when off" is met by a `OnceLock` check.

  Gates, all measured rather than argued:

  | Gate | Result |
  |---|---|
  | V2 — Rust logging emits | `tests/oplog_evidence.rs`: `CKM_ML_DSA` / `ML-DSA-65` / `out=3309` records, asserted field by field |
  | V3 — zero cost when off | 2881 → 2893 ops/sec (**+0.42%**, run-to-run noise) against the pre-instrumentation commit |
  | V4 — WASM still builds | `wasm32-unknown-unknown` builds (sink cfg-gated out); `wasm32-unknown-emscripten` **links** a 110 MB staticlib in an emsdk container |
  | Existing suite | 326 passed / 0 failed |

  One bug caught by its own unit test before it shipped: `CKR_DEVICE_ERROR` is
  absent from `constants.rs`, so in a match arm Rust reinterpreted it as an
  irrefutable **binding** that swallowed every arm after it — `rv_name` returned
  `"CKR_DEVICE_ERROR"` for every input. The only signal was an `unreachable
  pattern` warning among the crate's other 57. The module now carries
  `#![deny(unreachable_patterns)]` so the next such typo fails the build, and
  the constant is defined locally with its value cited from `pkcs11t.h:1384`.

### Changed

- **The strongSwan PKCS#11 fork now applies as a real patch, not a directory
  copy.** `strongswan-pkcs11/` (22 files, 9076 lines) was dropped onto the
  strongSwan source tree by a wholesale directory COPY in `Dockerfile.network`,
  which silently discarded upstream changes to every file it overwrote — exactly
  how the 6.0.7 `OID_SECT*` → `OID_SECP*` rename went unnoticed until it broke
  the build. `strongswan-pkcs11.patch` was generated by diffing the fork against
  a pristine 6.0.7 checkout, and it is deliberately narrower than the copy was:

  | Category | Count | In the patch? |
  |---|---|---|
  | Modified from upstream | 6 | yes |
  | New, no upstream equivalent | 4 | yes |
  | **Byte-identical to upstream** | **13** | **no — excluded on purpose** |

  That exclusion is the whole point: an upstream change to any of those 13 now
  shows up as a genuine new diff next time the patch is regenerated, instead of
  staying invisible under a copy that carried it along unasked.
  `regen-strongswan-pkcs11-patch.sh` automates the regeneration and verifies the
  result applies before overwriting the committed patch.

- **`openssh-pkcs11` patcher gained a `--dry-run` preflight**, so a version bump
  can be checked against a pristine checkout without mutating it.

### Fixed

- **OpenSSH 10.4 broke the ML-DSA patcher; strongSwan 6.0.7 broke the plugin
  build.** OpenSSH 10.4 inserted `KEY_MLDSA44_ED25519` +
  `KEY_MLDSA44_ED25519_CERT` into `enum sshkey_types` at exactly the slot
  `apply_mldsa_patches.py` anchored on, so 2 of its 24 edits stopped matching
  and the patcher exited on the first miss. The anchor now tolerates types
  upstream inserts there **and preserves them** via a capture group; anchoring on
  `KEY_ED25519_SK_CERT` is deliberate, since anchoring on `KEY_UNSPEC` alone
  would silently insert in the wrong place if upstream ever reorganised the
  enum, where this form still fails loudly. Verified against pristine checkouts
  of both tags — 24/24 edits apply to `V_10_3_P1` and `V_10_4_P1`, upstream's
  two composite key types survive alongside ours on 10.4, and a deliberately
  corrupted anchor still exits non-zero.

  Separately, strongSwan 6.0.7 renamed `OID_SECT{224,384,521}R1` to `OID_SECP…`
  and removed the old names. The numeric values are unchanged (407/408/409), so
  the forked plugin was never behaviourally wrong — but it does not compile
  against 6.0.7 until renamed. This is a build requirement rather than a bug
  fix, and it had to land with the version bump: 6.0.6 does not define the SECP
  names, so applying it alone would break the current build.

- **Every mTLS start aborted on boot** with "Could not automatically determine
  the process-level CryptoProvider" — a regression from this release's own TLS
  profile work. `tls_mtls_with_profile` built its `WebPkiClientVerifier` with
  the plain `builder()`, which resolves the process-level default provider and
  **panics** when it cannot find one; the verifier is constructed before
  `profile_builder` runs, and quantum-safe never installs a process default at
  all (it passes its provider explicitly) while permissive installs one too
  late. Fixed with `builder_with_provider`, so client-cert verification runs on
  the same crypto as the handshake rather than on whichever provider won the
  `install_default()` race. The crash shipped unnoticed through six commits
  because there was **no mTLS test at all**; `mtls_config_builds_under_both_profiles`
  is that test.

## [0.20.2] — 2026-07-30

### Security

- **`rust/Cargo.lock`: `cmov` 0.5.2 → 0.5.4 and `rand` 0.8.5 → 0.8.6, 0.10.0 →
  0.10.1** — GitHub Dependabot alerts #11 (aarch64 `cmov`/`cmov_eq` can
  produce wrong results if the high bits of a register are set) and #9/#1
  (`rand` unsound when paired with a custom logger calling `rand::rng()`).
  `kmip/`, `wasm/`, and `openmls-provider/` were already on the patched
  versions — only `rust/` (softhsmrustv3 + bench-harness workspace) was
  behind. Precise patch-level bumps within the existing semver range, no
  Cargo.toml change; `cargo check --workspace` clean.

## [0.20.1] — 2026-07-30

### Fixed

- **Three wrong FIPS 205 / PKCS#11 v3.2 section citations, comment- and
  doc-only.** The SLH-DSA-SHA2-128s signature/public-key size citations
  (7856-byte signature, 32-byte public key) pointed at FIPS 205 §10 Table 2
  and §10.1 — the published spec's parameter table and PK.seed||PK.root
  layout actually live at §11 Table 2 and §9.1 (`openssh-pkcs11/patches/
  ssh-slhdsa.c`, `apply_mldsa_patches.py`, `sm5-slhdsa-smoke.cjs`, both
  root and `openssh-pkcs11/` CHANGELOG.md). Separately, `SoftHSM_slots.cpp`
  and `vendor_mechanisms.h` cited PKCS#11 v3.2 §6.14 (AES CMAC in the
  ratified TOC) for the HSS/XMSS mechanism defines and for
  `CKR_KEY_EXHAUSTED`; the real sections are §6.65 (HSS) / §6.66 (XMSS),
  and `CKR_KEY_EXHAUSTED` is a §5.1 error-code assignment, not a mechanism
  section. Byte values, behavior, and test results were always correct —
  citations only. Found in lockstep with the same sweep in
  `pqctoday-sandbox`.

## [0.20.0] — 2026-07-29

### Added

- **`openssh-pkcs11`'s WASM sshd shim gained a third host-key profile:
  SLH-DSA-SHA2-128s.** The v0.18.0 backport landed `ssh-slhdsa.c` and the
  PKCS#11 provider wiring (`pkcs11_fetch_slhdsa_pubkey`/`pkcs11_sign_slhdsa`
  in `ssh-pkcs11.c`) but the WASM test harness (`sshd_wasm_main.c`) only
  ever drove ML-DSA-65 or ECDSA P-256 — SLH-DSA had never actually been
  exercised end-to-end, only compiled. Extended `sm1_provision`,
  `sm1_prove_sign`, and `drive_kex`'s host-key selection with a third
  branch (`CKK_SLH_DSA`/`CKM_SLH_DSA_KEY_PAIR_GEN`/`CKM_SLH_DSA`/
  `CKP_SLH_DSA_SHA2_128S`, `KEY_SLH_DSA_SHA2_128S`), selectable via
  `set_handshake_config(kex, "ssh-slh-dsa-sha2-128s")` — no OpenSSH source
  changes needed, since v0.18.0 already did that part.
- **New `sm5-slhdsa-smoke.cjs`**, mirroring `sm1-smoke.cjs`: a real
  in-process PKCS#11-backed SSH handshake with an SLH-DSA-SHA2-128s host
  key generated on the token. Passes end-to-end — host-key exchange-hash
  signature via `C_Sign` (7856 raw bytes, FIPS 205 §11 Table 2), NEWKEYS,
  and publickey userauth to `USERAUTH_SUCCESS` with the user key also
  signed via `C_Sign` and verified by `sshkey_verify`. `sm1-smoke.cjs`
  (ML-DSA-65) reverified as a regression check — unchanged, still passes.

## [0.19.0] — 2026-07-29

### Changed

- **OpenSSL WASM bumped 3.6.2 → 3.6.3** (drop-in CVE/bugfix patch, same
  Configure line). Deliberately NOT OpenSSL 4.0: a same-day evidence-backed
  audit (`pqctoday-sandbox/docs/pqc-upgrade-plan-07272026.md`) built 3.6.2
  and 4.0.1 side-by-side with this project's exact flags and found zero net
  PQC gain (only unused `curveSM2`/`curveSM2MLKEM768` + an `ML-DSA-MU`
  digest) against 5 of 7 downstream tools breaking (removed `ENGINE_*` API,
  SONAME `.so.3`→`.so.4`). 3.6.x is also not OpenSSL's LTS branch (EOLs
  2026-11-01 vs 3.5.x LTS to 2030-04-08, which already carries every PQC
  algorithm this project uses) — migrating branches was deferred, not
  rejected, as a separate decision from this patch bump.

### Fixed

- **`softhsmv3`'s CMake WASM target broke under emsdk 6.0.4**: Emscripten's
  linker now defaults `SIDE_MODULE=1` whenever `-shared` is on the command
  line (which CMake always passes for a `SHARED` library target). This
  target was never a WASM dynamic-linking side module — it's a standalone
  `MODULARIZE` JS+WASM blob (`createSoftHSMModule`) — so `EXPORTED_FUNCTIONS`
  silently became a no-op and `_free` could no longer be resolved as an
  export. Fixed with an explicit `-sSIDE_MODULE=0` in
  `src/lib/CMakeLists.txt`. `tests/smoke-wasm.mjs` passes, including a live
  ML-KEM-768 encapsulate/decapsulate round-trip.
- **`openssh-pkcs11`'s WASM build failed against OpenSSL 3.6.x**: `cipher.c`
  calls `EVP_CIPHER_CTX_get_iv`/`_set_iv`, names OpenSSL renamed to
  `_get_updated_iv`/dropped entirely before any 3.x release (resolving a
  LibreSSL clash). `configure`'s `AC_CHECK_FUNC` cross-compile test falsely
  reported both as present (Emscripten's linker doesn't hard-fail on
  undefined symbols the way a native linker does), so OpenSSH's own
  `openbsd-compat` fallback was skipped. Added both to the existing
  leaked-`HAVE_*`-defines patch list in
  `openssh-pkcs11/scripts/build-wasm.sh` (same fix shape as the pre-existing
  musl false-positives there, different root cause). `sm1-smoke.cjs`
  (ML-DSA-65 host-key + user-key auth over a real in-process
  PKCS#11-backed SSH handshake) passes end-to-end against the rebuilt
  artifacts, which now also link in `ssh-slhdsa.o` from the v0.18.0
  backport for the first time.
- Also required installing `autoconf`/`automake` locally (`brew install
  autoconf automake`) — `openssh-pkcs11`'s build depends on `autoreconf`,
  which wasn't present.

## [0.18.0] — 2026-07-27

### Fixed

- **`openssh-pkcs11` connector realigned with the sandbox on SLH-DSA SSH
  auth.** The connector's patch set had silently drifted ML-DSA-only for
  about nine weeks after being forked from `pqctoday-sandbox`, which had
  since added SLH-DSA-SHA2-128s host-key/user authentication. Backported
  `ssh-slhdsa.c` and the corresponding 12 patch steps in
  `apply_mldsa_patches.py`, which is now byte-identical to the sandbox's
  copy (the drift guard going forward: a plain `diff` between the two).
  Verified by applying the patches against a clean `V_10_3_P1` checkout —
  all nine touched files byte-identical to a sandbox-patched tree. **Not
  yet WASM-recompiled**; `dist/openssh-server.wasm` / `openssh-client.wasm`
  still reflect the pre-backport patch set until the next WASM build.
  See `openssh-pkcs11/CHANGELOG.md` for full detail.

## [0.17.0] — 2026-07-25

C++/Rust PKCS#11 v3.2 parity work, prompted by a full coverage audit of
both engines validated against the ratified OASIS PKCS#11 v3.2 Standard
text (not just each engine's own conformance report). Full detail in
`docs/gap-analysis-cpp-rust-realignment-2026-07-25.md` and
`docs/remediation-plan-cpp-rust-pkcs11-parity-2026-07-25.md`.

### Fixed

- **`CKM_ECDH1_COFACTOR_DERIVE` was silently accepted against X25519/X448
  keys in both engines** — PKCS#11 v3.2 §6.3.18 Table 79 restricts the
  cofactor variant to `CKK_EC` only (Weierstrass curves); Table 78's plain
  ECDH is the one that also allows `CKK_EC_MONTGOMERY`. Neither engine's
  math was actually producing a wrong answer (P-256/384/521 have cofactor
  h=1, and X25519/X448 already fold cofactor-clearing into RFC 7748's
  scalar clamping regardless of which mechanism name invoked it), but the
  mechanism should never have been reachable for these key types. C++
  (`SoftHSM::deriveEDDSA`) and Rust (`ffi.rs`'s `C_DeriveKey`) now both
  reject it with `CKR_KEY_TYPE_INCONSISTENT`.

### Added

- **RSA sign/verify-with-recovery (Rust engine)** — `C_SignRecoverInit`/
  `C_SignRecover`/`C_VerifyRecoverInit`/`C_VerifyRecover` (PKCS#11 v3.2
  §5.13), `CKM_RSA_PKCS`/`CKM_RSA_X_509` only, matching the C++ engine's
  long-standing support for this (previously a hard
  `CKR_FUNCTION_NOT_SUPPORTED` stub in Rust). `CKM_RSA_X_509` had no prior
  support at all in the Rust engine — added the raw RSASP1/RSAVP1
  primitives via a new `rsa` crate `hazmat` feature. Verified byte-exact
  against 78 real NIST ACVP `RSA-SignaturePrimitive-2.0` test vectors plus
  12 deliberately out-of-range negative cases (vectors now checked in at
  `rust/kat/rsa-signature-primitive-acvp.json`).
- **ECDH-as-KEM under `C_EncapsulateKey`/`C_DecapsulateKey` (C++ engine)**
  — `CKM_ECDH1_DERIVE` is spec-legal there (§6.3.17 Table 78: "an
  ephemeral key pair is generated"), for both `CKK_EC` and
  `CKK_EC_MONTGOMERY`, but this engine's KEM functions previously accepted
  only `CKM_ML_KEM`. This is the real building block a caller needs to
  construct a hybrid classical+PQC KEM (e.g. the TLS 1.3
  `X25519MLKEM768` group) against this engine using only standard PKCS#11
  calls — there is no dedicated "hybrid KEM" mechanism in the PKCS#11
  spec, and the Rust engine's own hybrid support is KMIP-layer
  orchestration over the same kind of ordinary KEM calls, not a PKCS#11
  mechanism of its own. Also fixed a related gap found along the way:
  `CKA_ENCAPSULATE`/`CKA_DECAPSULATE` were only recognized as legal
  attributes on ML-KEM key objects, so generating an EC/X25519 key with
  either attribute set failed outright. Verified with a new end-to-end
  test constructing the full `X25519MLKEM768` combination through real
  PKCS#11 calls (two independent `C_EncapsulateKey` calls +
  `CKM_CONCATENATE_BASE_AND_KEY`, then the reverse on decapsulate) —
  sender and receiver reconstruct an identical shared secret.

Full native compliance suite: 324/324 passing (up from 315). Full Rust
lib test suite: 319/319 passing (up from 312). Zero regressions in either.

## [0.16.0] — 2026-07-25

`kmip`/`rust`/`wasm` bump together (0.15.1 → 0.16.0); `kmip/python-client`
bumps independently (0.8.1 → 0.8.2). OASIS published KMIP 3.0 Committee
Specification Draft 02 (2026-05-07), Profiles v3.0 CSD02 (2026-05-21), and
a v3.0 Usage Guide (2026-06-18), superseding CSD01 and the never-published
WD19 draft this codebase previously tracked by hand. This release migrates
the whole KMIP 3.0 surface (engine, wire, docs, spec-extraction tooling,
conformance corpus, KAT provenance) onto the published CSD02 baseline.

### Added

- **Pre-hash ML-DSA/SLH-DSA support (§11.12 Table 552).** CSD02 defines 15
  compound `Hash-ML-DSA-*`/`Hash-SLH-DSA-*` `CryptographicAlgorithm`
  values, each selecting a fixed hash with no caller choice. The engine
  already implemented the corresponding PKCS#11 mechanisms
  (`CKM_HASH_ML_DSA_SHA512`, `CKM_HASH_SLH_DSA_{SHA256,SHA512,SHAKE128,
  SHAKE256}`) but the KMIP layer had no way to select them. Added all 15
  as new `KmipAlgorithm` variants and wired `Sign`'s
  `CryptographicParameters.CryptographicAlgorithm` to select the matching
  fixed mechanism, validated against the stored key's own algorithm
  (a mismatched parameter set, e.g. requesting the ML-DSA-87 pre-hash
  variant on an ML-DSA-44 key, is rejected rather than silently signed
  under the wrong parameters).
- **3 new `RevocationReason` members (§11.50 Table 598).** `CertificateHold`
  (8), `RemoveFromCrl` (9), `AaCompromise` (10) — extended the enum, wire
  encoder/decoder, and Revoke's reason picker to the full CSD02 10-member
  set (which was also missing 2 CSD01 members, `AffiliationChanged`/
  `PrivilegeWithdrawn`, before this). Verified against CSD02's
  state-transition prose that none of the 3 new codes join the
  "Compromised" family that forces immediate destruction, so the existing
  lifecycle FSM needed no change — they fall through the default
  Active → Deactivated path, same as `Unspecified`.

### Changed

- **Spec baseline: WD19 (hand-tracked delta) → CSD02 (published).** Vendored
  the CSD02 spec/Profiles/Usage Guide documents, re-pointed
  `extract_kmip_spec.rs` at CSD02's HTML export (closing the gap that the
  WD19 delta file existed to work around — OASIS never published a WD19
  HTML export), and regenerated `kmip-spec-3.0-tags-enums.json`. Fixed a
  real extractor bug found in the process: multi-line heading/cell text
  was concatenated without a space separator, silently mangling 5 enum
  tables (present in the shipping CSD01-derived JSON too, never surfaced
  because none of the affected enums were on a lookup path any code
  exercised). Pruned every hand-maintained `SPEC_EXTRACT_PATCHES` entry
  (Rust and Python) now supplied correctly by the regenerated JSON,
  re-verified per entry rather than assumed. Replaced the WD19-delta
  cross-check tests with a single-baseline completeness test
  (`codepointPatches.local.test.ts` / Python counterpart).
- **~480 `§6.1.x` operation citations re-based from CSD01 to CSD02
  numbering.** CSD02 inserted Decapsulate/Encapsulate into the §6.1.x
  operation list, shifting every subsequent section by one or two. Citations
  were re-based using a name-driven match (a citation is only rewritten
  when the surrounding text names the operation CSD01 actually assigned
  to that number), not blind substitution. Added
  `kmip/tests/section61_citation_drift.rs`, a permanent regression guard
  using the same word-boundary-safe, shadow-aware matching rule against a
  checked-in spec-derived JSON table (deliberately not hand-transcribed
  into Rust source, after an earlier hand-transcription attempt silently
  dropped one entry and shifted 43 others — caught by the table's own
  length assertion, not by luck). Also fixed 2 citations in the sibling
  `wasm/` crate that the original sweep's file-walk roots missed.
  `CACP_GUIDE.md`'s citation-numbering convention statement now correctly
  says CSD02.
- **Stale "KMIP 3.0 WD19" language replaced with CSD02** across ~40 module
  docs and field comments (comment-only; zero functional diff). Genuinely
  historical references ("predates WD19", changelog-style "History:"
  comments) were left untouched, since rewriting those to CSD02 would make
  them factually wrong in the other direction.
- **OASIS conformance corpus refreshed to its CSD02 revision** (2 XML
  transcripts with a cosmetic `ResultMessage` change under Profiles
  §4.1.1 item 3 — both comparators already treat it as optional; native
  replay unchanged at 97 PASS/0 FAIL/5 SKIP).

### Fixed

- **`wasm/` crate failed to compile**, blocking every wasm-bundle rebuild:
  a demo helper (`register_certificate_demo`) called
  `ops::register_import_export::register()` without the `&AuthContext`
  argument the multi-tenancy work had added to that signature. Fixed by
  passing the same open-auth context `dispatch()` uses for
  credential-free requests.
- **PQC KAT provenance gap.** `ml-kem-acvp.json`, `ml-dsa-acvp.json`, and
  `slh-dsa-acvp.json` were the only KAT families with no recorded source
  — their `revision: "1.0"` field is the ACVP schema revision (FIPS
  203/204 final), not a vector-set version, and was easy to mistake for
  "known current." Added an honest `_provenance` block to each: what's
  actually known, what isn't, and the concrete downstream consequence
  that our ML-DSA test groups predate ACVTS's external-interface fields
  and don't exercise this release's 15 new pre-hash algorithm values.
  Checked for a newer OASIS/NIST vector set to adopt instead — none
  exists yet.

### Python client (`kmip/python-client`, 0.8.1 → 0.8.2)

Regenerated against the CSD02 `kmip-spec-3.0-tags-enums.json` baseline
above; `_ttlv.py`'s hand-maintained patch table shrank accordingly (see
"Spec baseline" above — every patch the regenerated JSON now supplies
correctly was removed, re-verified per entry).

## [0.15.1] — 2026-07-24

### Fixed

- **`policy_op_layer` test suite: stale `policy_denied()` helper gave 3
  false failures, not a policy regression.** `DenyReason::to_result_reason()`
  maps each rule family to its own KMIP `ResultReason` (`min_key_length` →
  `BadCryptographicParameters`, `require_custom_attribute` /
  `require_usage_mask` → `InvalidAttributeValue`, …) instead of collapsing
  every denial onto `PermissionDenied` — the local-only op-layer suite's
  helper still only recognized the old collapsed string, so it misread 3
  correct denials (FIPS RSA-2048 below `min_key_length`, CNSA ML-DSA-87
  without its classification tag, BSI FrodoKEM/Classic-McEliece without
  the hybrid-partner tag) as allows. No production code changed; the
  helper now recognizes all 5 deny-mapped reasons.
- **KMIP 3.0 spec-citation cleanup (2026-07-23/24 playground re-audit).**
  Nine "§6.4" citations across the conformance harness
  (`dispatcher_replay.py`), the wire encoder (`wire.rs`), the TLS listener
  (`listener.rs`), and a planning doc cited a section that doesn't exist
  under either the CSD01 or WD19 baseline — verified against both spec
  documents directly. Eight now cite the real section (§8.2.3 Response
  Batch Item, or §9.5 Batch Error Continuation); `listener.rs`'s general
  wire-decode-failure policy statement doesn't map to any single spec
  section under either baseline, so it's now stated without a false
  citation rather than guessing one.
- **Python conformance client (`_ttlv.py`): three codepoint-table gaps
  found and closed.** `RC4` was mapped to DSA's real codepoint instead of
  its own (mirrors a bug already fixed on the hub side);
  `X25519MLKEM768`/`SecP256r1MLKEM768` were missing from the algorithm
  table entirely; `DeactivationReasonCode` had no patch at all and was
  silently falling through to the base spec extraction's own corrupted
  4-member table for that enum. All three were unreachable from any
  current test or client code path — no behavior changed for anything
  that runs today — fixed anyway, and a new completeness test
  (`test_ttlv.py`) now fails the build if a future patch-table edit
  reintroduces this class of drift.

## [0.15.0] — 2026-07-18

### Added

- **Composite/hybrid certificate formats.** LAMPS composite signatures,
  composite-KEM, Catalyst, RFC 9763 (delegated credentials), and Chameleon
  certificates — validated end-to-end (self-signed chains, tamper
  detection on both the classical and PQC component) alongside the
  existing plain ML-DSA and composite chain tests.
- **`Certify` / `Re-certify` / `Validate` now work on `wasm32`**, not just
  native. These pure-Rust cert operations (`spki_verify` + the engine) had
  no native-only dependency to begin with — the `#[cfg(feature =
  "native")]` gate and its `OperationNotSupported` wasm fallback were
  removed; the browser-side KMIP Playground can now exercise the full
  cert lifecycle, not just a subset.
- **KMIP 3.0 §9.10 `Maximum Response Size` enforcement.** When a client
  declares a response-size limit and the assembled response would exceed
  it, the server now returns a single-item `OperationFailed /
  ResponseTooLarge` response instead of the oversized one — transport-
  agnostic, so it applies to both the native TLS listener and the wasm
  `submit()` entry point.
- **§8.1.2 batch async wiring + Undo-honesty for pending async items** —
  closes an audit gap where `Undo` on a still-pending asynchronous batch
  item did not correctly unwind partial state.
- **Pure-Rust KMIP certificate operations.** The KMIP server now
  implements `Certify`, `Validate`, and SPKI public-key verification in
  pure Rust, with **no external crypto dependency in the cert-ops path** —
  enforced by a `no_crypto_in_certops` guard test. Adds an OpenSSL
  certificate cross-check and a hub/hybrid certificate cross-check test.
  Exposes the cert-ops path through the KMIP WASM engine consumed by the
  hub's KMIP 3.0 Command Lab.

### Fixed

- **`Register(Certificate)` was unreachable on `wasm32`.**
  `register_import_export.rs`'s Register/Import call into
  `certify::project_certificate_to_engine` unconditionally, but the
  `certify` module is `#[cfg(feature = "native")]`-gated (its CSR/rcgen
  issuance logic doesn't cross-compile to wasm32) — no wasm32 build of
  the `kmip` crate had been attempted since certificate support was
  added, so this was silently broken. Extracted the wasm-safe projection
  helper (no `rcgen`/`aws_lc_rs` dependency) into its own
  always-compiled `cert_projection` module; `certify.rs`'s own native
  call sites are unaffected.
- **`Register(Certificate)` didn't share its linked key's `CKA_ID`.**
  Unlike the native `Certify` path (`store_certificate`), which reuses
  the linked key's own `CKA_ID` so a raw PKCS#11 client can match
  cert-to-key by `CKA_ID` (the strongSwan pattern), `Register` with a
  `PublicKeyLink` always minted a fresh one — and since `Certify` is
  native-only, `Register` was the only wasm-reachable path that could
  carry this pattern into the browser. Fixed: `Register(Certificate)`
  now reuses a linked `PublicKey`'s `CKA_ID` when supplied, falling back
  to a fresh one otherwise.
- **`FrodoKEM`/`Classic McEliece` encapsulate/decapsulate overflowed the
  wasm shadow stack.** `CKM_PQCTODAY_FRODOKEM_ENCAPSULATE` /
  `CKM_PQCTODAY_CLASSIC_MCELIECE_ENCAPSULATE` (BSI TR-02102-1
  §2.4.1/§2.4.2) trapped with "memory access out of bounds" in the wasm
  build — a genuine wasm32 shadow-stack overflow (Classic McEliece's
  `mceliece6688128` public key alone is over 1MB, handled via on-stack
  buffers, exceeding wasm's default 1MB shadow stack even in
  `--release`). Never caught because no existing test exercised these
  two mechanisms through the wasm build (FrodoKEM-1344 was untested even
  natively). Fixed by bumping `build-wasm-bundle.sh`'s linker
  stack-size flag to 8MB across every build profile; adds a permanent
  native `frodokem_1344_aes_round_trip` test.

### Added

- **`raw_pkcs11_encrypt_probe`** — a wasm-bindgen export on
  `KmipPlayground` that bypasses the KMIP dispatcher and CACP policy
  plane entirely, calling straight into the engine's native PKCS#11
  Encrypt path against a KMIP object's own engine handle. Demonstrates
  that PKCS#11 v3.2 §4.8 Table 13 (`CKA_ALLOWED_MECHANISMS`) is enforced
  by the engine itself, not just by KMIP/CACP's policy layer.
- **`register_certificate_demo`** and **`engine_certificate_attributes`**
  wasm exports — register a caller-supplied certificate DER linked to an
  existing public key, and read back a Certificate object's real
  engine-side PKCS#11 attributes (`CKA_ID`, `CKA_VALUE`, `CKA_SUBJECT`,
  `CKA_ISSUER`, `CKA_SERIAL_NUMBER`), not just the KMIP store record.

## [0.14.0] — 2026-07-11

### Fixed

- **KMIP-created RSA/ECDSA keys could not Sign or Verify at all.** The
  `CKA_ALLOWED_MECHANISMS` whitelist auto-derived at key-creation time stored
  a coarse mechanism (bare `CKM_RSA_PKCS_PSS` / `CKM_ECDSA`), while
  Sign/Verify actually resolve a hash-qualified mechanism at call time — the
  engine's exact-match gate rejected every one. AES non-GCM modes had the
  same exposure. Fixed by deriving the full enumerated mechanism set instead
  of one coarse value; the engine-side whitelist now also stays in sync when
  a key's `CryptographicUsageMask` changes after creation via
  Add/Modify/Set/AdjustAttribute (it previously never re-derived, so
  widening or narrowing usage post-creation had no effect on engine-side
  capability).
- **`Register`-created certificates behaved differently from
  `Certify`-created ones.** `Validate` always incorrectly returned
  `Invalid`; `Get`/`Export` depended on a best-effort engine projection
  succeeding; `Locate` had no Subject/Issuer search and could permanently
  lose track of a certificate if that projection ever failed;
  `SetAttribute` silently no-op'd instead of rejecting a `CertificateValue`
  write; `Revoke` didn't tear down the certificate's PKCS#11-side mirror;
  and `Import` with a Certificate payload was non-functional (wire decoder
  silently dropped it, and even worked around, the handler discarded the
  DER while still returning success). All fixed; `Import` now has full
  Certificate support mirroring `Register`.
- **Re-certifying a certificate could let a later `Destroy` remove the
  wrong engine object.** `Re-certify` reuses the linked key's `CKA_ID` for
  the renewed certificate but never destroyed the superseded certificate's
  engine object, leaving two `CKO_CERTIFICATE` objects sharing one
  `CKA_ID` — since the engine's object map has no iteration-order
  guarantee, destroying the superseded UID could non-deterministically
  remove the new, still-active certificate instead. The old engine object
  is now torn down as part of Re-certify itself.
- **Six remaining call sites** (batch-undo rollback, ML-KEM/RSA/AES
  encrypt+decrypt, key-wrap KEK resolution) still resolved a shared
  `CKA_ID` via a class-blind lookup, ambiguous now that a certified key
  pair's public key, private key, and linked certificate can share one
  `CKA_ID`. Switched to the class-aware lookup already used elsewhere.
- **`C_CopyObject` didn't fully enforce the `CKA_TRUSTED` SO-only gate.**
  An explicit `CKA_TRUSTED=TRUE` in a copy template was rejected for every
  session including the Security Officer's (too strict); omitting it from
  the template let it silently carry over from the source with no SO
  check at all, and in the same call a non-SO caller could simultaneously
  rewrite the copy's Subject/Issuer/Serial/ID/Label/Private — minting an
  object that kept `CKA_TRUSTED=TRUE` but carried attacker-chosen identity
  metadata. Both directions fixed.
- **`C_SetAttributeValue` skipped the `CKA_ALLOWED_MECHANISMS` length
  check** that `C_CreateObject` already enforced, allowing a malformed
  value to be set post-creation and later silently mis-parsed.
- **Certificate engine-projection failures were silent.** A failure to
  mirror a KMIP certificate onto the engine (unparseable DER, or no
  engine session) is now visible in the audit trail; `Register`/`Import`
  also reject unparseable Certificate DER up front instead of accepting
  and silently discarding it.

## [0.13.1] — 2026-07-09

CI-only follow-up to 0.13.0. No functional or behavioral changes to the
engine or KMIP server.

### Fixed

- **PKCS#11 Constants Gate CI check.** `CKM_PQCTODAY_SPLIT_KEY`
  (`0x80000012` — the Split Key vendor mechanism added in 0.12.0) was
  never added to `scripts/check_pkcs11_constants.py`'s `PINNED`
  allowlist, so the gate had been failing on every push/PR to `main`
  since that merge. Added.

### Internal

- **`cargo test` no longer runs real Classic McEliece keygens by
  default.** Six tests across `rust/` and `kmip/` each build a real
  `mceliece6688128` keypair (Goppa code generation), which is
  minutes-slow in an unoptimized debug build — the dominant cost in
  every CI run of the "Rust Tests" job (up to ~41 minutes). Marked
  `#[ignore]`, consistent with the two most expensive McEliece
  cross-validation tests that already were; every ignored test is
  still real coverage, documented, and runnable manually with
  `cargo test --release -- --ignored <name>`.

## [0.13.0] — 2026-07-09

A follow-up audit of the `HONEST_MAXIMUM_PLAN.md` work in 0.12.0: a
dedicated pass over the PKCS#11 and KMIP Rust crates looking specifically
for stub/placeholder code and silently-dropped errors. It found 13 real
gaps, all fixed here in 9 phases (documented in
`kmip/docs/GAP_REMEDIATION_PLAN.md`), plus two further bugs the fix work
itself surfaced along the way. Every fix ships with new tests, and the
full OASIS mandatory conformance corpus (97 tests) still passes end to
end.

### Fixed

- **`Destroy` now genuinely scrubs key material.** Registered/imported
  objects had their raw key bytes zeroized in memory before being
  dropped, and SQLite's `secure_delete` pragma is now enabled — "the key
  material SHALL be destroyed" (§6.1.19) previously only flipped a
  lifecycle flag while the plaintext sat in the database.
- **`SetAttribute` / `ModifyAttribute` / `DeleteAttribute` no longer
  silently drop attributes.** Several attributes (`CryptographicParameters`,
  `UsageLimits`, `ProtectionLevel`, four Link types) returned a wire
  `Success` while persisting nothing; a separate group
  (`CryptographicDomainParameters`, `ProtectionStorageMask`, and 11
  others) is now honestly rejected as Read-Only instead of the same
  silent no-op. `UsageLimits` also gained its §4.69 guard: once `Get
  Usage Allocation` has granted an allocation, the budget can no longer
  be silently re-set. Auditing `DeleteAttribute`'s independent code path
  for the same class of bug also caught two more real bugs: `AddAttribute`
  wrongly rejected a legitimate first-time add, and `DeleteAttribute` by
  name could never actually find a Link attribute due to a space-vs-no-space
  string mismatch.
- **Three wire-encoding round-trip gaps.** The attribute-name lookup table
  used by `AdjustAttribute`/`DeleteAttribute` was missing 6 entries;
  `CryptographicParameters` encoding dropped 7 real fields (tag length,
  random IV, deterministic signing, context string, and more); and
  `Register`ing a `SecretData` object always reported its type back as
  `Password` regardless of what was actually registered.
- **`Register` RSA public/private key honesty.** Engine-import failures
  were previously discarded, so a malformed or unsupported key could
  register successfully and only fail on first use. RSA public keys can
  now genuinely be registered in PKCS#8 form (previously silently
  produced no usable key), and — found via the OASIS conformance replay
  while verifying this fix — the "Transparent RSA Public Key" wire form
  never actually worked either; it does now.
- **`CreateKeyPair` persists `CryptographicParameters` and rejects false
  `QuantumSafe` claims.** A key's declared default padding/hash (e.g.
  PSS/SHA-384) was silently lost, same as `Create` already handles
  correctly; `QuantumSafe=true` on a non-PQC algorithm is now rejected,
  matching `Create`'s existing check.
- **`Encrypt`/`Decrypt` now pass real AAD and OAEP-hash choices through
  for engine-generated keys.** Only `Register`'d (raw-material) keys
  previously got the client's actual AAD / RSA-OAEP hash selection;
  `Create`/`CreateKeyPair`'d keys silently got empty AAD and a hardcoded
  SHA-256 default. Found and fixed along the way: RSA-OAEP encryption
  against an engine-generated key had never worked at all, due to an
  internal key-format mismatch.
- **Batch `Undo` / `$IDPlaceholder` now cover every UID-minting
  operation.** `Encapsulate`, `Decapsulate`, `CreateSplitKey`, and
  `JoinSplitKey` were the only operations the dispatcher didn't know how
  to roll back or chain — a batch `Undo` after one of them left the new
  object behind instead of deleting it, and a later batch item couldn't
  reference `$IDPlaceholder` after one ran.
- **`Locate` can now filter by cryptographic length, usage mask, and
  unique identifier** — previously accepted as valid filter syntax and
  silently ignored, returning every object instead of narrowing.
- **`AlternativeName`'s Type is no longer discarded.** Registering a name
  as e.g. a URI previously always reported back as plain text; the type
  now genuinely round-trips.
- **SQLite storage now protects Initial Date / Original Creation Date**
  from being overwritten on update, matching the guarantee in-memory
  storage already provided.

### Internal

- Nine stale code comments corrected — several claimed features were
  still unimplemented (session tickets, audit event emission, batch
  processing, HSS/XMSS key generation, multi-part crypto operations)
  when they had genuinely shipped since the comment was written.
- The syslog audit sink now logs and counts dropped events on a send
  failure, matching every other audit sink instead of failing silently.

## [0.12.0] — 2026-07-08

Closes the KMIP `HONEST_MAXIMUM_PLAN.md` initiative: every advertised KMIP 3.0
capability the server claims is now genuinely implemented, replacing the last
faked/placeholder operations with real ones. The two headline additions are a
real asynchronous-processing subsystem and real Shamir-style key splitting;
alongside them, the server's own `Query` response was audited down to
"nothing advertised that isn't real," and the OASIS conformance report and CI
gates were rewritten to match measured reality rather than an older, partly
stale baseline.

### Added

- **Create Split Key / Join Split Key (§6.1.12 / §6.1.31).** All four KMIP
  §11.54 secret-sharing methods — XOR, Polynomial Sharing GF(2⁸), Polynomial
  Sharing GF(2¹⁶), and Polynomial Sharing Prime Field — implemented from
  spec in the Rust engine as a new vendor mechanism
  (`CKM_PQCTODAY_SPLIT_KEY`), reachable only through opaque PKCS#11 object
  handles: the KMIP server never sees a raw secret byte, split or whole.
  Splitting a key into N shares and joining any threshold-sized subset back
  together reconstructs the exact original key; fewer than the threshold
  fails cleanly instead of silently returning garbage.
- **Real asynchronous processing (§6.1.43 Poll, §6.1.5 Cancel, §6.1.44
  Process, §6.1.46 Query Asynchronous Requests).** A client requesting
  `Mandatory` asynchronous handling on an eligible operation now gets a real
  job — tracked by a server-generated correlation value, executed on a
  genuine background thread in the production server — instead of the
  request being rejected outright. `Poll` returns the real result once the
  job completes; `Cancel` and `Process` correctly handle the underlying race
  between a client request and the background executor. `Query` now
  honestly reports `Asynchronous Capability = true`.

### Changed

- **`Query` now advertises only what's real.** Every operation and object
  type the server ever listed as "supported" is genuinely implemented —
  the internal "advertised but not implemented" lists are empty. Along the
  way, a real mislabeling bug surfaced and was fixed: `User`, `Group`, and
  the four credential object types were marked "unimplemented" in `Query`
  despite `Create User` / `Create Group` / `Create Credential` genuinely
  creating them; `Certificate Request` (genuinely never implemented) is no
  longer advertised at all.
- **OASIS conformance report rewritten** against the KMIP profiles spec's
  actual Baseline Server checklist. Every condition is met except the
  server-to-client operations (server-initiated `Notify` / `Put`), which
  remain a deliberate, documented scope boundary — the spec itself leaves
  that transport unspecified. Corrects an inaccuracy in the previous
  report, which had speculated the async operations depended on that same
  gap; they don't, and this release proves it by shipping them independently.

### Fixed

- **A genuine transcription bug in the KMIP 3.0 draft itself**, found while
  implementing Polynomial Sharing GF(2¹⁶): the spec's own printed
  multiplication formula misplaces a constant-term factor. Re-derived from
  first principles and cross-checked against the spec's own inverse
  formula before fixing the implementation (not the spec).

### Internal

- CI conformance gates (`assert_replay_report.py`) tightened from a
  "pass at least N" floor with a partly-stale skip breakdown to an exact,
  fully-current baseline (97 pass / 5 declined-by-policy / 0 everything
  else) — a new skip category silently reappearing now fails CI immediately
  instead of quietly shrinking the pass count.
- New end-to-end test coverage closing three real gaps found by auditing
  existing tests against what they actually exercised rather than what
  their names implied: Split Key now has a test per secret-sharing method
  (previously only one of four was tested end-to-end); a session ticket is
  now proven to authenticate a real subsequent request through the actual
  server dispatch path (previously only proven to exist in the session
  store); and the PKCS#11 passthrough's `C_GetInfo` is now proven against a
  real engine session (previously only tested against the no-engine
  fallback path).

## [0.11.0] — 2026-07-06

FrodoKEM (all 6 parameter sets) and Classic McEliece-6688128 per BSI
TR-02102-1, wired end to end: the Rust engine, the raw PKCS#11 C-ABI, the
KMIP 3.0 layer, and the crypto-agility policy engine.

### Added

- **FrodoKEM (640/976/1344, AES and SHAKE variants) and Classic
  McEliece-6688128 key generation, encapsulation, and decapsulation** in the
  SoftHSMv3 Rust engine, via new `CKM_PQCTODAY_*` vendor mechanisms.
  FrodoKEM passes all 600 official KAT vectors (6 variants x 100, from
  microsoft/PQCrypto-LWEKE); Classic McEliece has no independent static KAT
  file, so it's covered by 40 bidirectional cross-validation trials against
  liboqs instead. `classic-mceliece-rust` bumped 2 → 3 to fix a spec
  non-conformance (an extra non-spec confirmation-hash term in K).
- **Both algorithms exposed via the raw PKCS#11 C-ABI**
  (`C_GenerateKeyPair`/`C_EncapsulateKey`/`C_DecapsulateKey`), not just the
  KMIP native API — the same convention already used for ML-KEM/ML-DSA
  (`CKA_PARAMETER_SET`-required, no `CKA_SEED` support). 8 new C-ABI tests
  cover full round trips plus negative-path cases (missing/wrong parameter
  set, rejected seed, wrong key family, wrong ciphertext length).
- **KMIP 3.0 wire codepoints and CreateKeyPair/Encapsulate/Decapsulate
  dispatch** for both algorithms, with canonical naming for crypto-agility
  policy matching.
- **BSI TR-02102-1 policy support**: the crypto policy engine now allows
  both algorithms under a BSI profile (tagged as needing a hybrid partner),
  while FIPS/CNSA profiles deny both — matching the intended regional
  divergence. Two policy scenarios (`bsi-allow-frodo`,
  `bsi-deny-frodo-nopartner`, `fips-deny-frodo`) gained a `realExecution`
  companion that runs a real CreateKeyPair round trip (or confirms a real
  attempt is refused) rather than only simulating the policy decision.
- **The in-browser KMIP wasm bundle vendored into the hub's CACP Playground**
  now recognizes both algorithms in its own algorithm-name lookup and KMIP
  codepoint patch table, and no longer overflows the wasm32 shadow stack on
  FrodoKEM-1344's matrix generation (`build-kmip-wasm.sh` now reserves 8MiB).

### Scope

- Classic McEliece-6688128 only (BSI's Category-5 pick); the smaller
  6960119 parameter set and HQC are deferred.


- **FrodoKEM + Classic McEliece key exchange**, the two conservative
  post-quantum algorithms Germany's BSI recommends for long-term
  confidentiality (BSI TR-02102-1 §2.4.1/§2.4.2) alongside NIST's ML-KEM.
  Available end to end: generate a keypair, encapsulate, and decapsulate
  through both the standard PKCS#11 interface and the KMIP server, gated by
  the same crypto-agility policy engine as everything else — a BSI-style
  policy allows them (paired with a hybrid partner algorithm), while
  FIPS/CNSA policies correctly reject them, matching each region's real
  guidance. FrodoKEM ships all 6 standard sizes (640/976/1344 × AES/SHAKE);
  Classic McEliece ships the Category-5 `mceliece6688128` parameter set BSI
  recommends. Correctness is backed by all 600 official FrodoKEM test
  vectors from the reference implementation, plus 40 independent
  round-trip trials against `liboqs` for Classic McEliece (no official
  test vectors exist for it). HQC is intentionally not included yet.

## [0.10.0] — 2026-07-05

Label-only crypto agility: the KMIP policy engine can now drive a complete
classical → hybrid → post-quantum migration keyed on a business *name* the
application supplies, rekeying keys transparently on first use. Consolidates
the classical-KEM Encapsulate line (X25519/X448/ECDH through the engine) with
the Migration-playground engine work.

### Added

- **Label-only crypto agility (Migration playground foundation).** Policies can
  now map a key's business *name* to an algorithm: `algorithm_default` and
  `algorithm_substitution` rules take an optional `name_pattern` glob
  (case-insensitive `*` / `?`), and `PolicyRequest` carries the key `Name`
  (from the request template at create time, from the stored record at use
  time). Name-patterned defaults are evaluated before generic ones
  (most-specific-wins), so one policy can resolve `payments-*` → AES-128 while
  everything else defaults to AES-256. The application passes only a label; the
  policy decides every crypto parameter.
- **Symmetric rekey-on-use.** `Encrypt` on an AES key the active policy wants
  migrated (e.g. `AES-128 → AES-256`) now transparently generates the
  replacement, deactivates + supersedes the old key (label carried over), and
  re-issues the encryption under the new key — the symmetric mirror of the
  existing Sign-side rekey.
- **Substitution-aware `ReKey` / `ReKeyKeyPair`.** The sweep-style rekey ops
  honour the policy's `algorithm_substitution` rules when the client pins no
  algorithm, so a "migrate everything" pass turns each legacy key into its PQC
  successor (`RSA-2048 → ML-DSA-44`, `AES-128 → AES-256`) as real KMIP ReKey
  operations; an explicit client template algorithm still wins (request > policy).
- **`migration-classical.yaml` / `migration-pqc.yaml` / `migration-hybrid.yaml`**
  — a seven-key business estate (AES-256/128, X25519, X448, RSA-2048,
  ECDSA-P256, Ed25519), its full-PQC target, and a hybrid transition
  (key agreement → X25519MLKEM768, signing → ML-DSA-44), driving the label-only
  demo end to end. Hybrid and full-PQC sign at the **same** level (ML-DSA-44);
  hybrid's role is a classical co-signature, not a higher PQC level.
- **`supersedes` link in `list_objects`.** A superseded (Deactivated) key now
  reports the UID of the replacement it was rekeyed to
  (`x-pqctoday-supersedes`), so a keystore UI can draw the old→new rekey edge.

### Changed

- **X25519 / X448 label-only creation + distinct naming.** A policy may now name
  `X25519` / `X448` directly (`default_algorithm: X25519`); `create_key_pair`
  turns that into `ECDH` + `RecommendedCurve` CURVE25519/CURVE448 and stores the
  §6.7 mech-info length (255 / 448), so the stored key renders distinctly
  (`X25519` / `X448`) instead of colliding with real P-curves as `ECDH-P256`.
  Key-agreement keys created label-only now flow through the engine-native
  classical Encapsulate/Decapsulate rather than the client having to supply
  `CryptographicDomainParameters`.
- **KEM rekey preserves the key label** — `rekey_and_encapsulate` copies the
  old key's `Name` onto the ML-KEM/hybrid successor, so Locate-by-label follows
  the migration.
- **Label-only keys store their real size** — a key created from a resolved
  policy name (`RSA-2048`, `ECDSA-P384`) now persists that length instead of 0.
- **The KMIP `Name` is the application's identifier and is stored verbatim** —
  the engine never fabricates or rewrites it. A key keeps the same business
  handle across a migration (crypto-agility transparency); the old and new
  objects are told apart by their UID + state + the `supersedes` link, not by
  the name.

### Fixed

- **Sign-rekey now retires BOTH halves of the old key pair.** The transparent
  Sign-side rekey previously deactivated only the private half, leaving the old
  public key `Active`; a subsequent verify that resolved the public key by name
  could pick the stale classical key and reject a valid PQC signature. Both
  halves are now deactivated + supersede-linked, matching the Encapsulate rekey.

### Internal

- Merged the Migration-playground engine work with the classical-KEM
  Encapsulate line: the former in-layer `kmip/src/dh_kem.rs` (in-process
  X25519/X448 DHKEM) was **deleted** in favour of the engine-native classical
  Encapsulate; the duplicated Ed25519 wiring, in-layer hybrid crypto crates
  (`ml-kem` / `x25519-dalek` / `p256` / `x448`), and a duplicate
  Encapsulate-rekey path were dropped in favour of the engine-native versions.

## [0.9.0] — 2026-07-05

Post-quantum hybrid key exchange grows up. This release makes the hybrid KEMs
production-grade and standards-clean, adds X25519/X448 the way KMIP 3.0 actually
models them, lets those keys perform key agreement, and — for the first time —
proves the whole thing interoperates with OpenSSL rather than only with itself.
It also closes a batch of crypto-agility policy bugs where the compliance rules
said one thing and enforced another.

### Added

- **A third hybrid KEM group, SecP384r1MLKEM1024**, joins X25519MLKEM768 and
  SecP256r1MLKEM768 — the higher-security ECDHE-MLKEM group from
  draft-ietf-tls-ecdhe-mlkem.
- **X25519 and X448 as first-class KMIP keys.** You create them the standard
  way — `CryptographicAlgorithm = ECDH` with the curve in a `Cryptographic
  Domain Parameters` attribute (`Recommended Curve = CURVE25519 / CURVE448`),
  exactly as KMIP 3.0 §4.16 specifies. The chosen curve is reported back through
  `GetAttributes`.
- **ECDH key agreement through `DeriveKey`** (`DerivationMethod = Asymmetric
  Key`) for X25519, X448, P-256, and P-384 — the classical keys are now usable,
  not just creatable. The private key never leaves the engine.
- **Ed25519 and ECDH now work end-to-end through KMIP** — `CreateKeyPair` for
  both previously failed; Ed25519 sign/verify and ECDH keygen are wired through.
- **A written CACP policy guide** explaining the crypto-agility policy language,
  the agility workbench, batches, and macros.

### Changed

- **Hybrid keys are now one KMIP object backed by two non-extractable engine
  keys** — one classical, one ML-KEM — instead of a single opaque composite.
  All hybrid cryptography lives in the PKCS#11 engine; the KMIP layer no longer
  carries its own crypto crates (`ml-kem`/`x25519-dalek`/`p256` removed), so
  there is one implementation, not two.
- The hybrid shared-secret **combiner runs through the standard PKCS#11 v3.2
  derive mechanisms** (`CKM_CONCATENATE_BASE_AND_KEY` and the digest/HKDF key-
  derivations) rather than ad-hoc byte handling, so the composition is
  conformant by construction.

### Fixed

- **Crypto-agility policy fail-open bugs.** The compliance policies frequently
  allowed what their text forbade: custom-attribute gates always denied,
  key-pair creation didn't match `[Create]`-gated rules (so CNSA-2.0/FIPS-only
  silently permitted classical RSA/ECDSA keygen), and only some operations
  received size/curve-qualified algorithm names. Nine policies were rewritten
  and the engine's operation-scoping fixed so the rules enforce what they say.

### Security

- **`Get` no longer returns a hybrid private key.** Hybrid private keys are now
  ordinary sensitive, non-extractable engine objects, so `Get`/`Export` refuses
  them through the existing `CKA_SENSITIVE` path — closing a real key-disclosure
  gap where the composite private material was returned in the clear.

### Verified

- **OpenSSL 3.5 interoperability.** New cross-implementation tests drive our
  KMIP Encapsulate/Decapsulate against OpenSSL in both directions for
  ML-KEM-768 and X25519MLKEM768. They confirm the on-the-wire encoding
  (`ek‖x_pub`, `ct_mlkem‖x_eph`) and the combiner order (`ss_mlkem‖ss_x25519`)
  match a reference implementation — the KEMs are interoperable, not just
  self-consistent. (OpenSSL cannot serialize the composite hybrid key, so the
  hybrid is verified via its serializable ML-KEM + X25519 halves, which for a
  pure-concatenation combiner is a full proof.)

## [0.8.0] — 2026-07-03

Closes the 2026-07-01 CACP/KMIP/PKCS#11 gap audit: the policy engine's
fail-open enforcement seams are shut across three phases, the engine gains
hybrid KEM support (X25519MLKEM768 / SecP256r1MLKEM768), several KMIP 3.0 and
PKCS#11 v3.2 conformance gaps are closed, and the Rust engine gets its own
checked-in PKCS#11 v3.2 conformance evidence (previously only the C++ engine
had one, despite CACP shipping on Rust).

### Fixed — policy engine fail-open enforcement seams, Phase 1–3 (Y1–Y22) (2026-07-03)

The CACP gap audit found the compliance policies' YAML frequently said one
thing and enforced another — a class of fail-open bugs, not isolated typos:

- **Y1–Y4 (Phase 1 core)**: custom-attribute gates (`require_custom_attribute`)
  always denied because op handlers never threaded request attrs through to
  storage (Y1); key-pair creation didn't match `[Create]`-gated policies at
  all, so `cnsa-2.0`/`fips-only` silently **allowed** classical RSA/ECDSA
  keygen (Y2); only `Sign` passed size/curve-qualified algorithm names, so
  qualified allow/deny entries elsewhere were dead and a bare `AES` allowlist
  entry was bricked by an `AES-256`-qualified one (Y3); AES/HMAC were
  classified "classical", so `pqc-migration-2030` would have banned
  AES-256 encryption from 2030 (Y4).
- **Y5 / Y14**: `pkcs11-mechanism-lockdown`'s allowlist didn't match real
  requests in either direction — missing key-gen mechanism entries made
  allowlisting them a no-op, and legitimate RSA-PSS/ECDSA signing was denied
  because a `Sign` request canonicalises to a hash-qualified mechanism the
  YAML didn't express as a family. The shipped Encrypt-side substitutions
  were all cross-primitive (RSA/ECDH → ML-KEM), which the Encrypt path
  cannot execute — removed with a Phase-5 deferral note rather than left
  silently broken.
- **Y6**: load-time value lint (`src/policy/lint.rs`) — a typo'd algorithm,
  mechanism, hash, or usage-flag name in a deny-family position previously
  became a silent no-op (fail open); it's now a hard load error. Typos in an
  allow-family position are advisory (over-broad deny) unless strict mode is
  set. `store.save()` now validates strictly, so a typo can never be persisted.
- **Y7**: `Register`/`Import` are now gated by `cnsa-2.0`/`fips-only` alongside
  `Create`/`CreateKeyPair` — a banned algorithm could previously enter the
  keystore out-of-band via those two ops.
- **Y9–Y13 (standards accuracy)**: every cited fact re-verified against its
  authoritative source. `cnsa-2.0` no longer allows HSS/XMSS^MT (CNSA 2.0
  approves only single-tree LMS/XMSS for firmware/software signing);
  `fips-only` now allows all 12 SLH-DSA parameter sets including SHAKE
  variants (FIPS 205 §11 approves both SHA2 and SHAKE) plus Ed25519/Ed448 and
  AES-192; composite signature OIDs corrected to the verified LAMPS IANA arc;
  the `pqc-migration-2030` 2030 hard-stop is now documented as stricter than
  its cited (draft) IR 8547 source.
- **Y16**: `Decrypt` and `SignatureVerify` now populate the policy request's
  mechanism dimension — previously only `Sign`/`Encrypt` did, so hash/mode
  rules gating those two ops (e.g. `fips-hashing`'s `SignatureVerify`
  allowlist) were silent no-ops.
- **Y22**: new op-layer conformance suite (`tests/policy_op_layer.rs`) drives
  real `Create`/`CreateKeyPair` requests through the actual op handlers with
  each shipped policy mounted — the layer where the fail-open bugs actually
  lived, and which no prior test covered.
- Also: batch Undo now correctly reverses a `Sign`-triggered rekey inside a
  batch; `algo_matches` is case-insensitive (a policy authored as `Ed25519`
  no longer silently fails to match `ED25519`); rules can carry a `clause`
  field citing the framework clause they implement; six shipped policy
  presets had their YAML brought back in line with their own descriptions
  (Phase-3 consistency pass).

All 612–619 kmip tests green throughout; no CI changes (this phase runs via
the new local gate, not GitHub Actions — see below).

### Added — hybrid KEM support: X25519MLKEM768 / SecP256r1MLKEM768 (K6) (2026-07-03)

KMIP 3.0 WD19 assigns these two hybrid KEMs codepoints `0x5C`/`0x5D`; the
engine previously rejected both as `InvalidMessage`. A new self-contained
`crate::hybrid_kem` composes ML-KEM-768 with classical ECDH per
`draft-ietf-tls-ecdhe-mlkem`'s (verified) combiner order — ML-KEM-first for
X25519MLKEM768, ECDHE-first for SecP256r1MLKEM768, raw concatenation, no
KEM-layer KDF (callers apply their own, as KMIP already does for plain
ML-KEM). `CreateKeyPair → Encapsulate → Decapsulate` now works end-to-end;
the two names are recognised by the policy value-lint and the wasm
playground (`build_payload`), and the wasm smoke test proves a full
X25519MLKEM768 round-trip through the in-browser bundle. Additive — no
existing path touched. 626 kmip tests + OASIS replay 92/0/10 green.

### Added — per-rule dry-run trace + richer wasm dry_run inputs (WP4b) (2026-07-03)

`Engine::evaluate_traced` returns the decision alongside a per-rule trace
(resolve/deny/pass/skip, built from the real evaluation pass) so the CACP
visual editor's node highlighting reflects actual engine behaviour rather
than a simulated approximation; `evaluate()` now delegates to it, so the
decision path is provably unchanged. The wasm `dry_run` entry point gained
optional `date`, `attrs`, `usageMask`, `activationDate`, and `mechanism`
fields — previously hardcoded to empty/`now`, so temporal, attribute,
usage-mask, and hash/mode/padding/mechanism rules could never be evaluated
by the authoritative verdict. All names resolve through the engine's own
loader tables; absent fields keep prior behaviour.

### Fixed — KMIP 3.0 conformance corrections (K3, K4, K9) (2026-07-03)

- **K3**: `GetAttributes` emitted group membership as the reserved singular
  `Object Group` tag (`0x420056`, absent from the KMIP 3.0 tag registry)
  instead of the strict 3.0 `Object Groups`/`Group Link` (`0x4201b3`)
  representation. Now emits Group Link only; the reserved tag is still
  accepted on input for KMIP-2.x compatibility.
- **K4**: `CreateUser`/`CreateGroup`/`CreateCredential` persisted their
  records as `ObjectType::SecretData` instead of the correct `User`/`Group`/
  credential-subtype values, so `GetAttributes`/`Locate` reported the wrong
  type for these KMIP 3.0 system objects.
- **K9**: corrected stale doc comments claiming Encapsulate/Decapsulate and
  multi-item batching weren't implemented — both are — in the files an
  auditor reads first (`kmip30/ops.rs`, `ops/mod.rs`, `kmip30/message.rs`,
  `CONFORMANCE_REPORT.md`).
- A batch item chained via `$IDPlaceholder` after an earlier item failed
  (producing no UID) surfaced a confusing raw `"$IDPlaceholder" not found`
  error instead of a clear one.

620 kmip tests + OASIS replay 92/0/10 green throughout.

### Fixed — PKCS#11 v3.2 conformance gaps (P1, P4, P5) (2026-07-03)

- **P4**: XMSS keygen only read the vendor `CKA_XMSS_PARAM_SET` attribute,
  ignoring a conformant client's standard `CKA_PARAMETER_SET` (XMSSMT
  already accepted it). Now accepts the standard attribute first and stores
  the param set back under both attributes.
- **P5**: PKCS#11 v3.2 §6.67.4/§6.68.4/§6.69.4 require key generation to
  contribute `CKA_SEED` to the new private key; the random-keygen path hid
  the seed internally, so `CKA_SEED` was absent (only the deterministic path
  set it). The random path now samples the seed explicitly and expands it
  deterministically, enabling spec-conformant seed-based key backup.
- **P1**: `CKM_HASH_ML_DSA`/`CKM_HASH_SLH_DSA` were advertised with
  `CKF_SIGN|CKF_VERIFY` but the sign path doesn't yet parse the parameter
  that selects their pre-hash, so `C_SignInit` succeeded and `C_Sign` always
  failed. Unadvertised until that parsing lands; the hash-specific variants
  (`CKM_HASH_ML_DSA_SHA256`, …) provide the same capability today.

rust 206 tests + Rust PKCS#11 conformance 188/0 green throughout.

### Fixed — wasm rejects unknown algorithm names instead of silently substituting one (H1) (2026-07-03)

`build_payload` silently fell back to AES (for `Create`) or a default
signing keypair (for `CreateKeyPair`) when given a present-but-unimplemented
algorithm name, so the CACP playground's "Run for real" could silently
exercise a different request than the one shown in the UI. A present-but-
unknown name is now a hard error instead of a fallback; the wasm smoke test
covers a `FrodoKEM-1344` probe to prove no object is created.

### Added — Rust engine PKCS#11 v3.2 conformance evidence (WP4.1, P2, T1) (2026-07-03)

The only checked-in compliance artifact (`cpp_compliance_report.md`) targeted
the C++ engine, while CACP ships the Rust engine (`softhsmrustv3`) — Rust
conformance rested on prose, not evidence. Wired the existing (previously
unused) `test_p11_conformance.js` negative-path + KAT matrix against the real
Rust engine: 188 passed / 0 failed across 36 sections, committed as
`RUST_P11_V32_CONFORMANCE_REPORT.md` and available as opt-in
`scripts/local-gate.sh --rust-p11`.

### Added — `scripts/local-gate.sh`: the pre-push validation entry point (WP2.0) (2026-07-03)

Per the 2026-07-01 project directive that new test suites run locally rather
than in GitHub CI, this is the single command that runs them: kmip `cargo
test` plus its `--include-ignored` local-only suites (including the new
op-layer policy conformance tests), the Rust engine's own `cargo test`, the
OASIS KMIP 3.0 replay with baseline and staleness guards (92/0/10), and the
wasm CACP smoke test. `--cpp`, `--acvp-wasm`, and `--rust-p11` add the
slower opt-in suites. Writes a `.gate-ok-<sha>` marker so a pre-push hook can
confirm the gate ran on the current commit.

### Fixed — vendor PKCS#11 type-source ABI correction (WP4.4, H3) (2026-07-03)

The vendor type-source `index.d.ts` declared `_C_MessageSignFinal` with 5
arguments; PKCS#11 v3.2, `pkcs11f.h`, and the actual Rust FFI take only
`hSession`. The hub's vendor copy was already corrected — this fixes the
sync source so the next vendor sync doesn't reintroduce the wrong ABI.

## [0.7.0] — 2026-07-02

This release consolidates the KMIP / crypto-agility hardening wave: the KMIP server
gains a real admin API, metrics, and audit streaming; the PKCS#11 and KMIP edges
fail closed; the Rust engine reaches full PKCS#11 v3.2 conformance; and the KMIP
wire format is validated against the OASIS conformance suite. It is the version now
consumed by the pqctoday-sandbox 0.5.0 dev-sandbox (whose KMIP/CACP sample and
per-language HSM-backed samples run against this engine and its `pqctoday-kmip-client`).

### Added — three new crypto-agility policies: auto-migrate-on-use, pkcs11-mechanism-lockdown, bsi-tr-02102 (2026-06-26)

Three bundled policy presets for the CACP policy engine:

- **`auto-migrate-on-use`** — transparently upgrades a classical key/algorithm to
  its PQC successor the first time it is used.
- **`pkcs11-mechanism-lockdown`** — restricts the PKCS#11 mechanism surface to an
  explicit allow-list (deny-by-default).
- **`bsi-tr-02102`** — a preset aligned to the BSI TR-02102 cryptographic
  recommendations.

### Added — in-browser KMIP batch entry point (`run_batch`) (2026-06-26)

The WASM bundle gains `run_batch` — a real on-the-wire KMIP batch entry point, so
the in-browser playground can submit a batched `RequestMessage` and decode the
batched reply through the same codec the server uses.

### Added — fail-closed hardening of the PKCS#11 / KMIP edges; ACVP hook opt-in (2026-06-21)

The PKCS#11 and KMIP boundaries now **fail closed** (reject on any ambiguous or
unsupported input rather than degrading silently), the ACVP test hook is now
**opt-in** instead of always-compiled, and dead code was removed.

### Added — NIST ACVP KAT coverage for HashML-DSA / HashSLH-DSA pre-hash variants; C++↔Rust dual-engine cross-check (2026-06-21)

- NIST ACVP known-answer-test vectors now cover the added **HashML-DSA** and
  **HashSLH-DSA** pre-hash signature variants.
- The C++↔Rust dual-engine cross-check (both engines must produce identical
  output) was extended to **ML-DSA, SLH-DSA, and ML-KEM**.

### Added — KMIP server: RESTful admin API v1 + OpenAPI 3.1, Prometheus metrics, audit→SIEM streaming, self-minted admin certs (2026-06-19)

The `pqctoday-kmip` server gained its operational control/observability surface:

- **A1+A2 — RESTful admin API v1 + OpenAPI 3.1 spec** for the cryptopolicy-manager.
- **D1 — Prometheus `/metrics`** scrape endpoint on **:9095**.
- **D2 — audit → SIEM**: live audit streaming via **SSE**, **syslog (UDP)**, and
  **OTLP/HTTP** exporters.
- **C0 — `--init-certs`**: the server now mints its own admin mTLS certificates on
  first start, so no externally-supplied cert material is needed.

### Fixed — C++ ChaCha20-Poly1305 full AEAD round-trip + spec CKA_VALUE_LEN (2026-06-15)

`CKM_CHACHA20_POLY1305` was bolted onto the GCM AEAD path with several GCM-only /
AES-shaped gates left unadjusted, so an encrypt→decrypt round-trip failed and key
generation rejected the spec-mandated template attribute. Four scoped fixes, all
in the C++ engine; native `p11_v32_compliance_test -c all` stays **315 / 0 / 0**
and the hub dual-engine ACVP matrix is fully green (C++ 54/54, Rust 55/55). The
1452-case KMIP interop + KAT replay stays **15/15**.

- **`P11Objects.cpp` — register `CKA_VALUE_LEN` on `P11ChaCha20SecretKeyObj`.**
  PKCS#11 v3.2 §6.58.2 Table 254 defines it for ChaCha20; without it
  `C_GenerateKey` rejected the keygen template with `CKR_ATTRIBUTE_TYPE_INVALID`.
  Registered `ck2`-only (NOT `ck3`) — ChaCha20 is fixed 256-bit so the attribute
  is OPTIONAL for keygen (the AES default `ck2|ck3` would wrongly make it
  mandatory and break the conformance suite's keygen test). `P11AttrValueLen`'s
  constructor now takes its checks as a parameter (default `ck2|ck3`, so AES /
  generic-secret are unchanged).
- **`crypto/SymmetricAlgorithm.cpp` `decryptUpdate`** — buffer the ciphertext into
  `currentAEADBuffer` for `CHACHA_POLY1305` too (was GCM-only); otherwise the
  buffer is empty and `decryptFinal` cannot locate the tag →
  `CKR_ENCRYPTED_DATA_INVALID`.
- **`crypto/OSSLEVPSymmetricAlgorithm.cpp` `decryptUpdate`** — defer plaintext and
  withhold the tag for `CHACHA_POLY1305` too (was GCM-only).

GCM and all non-ChaCha20 paths are untouched (changes are strictly
`CHACHA_POLY1305`/ChaCha20-scoped). AES-GCM in the conformance harness is
decrypt-KAT-only, so the AEAD encrypt+round-trip path was exercised only by
ChaCha20 — which is why these defects were latent.

### Fixed — softhsmrustv3 native PKCS#11 v3.2 C-ABI compliance: 28 → 315 PASS / 0 FAIL (2026-06-15)

The Rust engine's C ABI (`rust/src/ck_abi.rs` + `ffi.rs`) was architecturally
32-bit/WASM-shaped — it marshaled every attribute template and `CK_MECHANISM`
(and nested param structs) as `u32` triples and reconstructed pointers from
`u32`. On native 64-bit this truncated pointers (`CKR_FUNCTION_FAILED`/heap
corruption), so `p11_v32_compliance_test -c all` scored only **28 PASS**. The
validated KMIP/ACVP path was unaffected (it bypasses the C ABI via
`softhsmrustv3::native::*`). Re-plumbed to native width and wired the
remaining functionality to **315 PASS / 0 FAIL / 0 SKIP — byte-for-byte identical to the C++ engine**, on the isolated
branch `feat/cabi-native-64bit`, with the **1452-case KMIP interop + KAT replay
staying 15/15** as the gate after every commit.

- **Width re-plumb (`u32 → usize`).** Portable: `usize` == `u32` on wasm32,
  `u64` on native; nested C structs read at `size_of::<usize>()` offsets so the
  same code is correct on both. Covers templates, `CK_MECHANISM`/params,
  `store_ulong` (native CK_ULONG width — fixes `C_FindObjects` byte-exact
  matching), HKDF/PBKDF2/SP800-108/GCM/ECDH/RSA-PSS/auth-wrap param structs, and
  the `C_GetAttributeValue` length write-back (`CK_UNAVAILABLE_INFORMATION` =
  `usize::MAX`).
- **Crypto wired through the C ABI:** X25519/X448 ECDH derive, AES-CBC(-PAD) key
  wrap, ChaCha20 keygen, AES-CMAC SP800-108 PRF, RIPEMD-160 digest+HMAC,
  SHA3-384-RSA (PKCS#1 v1.5 + PSS), raw `CKM_RSA_PKCS` sign/verify, the four
  dual-function ops, ML-DSA/SLH-DSA/EdDSA multi-part, HSS/LMS keygen+sign (with
  `CKA_HSS_KEYS_REMAINING` decrement), and XMSS^MT keygen/sign/verify (worked
  around an `xmss 0.1.0-pre.0` serialized-key OID round-trip bug).
- **Conformance behaviors:** keygen `CKA_KEY_TYPE`-vs-mechanism validation
  (`CKR_TEMPLATE_INCONSISTENT`), `CKA_PUBLIC_KEY_INFO` (SPKI) on private PQC
  keys, `CKA_UNIQUE_ID` as a 36-char UUID, RSA-PSS hashAlg validation,
  generic-secret KCV via **SHA-1** (not SHA-256), `CKF_ASYNC_SESSION` rejected
  with `CKR_SESSION_ASYNC_NOT_SUPPORTED`, RSA private-component sensitivity.
- **Function exports:** all `C_*` are now exported as `#[unsafe(no_mangle)]`
  symbols (standard PKCS#11 module behavior), lighting up the async,
  session-cancel, ML-KEM encapsulate/decapsulate, authenticated-wrap, and v3.0
  message-based (`C_MessageSign*`/`C_MessageEncrypt*`) APIs.
- **Constants:** every `CK*` value added was verified against the normative
  `src/lib/pkcs11/pkcs11t.h`. XMSS^MT keygen now exposes the standard
  `CKA_PARAMETER_SET` (0x61d), not only the legacy vendor attribute.
- **Tests:** in-process `cargo test --lib` restored to green (201/0) — the old
  `[u32;3]` test scaffolding (which SIGSEGV'd against the now-usize ABI) was
  converted to `[usize;3]`.
- **Not merged to `main`.** The validated checkout's `rust/` tree is unchanged;
  full per-commit table and rationale in `rust/CK_ABI_NATIVE_COMPLIANCE_PLAN.md`.
### Added — KMIP request-wire encoder + OASIS bidirectional conformance gate; policy/store/persistence hardening (2026-06-20)

The CACP engine could already **read** KMIP requests and **write** responses (the
server halves) but could not **write** requests. This batch adds the missing
mirror and tightens the policy/store/persistence layers around it. Full kmip
suite green: **492 lib tests + integration suites** (incl. the new OASIS
round-trip and spec-crosscheck gates).

- **F-6 — `encode_request_message` (client-side TTLV request encoder).** The
  byte-for-byte mirror of the request decoder, so the Rust→WASM playground can
  act as an in-browser KMIP client: encode a typed `RequestMessage` → hand the
  bytes to the in-process server → decode the reply. The encoder returns `None`
  for any header field / operation payload it cannot yet emit, so callers surface
  the gap instead of shipping wrong bytes. Typed decode stays intentionally lossy,
  so the guarantee is decode-stability (`decode(encode(decode(x))) == decode(x)`),
  not raw byte-identity.
- **OASIS conformance gate** — the 95 in-repo OASIS KMIP 3.0 *mandatory* cases
  now run as a permanent bidirectional test (`oasis_request_roundtrip`,
  `oasis_typed_decode`, `spec_crosscheck`): round-trip every operation **plus**
  byte-exact-vs-OASIS for every operation the corpus covers, validating both the
  new request-encode and the existing response-encode.
- **F-2 — algorithm-default resolution made order-independent.** Defaults now
  resolve in a dedicated Pass 0 *before* substitutions, so a substitution always
  operates on the defaulted value regardless of the order defaults and
  substitutions appear in a policy.
- **F-5 — AEAD / RSA-PSS parameters flow through the policy.** Crypto-parameter
  rules now carry `mask_generator` (MGF), `tag_length` (AEAD auth tag), and
  `salt_length` (PSS salt), wired through sign / encrypt.
- **S-10 — lifecycle-FSM parity across store backends.** `MemoryStore` (the
  default and WASM backend) now enforces the §3.4 state-transition FSM at the
  store layer, at parity with `SqliteStore`; illegal transitions (e.g.
  `Active→PreActive`) are rejected rather than silently accepted, and
  initial/original-creation dates are immutable across updates.
- **D-1 — full-record persistence.** `ObjectRecord` is now serde-serialisable
  (with a `UsageMask` bits adapter) for complete metadata round-trips.

### Removed — legacy `kmip/pykmip/` Python client (2026-06-20)

The hand-rolled `pykmip/` sandbox-dev client is replaced by the packaged
`kmip/python-client/` (`pqctoday_kmip`, 38 unit tests + wheel smoke check).
Downstream references (sandbox docs / UI labels / proxy) updated to match.

### Added — mlxpqc: standalone ML-DSA-65 Metal acceleration benchmark (2026-06-17)

New self-contained `mlxpqc/` subfolder — a small, **independent** research/benchmark
tool for GPU-accelerated ML-DSA-65 on Apple Metal. It does not touch the softhsm
library or the hub; it is reference ML-DSA code + a Metal port + benchmarks, with
its own `NOTICE.md`/`LICENSE`. The Apple corecrypto reference (`arm/`) is
`.gitignore`d — its license forbids redistribution, so it is never committed.

### Fixed — pkcs11-provider no longer crashes the host at process exit (2026-06-17)

A program that loads softhsmv3 as an OpenSSL provider (our pkcs11-provider) could
**segfault at process exit** — intermittently, about two in three `openssl req`
ML-DSA signing runs. The signing itself always succeeded and the certificate was
written; the crash came afterwards, during OpenSSL's `atexit` cleanup, so it
showed up as a non-zero exit code on an otherwise-good operation.

Root cause was a C++ **static-destruction-order** problem, not the crypto.
OpenSSL's `OPENSSL_cleanup` tears the provider down and calls back into the
module (`C_CloseSession`, `C_Finalize`) *after* softhsm's global singletons had
already been destroyed by C++ static destruction — dereferencing freed memory
(`HandleManager::getSessionShared`), and later a NULL OpenSSL RAND lock.

- **`LeakingPtr`** (new — `src/lib/common/LeakingPtr.h`) replaces the
  `std::unique_ptr` singletons (`SoftHSM`, `MutexFactory`, `OSSLCryptoFactory`,
  `SecureMemoryRegistry`). Its destructor does not free, so the module outlives
  C++ static destruction and stays valid for OpenSSL's late callbacks; `reset()`
  still frees, so `C_Finalize`/fork do **not** leak during normal operation.
- **`C_Finalize` process-exit guard** (`SoftHSM_slots.cpp`): an `atexit` sentinel
  registered in `C_Initialize` (which runs before OpenSSL's cleanup) lets
  `C_Finalize` skip OpenSSL-touching teardown (RAND / EVP / provider unload)
  during exit, where those globals are already gone.

Verified: **20/20 clean** `openssl req` ML-DSA certificate generations, was 4/6
crashing. Long-running servers (`s_server`) were never affected.

### Added — PQC tooling forks: step-ca, cosign, osslsigncode (ML-DSA, HSM-backed) (2026-06-15)

Three strongSwan-style fork patches (each `<tool>-pqc.patch` + a
`docs/<TOOL>_PQC_FORK.md` finish plan), consolidated on `feat/pqc-tooling-forks`
(PR #114) and validated end-to-end in the `pqc-network` Linux image. Upstreams
are unmodified in-tree; the patch is the source of truth.

- **step-ca** (smallstep/certificates v0.30.2) — `step-ca-pqc.patch`: SoftCAS
  issues a fully post-quantum ML-DSA-44/65/87 chain (FIPS 204; a hand-assembled
  TBSCertificate + SubjectPublicKeyInfo work around Go's lack of an ML-DSA OID).
  The issuing key is HSM-resident in softhsmv3 (non-extractable,
  `C_Sign(CKM_ML_DSA)`) via a new in-repo `mldsahsm` KMS, and a running `step-ca`
  server boots on it serving HTTPS + ACME. (Sandbox scenario 18.)
- **cosign** (sigstore/cosign v3.0.6) — `cosign-pqc.patch`: real
  `sign-blob` / `verify-blob` / `generate-key-pair` with ML-DSA-65, key either
  HSM-resident (`mldsa-pkcs11:` → softhsmv3) or in-process (cloudflare/circl).
  Transparency-log upload left off (Rekor has no ML-DSA entry type yet).
  (Sandbox scenario 34.)
- **osslsigncode** (mtrojnar/osslsigncode 2.13) — `osslsigncode-pqc.patch`:
  ML-DSA Authenticode PKCS#7 **sign and verify** over OpenSSL 3.6 native ML-DSA,
  including a content-binding (`messageDigest`) fix found while building the
  verify side. (Sandbox scenario 17.)

Honest boundaries documented per fork: no Microsoft PQC Authenticode profile
(Windows won't trust ML-DSA-signed PEs), Rekor PQC support pending, and Go/LibreSSL
clients cannot verify ML-DSA chains (OpenSSL ≥ 3.5 can).

### Added — cryptopolicy-manager `GET /audit` (three-plane log inspection) (2026-06-14)

The admin facade gains `GET /audit?limit=N`, returning the in-memory `RingSink`
snapshot (the p1 policy / p2 KMIP / p3 PKCS#11 audit trail, newest last) as
JSON over the same mTLS interface. This is the "inspect logs" data source for
the dev-sandbox UI: a `pykmip`-driven op shows up as p1 `PolicyDecided` +
p2 `KmipRequestReceived`/`KmipResponseSent` + p3 `Pkcs11Call`, all correlated
by `correlation_id`. `serve_admin` now takes the `RingSink`; unit test added.

### Added — cryptopolicy-manager: quantum-safe-mTLS HTTP policy-admin facade (2026-06-14)

The W4 server-side admin facade for the crypto-agility plane (`kmip/cryptopolicy-manager/`),
enabled with `--admin-listen`. A JSON HTTP API over the existing `PolicyStore`
so out-of-band tooling (the dev-sandbox policy-management UI) can list / load /
validate / dry-run / save / **activate** crypto-agility policies on the
**running** server — never on the KMIP surface (separation of duties; there is
no KMIP "reboot/reload" op, and inventing one would breach that boundary).

- **In-process, live hot-swap.** Compiled into the `pqctoday-kmip` crate via a
  `#[path]` module; the server spawns the admin listener with a clone of the
  live `policy::Engine` (`Arc<RwLock>` inside), so `POST /policies/{name}/activate`
  changes the policy the KMIP dispatcher enforces on the very next request —
  no restart.
- **Quantum-safe mTLS.** `X25519MLKEM768`-only key exchange (ML-KEM-768 hybrid,
  TLS 1.3) via the rustls **aws-lc-rs** provider (the KMIP listener's `ring`
  default is untouched), plus **required client certificates**. Client/server
  certs stay classical (ECDSA/Ed25519) — rustls 0.23 has no ML-DSA *certificate*
  support, so the quantum-safety is in the session KEX (harvest-now-decrypt-later
  resistance), documented as such.
- **Routes:** `GET /policies`, `GET /policies/{name}` (incl. raw YAML for an
  editor), `GET /active`, `POST /validate` (line/col errors for live lint),
  `POST /dry-run`, `PUT /policies/{name}`, `POST /policies/{name}/activate`.
  Activations are audited with the mTLS client-cert CN
  (`admin: LIVE policy activated name=… by cn=…`).
- New server flags: `--admin-listen`, `--admin-tls-cert/key`, `--admin-client-ca`
  (mTLS, requires `--policy-dir`). rustls gains the `aws_lc_rs` feature.

Verified manually against an OpenSSL 3.6.2 client: `Negotiated TLS1.3 group:
X25519MLKEM768`, certless client rejected, all seven routes correct, live
activation reflected immediately in `GET /active`. Unit tests cover the router
+ the PQC-mTLS config build; KMIP suite 477 tests green.

### Added — KMIP PQC interop (full 1452 byte-exact) + crypto-policy completeness + sandbox-dev client (2026-06-14)

Three PRs completing the crypto-agility layer's interop claim and its first
integration. KMIP suite 472 tests green throughout; OASIS replay held at 92/0/10.

- **Crypto-policy completeness** (`3dc86e1`, PR #107). W2: Encrypt now applies a
  policy-forced `Decision.cp_override` (mechanism-parameter *forcing*, not just
  gating); the keyless Hash op is policy-gated (`hash_algorithm_allowlist`); the
  canonical `CKM_*` map expanded (SHA-2/3 hashes, ECDSA-SHA3, EdDSA, ChaCha20,
  KWP, KDFs); confirmed `CKM_KMAC_*` is vendor-defined (OASIS v3.2 standardises
  no codepoint). Closes W2 of `CRYPTO_POLICY_GAPS_IMPLEMENTATION_PLAN.md`.
- **OASIS KMIP 3.0 PQC interop — 1452/1452 byte-exact through the live server**
  (`9626e6a`, `46e2f8c`, `c7c907f`, PR #108). W1/I4: the full OASIS PQC interop
  set (keygen, encapsulate/decapsulate, sign/verify across ML-DSA 44/65/87,
  ML-KEM 512/768/1024, all 12 SLH-DSA parameter sets) now replays **byte-exact**
  through the real `pqctoday-kmip` server over TLS. Taught the replay codec the
  KMIP 3.0 WD19 PQC tags + `SeedPrivateKey` KeyFormatType (`0x18`) +
  Encapsulate/Decapsulate ops, with per-test port cycling for large local
  sweeps. Server side: the ML-KEM shared secret is served as
  `SecretDataType=Seed` in a 2-child KeyBlock, born `PreActive`; keygen serves
  `Get` of `SeedPrivateKey` (`{Seed, Key}`) + `Raw` via born-extractable seeded
  keygen (`generate_{ml_dsa,ml_kem,slh_dsa}_keypair_from_seed_extractable`) gated
  by the KMIP `Extractable` attribute; `Get` resolves the engine handle by
  PKCS#11 class. New `KMIP PQC Interop Replay` CI job over a vendored
  42-transcript subset (`kmip/conformance/pqc_corpus/`); the full 1452-case set
  stays unvendored (`KMIP_REPLAY_CORPUS=<dir>`).
- **pykmip sandbox-dev client + ML-KEM ops through the policy engine** (PR #109).
  First sandbox-dev integration: a Python KMIP client (`kmip/pykmip/`) that
  drives the agile server and a correlator that renders the `--audit-log` as
  per-request three-plane trails (p1 policy / p2 KMIP / p3 PKCS#11). Building it
  surfaced + fixed two findings in the WD19 ML-KEM ops: Encapsulate/Decapsulate
  now resolve the engine handle by PKCS#11 class (a `CreateKeyPair` pair shares
  one CKA_ID → the bare lookup hit the wrong half →
  `CKR_KEY_FUNCTION_NOT_PERMITTED`), and they now route through the Plane-1
  policy engine (emit a p1 decision + enforce allow/deny) instead of bypassing
  it — closing a crypto-agility blind spot for KEM operations.

### Added — KMIP 3.0 coverage Phase 2: implementable spec-surface gaps (2026-06-13)

Closes the implementable spec-surface gaps from `kmip/docs/COVERAGE_GAP_PLAN.md`,
on top of Phase 1's CI-gated safety net. OASIS replay held at 92/0/10 throughout;
kmip suite 554 tests green.

- **P2.4 — spec-correct result reasons** (`31421ca`). Added emit paths for
  Wrapping Object Not Found / Archived / Destroyed (on Get/Register wrap KEK
  resolution) and Circular Link Error (self / direct-reciprocal Link mutation),
  each with negative tests. MissingInitializationVector and Constraint Violation
  deferred (the former's reachable condition is corpus-pinned to InvalidMessage;
  the latter has no enforcement site without inventing a feature).
- **P2.1 — Object Group + group-membership Locate** (`83533da`). Multi-valued
  Object Group attribute stored at Create/Register; Locate filters by group. The
  capability behind the 2 SASED-M-3/TL-M-3 precondition transcripts (which stay
  SKIP due to hermetic cross-transcript isolation, now with the filter
  implemented + e2e-tested). Also fixed a P2.4 over-match where the circular-link
  check wrongly flagged legitimate inverse link pairs (Next/Previous,
  Public/Private), which had deterministically broken AX-M.
- **P2.5 — ML-KEM through the KMIP op surface + AES-XTS status** (`807635d`).
  ML-KEM encap/decap now exercised through the dispatcher Encrypt/Decrypt path
  (512/768/1024 round-trip shared-secret recovery + tampered-ct negative + FIPS
  203 implicit rejection), not just the engine bridge. AES-XTS confirmed
  engine-unsupported → honest UnsupportedCryptographicParameters (0x3e), tested.
  Corrected the audit's mislabel: the AX-M profile is AES key-wrap + rotation
  links, not AES-XTS.
- **P2.2 — Validate operation** (`47923fb`). §6.1 certificate-chain Validate via
  real `x509-parser`+`ring` (parse + validity-date + issuer/subject chain-link +
  signature verification where the issuer is available), with an honest
  Valid/Invalid/Unknown contract — never a false Valid. Moved into
  HANDLED_OPERATIONS.
- **P2.3 — Certify / Re-certify: a PQC-capable certificate authority**
  (`75083d1`, `fa74831`). Implements §6.1.6 Certify and §6.1.50 Re-certify
  (reversing the prior KMIP-as-CA out-of-scope decision). Parses PKCS#10 CSRs
  (rcgen), builds the TBSCertificate via `x509-cert` with arbitrary
  AlgorithmIdentifiers, and signs it in the engine via `native::sign` for RSA,
  ECDSA (raw r‖s → DER `Ecdsa-Sig-Value`), **and ML-DSA** (id-ml-dsa-44/65/87) —
  the CA private key never leaves the engine, and ML-DSA-signed certs are
  issuable (rcgen alone cannot). CA key designated by config; Re-certify
  recomputes validity from Offset + sets Replaced/Replacement links. The CA cert
  carries BasicConstraints CA:TRUE + KeyUsage keyCertSign per RFC 5280.
  **External cross-check**: `openssl_cert_crosscheck.rs` validates issued certs
  with an independent OpenSSL 3.6 toolchain — `openssl x509 -text` parses the DER
  and confirms the AlgorithmIdentifier (incl. `ML-DSA-65`), and `openssl verify`
  independently confirms the CA signature our engine produced for all three
  algorithms (the ML-DSA-65 signature verified by a separate FIPS-204
  implementation). Cert format confirmed consistent with the hub playground's
  PQC OIDs where they overlap.

### Added — KMIP 3.0 coverage Phase 1: test rigor & regression safety net (2026-06-13)

Closes the test-rigor gaps found by the KMIP 3.0 spec-coverage audit (see
`kmip/docs/COVERAGE_GAP_PLAN.md`). Four slices, no behavior change except one
spec-correctness FSM fix the new exhaustive matrix surfaced.

- **CI-gate the OASIS conformance replay** (`2adc4df`). New `kmip-conformance`
  CI job builds the release server, runs the 102-transcript replay, and fails on
  `FAIL>0` / `PASS<92` / skip-set drift. Fixed a harness bug where
  `dispatcher_replay.py main()` returned 0 unconditionally regardless of FAILs —
  exactly why the 92→89 Locate regression shipped past manual runs. Added a
  report-staleness guard that fails CI if the committed `REPLAY_REPORT` differs
  from a fresh run (timestamp-normalized), so the checked-in report can no
  longer go stale and hide a regression. The replay is now a real gate, not a
  manual step.
- **Execute the NIST/ACVP KAT vectors** (`ef2289c`). The `kat/*-acvp.json`
  vectors were checked in and manifest-hashed but never run (the consumer
  `tests/acvp_roundtrip.rs` the README referenced did not exist). New
  `acvp_roundtrip.rs`: 17 manifest-integrity-gated known-answer tests driving
  `softhsmrustv3::native` byte-exact against published NIST outputs — SHA2/SHA3,
  HMAC/KMAC128, AES-CBC/CTR/GCM/KW, RSA-PSS/OAEP, ECDSA P-256/384/521, Ed25519,
  ML-KEM 512/768/1024 decap, ML-DSA 44/65/87 sigVer, SLH-DSA. Turns crypto
  coverage from self-consistency round-trips into published-known-answer
  correctness. A no-orphan guard fails if any `kat/` vector is neither consumed
  nor explicitly listed unconsumed (4 deferred for missing engine primitives:
  AES-CMAC, HKDF, Ed448, composite-sigs). Surfaced two corpus defects honestly
  (a truncated KMAC256 vector; generator-specific SLH-DSA sigGen).
- **Full-round-trip e2e for the 18 corpus-uncovered ops** (`d6dc53e`).
  `op_coverage_e2e.rs`: real-engine e2e for Archive/Recover, Deactivate,
  Import/Export, Set/AdjustAttribute, DeriveKey, ReKey(+KeyPair),
  GetUsageAllocation, GetConstraints, SetDefaults, SetEndpointRole,
  DiscoverVersions, Ping, Login/Logout — each asserting a substantive outcome
  (state, material bytes, links, error reason), not just success. Plus a
  coverage meta-test asserting every one of the 49 `HANDLED_OPERATIONS` has a
  covering test, so a new op can't ship uncovered.
- **Exhaustive 6×6 object-state transition matrix + FSM fix** (`352effc`). The
  matrix (all 36 `(from,to)` cells vs the §3.2 diagram / §6.1.19) found
  `State::can_transition_to` allowed two edges the spec forbids: **Active→
  Destroyed** (§6.1.19: destroy only from Pre-Active/Deactivated) and
  **PreActive→Deactivated** (no §3.2 edge). Latent — the Destroy/Deactivate op
  handlers already gated these — but the predicate contradicted both the spec
  and its own handlers. Both edges removed, the tests that encoded them
  corrected, IMPLEMENTATION_PLAN §3.4 updated; matrix passes 36/36 as the
  regression guard. OASIS replay unchanged at 92/0/10.

### Fixed — KMIP Locate orphan filter regressed OASIS conformance 92→89 (2026-06-13)

A conformance-harness accuracy/completeness audit found `main` was at **89 PASS
/ 3 FAIL**, not the claimed 92/0 — a regression hidden by a stale
`conformance/REPLAY_REPORT.md` (a 1-test partial run). The Phase 7b.1 "Locate
orphan filter" (`9176662`) dropped every Locate result whose PKCS#11 handle was
absent from the engine, including legitimately **store-only** objects (Raw AES /
cert / secret-data Registers that are never engine-imported) — so a freshly
Registered key vanished from its own Locate (BL-M-1/4/14: empty payload where a
UniqueIdentifier was expected). The filter now keys on `ObjectRecord.key_material`:
store-backed objects (`Some`) stay locatable; only true engine-only orphans
(`None` + missing handle) are hidden, preserving the persistent-store/volatile-
engine guard the filter was written for. Replay restored to **92 PASS / 0 FAIL /
10 SKIP**; `REPLAY_REPORT` regenerated from a full run.

Audit findings (no code change, recorded for accuracy): the replay harness is
sound — it drives the real compiled server over TLS with exact tree-wise
comparison and no error-as-PASS path, and all 10 SKIPs are legitimate
(5 deprecated DES/3DES/DSA, 2 cross-transcript precondition, 3 mutually-exclusive
RNG policy variants). The checked-in corpus is the **complete** official OASIS
KMIP 3.0 package (102/102 transcripts, 1234/1234 messages, byte-identical). Two
honest scope limits: (1) crypto outputs (signature/ciphertext/MAC/digest) are
placeholder-bound, not KAT-verified — the claim is protocol/structural/status
conformance, not cryptographic-correctness; (2) the replay is **not CI-gated**,
which is how this regression slipped in — wiring it is recommended follow-up.

### Fixed — C++ engine: token encrypt/decrypt hardening + C++17 enforcement (2026-06-13)

A security hardening sweep over all 111 `Token::encrypt`/`decrypt` call sites in
`src/lib`, closing the round-6 bug *class* in the pre-existing key-serialization
paths (from the H1 file-split) rather than one bug at a time. Commit `5e1183e`;
compliance suite 315 PASS / 0 FAIL / 0 SKIP, ctest 8/8.

- **Every discarded return now handled.** 45 bare-statement `encrypt`/`decrypt`
  sites (RSA/EC/EdDSA/ML-DSA/ML-KEM/SLH-DSA/AES/generic-secret keygen, ML-KEM
  encap/decap, PBKD2 derive, set\*PrivateKey unwrap helpers, BIP32 derive, and
  two RSA-AES-KW unwrap decrypts) were ignoring the bool return — on an
  encryption failure they would commit empty/garbage key material. Each now
  folds into the in-scope `bOK` flag (aborting the transaction with cleanup) or
  returns `CKR_GENERAL_ERROR`, so a failed `encrypt`/`decrypt` aborts the
  operation instead of producing a silently corrupt key.
- **The class is now unrepresentable.** `Token::encrypt`/`decrypt` and the
  underlying `SecureDataManager::encrypt`/`decrypt` are marked `[[nodiscard]]`,
  so an ignored return is a compile error — the bug cannot be reintroduced.
- **C++17 is now actually enforced.** `cmake/modules/CompilerOptions.cmake` had
  been forcing `-std=c++11`, silently overriding the top-level C++17 setting the
  project (and CLAUDE.md) assumes — which is why `[[nodiscard]]` had no effect
  engine-wide. Corrected to C++17; full rebuild clean, all suites green.

### Fixed — C++ engine round 6: review-confirmed bugs (2026-06-13)

A high-effort code review of the round 4–5 changes confirmed four bugs, two
of them introduced by this branch's own fixes. All resolved in commit
`94532bc`; compliance suite 308 → **315 PASS / 0 FAIL / 0 SKIP**, ctest 8/8.

- **Digest dual-op NULL-deref (crash/DoS), introduced by R5-2.** In a §5.13
  dual op (`C_EncryptInit` + `C_DigestInit`), finalizing the digest half first
  freed `digestOp` but left the session's `operation` stale at
  `SESSION_OP_DIGEST` (the cipher partner survived), so a following
  `C_DigestUpdate`/`C_Digest` dereferenced a NULL op. Fixed at the root:
  `Session::endOpFamily` now tracks both dual-op families and advances
  `operation` to the surviving partner instead of leaving it stale; plus
  defense-in-depth NULL guards on `C_Digest`/`C_DigestUpdate`/`C_DigestKey`.
- **Unchecked `token->encrypt()` → silent private-key corruption, introduced
  by the V-13 fix.** `token->encrypt()` returns `false` (wiping its output) on
  RNG/AES failure without throwing; several keygen sites committed the empty
  result as a private `CKA_VALUE`, yielding a key that fails only at first use.
  The return is now checked at the HSS/XMSS keypair site (both halves torn
  down + `CKR_FUNCTION_FAILED`) and the five KDF/unwrap sites. (~30 further
  discarded-return sites in pre-existing upstream serialization paths are noted
  for a separate hardening pass.)
- **StatefulSign two-call-convention violation.** A `C_Sign(pSignature=NULL)`
  size query computed and then discarded the full stateful signature. It now
  answers from the known signature length (`hss_get_signature_len_from_working_key`
  / parsed OID `sig_bytes`) without signing; the no-leaf-burn-on-too-small
  guarantee and mutex/commit ordering are preserved.
- **Unique-id migration robustness.** The 0x17→0x4 `CKA_UNIQUE_ID` migration is
  now best-effort: a read-only / write-refusing store no longer fails object
  `init()`; the in-memory id is retained.

### Fixed — C++ engine PKCS#11 v3.2 compliance, round 4 (2026-06-12)

Full v3.2 remediation of the C++ `src/lib/` engine, which rounds 1–3 had
scoped out (rust was the focus). Driven by
`docs/compliance-audit-cpp-pkcs11-v3.2-2026-06-12.md`; six commits on branch
`fix/cpp-pkcs11-v3.2-compliance` (G1 `74fa6f3`, G2 `6ee89ed`, G3 `11d7c56`,
G4 `0e00701`, G5 `4c6bf74`, Part-A `520bff4`).

- **G1 — 4 criticals (security):** reject zero-length IV/nonce
  (`CKR_MECHANISM_PARAM_INVALID`) and remove the OSSL all-zero-IV fallback for
  GCM/ChaCha20-Poly1305 (catastrophic nonce reuse); enforce the
  ChaCha20-Poly1305 12-byte nonce and check `SET_IVLEN`; heap-size the
  XMSS/XMSSMT signature buffer to fix a stack-buffer overflow on large C_Sign;
  `CKM_RIPEMD160` now returns `CKR_MECHANISM_INVALID` instead of silently
  computing SHA-1; HSS/XMSS private `CKA_VALUE` is now token-encrypted like
  every other private key; stateful sign serialized with state committed before
  the signature is released (leaf-reuse race).
- **G2 — mechanism table:** ML-DSA/SLH-DSA `C_GetMechanismInfo` report
  public-key byte sizes (1312/2592, 32/64); advertise↔dispatch reconciled
  (bare `CKM_CHACHA20` wired, `RIPEMD160_HMAC`/Keccak-256 dropped, raw RSA-PSS /
  MD5 / SHA3-384-RSA / X25519/X448/BIP32-derive reconciled); ChaCha20 keygen no
  longer mislabels keys as AES; `CKF_MESSAGE_*` advertised where the message API
  dispatches.
- **G3 — keygen/template validation:** mismatched `CKA_KEY_TYPE` →
  `CKR_TEMPLATE_INCONSISTENT`; missing `CKA_PARAMETER_SET` →
  `CKR_TEMPLATE_INCOMPLETE` (no more silent ML-DSA/ML-KEM/SLH-DSA defaults);
  XMSSMT keygen and sign (0x4036→0x4037 stale literal) now reachable;
  `CKA_HSS_KEYS_REMAINING` reports the real 2^h leaf count; AES-CBC/CBC-PAD wrap
  is real CBC encryption with the caller IV (not disguised AES-KW).
- **G4 — return-code precision:** `CKR_WRAPPED_KEY_INVALID` on unwrap integrity
  failure; spec-correct `C_SessionCancel` (flags==0 no-op, ignore-unmatched,
  honor `CKF_MESSAGE_*`/FIND); one-shot-after-Update → `CKR_OPERATION_ACTIVE`
  incl. the missing `C_Digest` guard; `C_WrapKeyAuthenticated` sets the length on
  `CKR_BUFFER_TOO_SMALL`; `C_GetSessionValidationFlags` gates init+session;
  `pInitArgs->pReserved != NULL` → `CKR_ARGUMENTS_BAD`; try/catch firewall on the
  KEM C-ABI shims; KEM/derive handle codes and Stateful sign/verify
  length/error distinctions corrected.
- **G5 + Part-A — attributes:** `C_CopyObject` mints a fresh `CKA_UNIQUE_ID`
  instead of duplicating the source's; `CKA_UNIQUE_ID` is strictly
  token-assigned (rejected in every template incl. derive); load-time shim
  migrates legacy objects from the pre-resync type `0x17` to canonical `0x4`;
  `CKA_UNIQUE_ID` is now readable on private/sensitive objects (it was stored in
  plaintext but `retrieve()` tried to decrypt it → `CKR_GENERAL_ERROR`); `CKA_SEED`
  is a sensitive-protected PQC private-key attribute enabling deterministic
  ML-DSA/ML-KEM/SLH-DSA keygen via the OpenSSL 3.6.2 keygen "seed" `OSSL_PARAM`.

Verification: all 8 `ctest` suites pass; the `p11_v32_compliance_test` binary
reports **268 PASS / 0 FAIL / 1 SKIP**. The stale gap-analysis v16 banner and
its G7/G8/G9 "intentional omission" entries are corrected in
`docs/gap-analysis-pkcs11-v3.2.md` (v17): async ops return
`CKR_OPERATION_NOT_INITIALIZED` (not `FUNCTION_NOT_SUPPORTED`),
`C_SignRecover`/`C_VerifyRecover` are fully implemented, and
`C_GetSessionValidationFlags` was defective (now fixed). The only genuinely
intentional omissions retained are the 4 dual-function combined ops and
RIPEMD-160 in the WASM build (`no-module` legacy-provider constraint).

### Fixed — C++ engine PKCS#11 v3.2 compliance, round 5 close-out (2026-06-12)

Closes every item the round-4 audit left as "deferred / intentionally out of
scope." Five commits on branch `fix/cpp-pkcs11-v3.2-compliance`
(R5-1 `38357a4`, R5-2 `4bce9ef`, R5-3 `7432b2f`, R5-4 `b9f6cd3`,
R5-5 `a6d2614`). gap-analysis bumped to **v18**.

- **R5-1 — SHA3-384-RSA family completed (`38357a4`):** `CKM_SHA3_384_RSA_PKCS`
  and `CKM_SHA3_384_RSA_PKCS_PSS` now sign/verify end-to-end, closing the
  one-family hole in the SHA3-RSA signature set (round 4 had only reconciled the
  advertise↔dispatch table entry).
- **R5-2 — dual-function combined ops (`4bce9ef`):** `C_DigestEncryptUpdate`,
  `C_DecryptDigestUpdate`, `C_SignEncryptUpdate`, `C_DecryptVerifyUpdate` are now
  implemented; these were the last `CKR_FUNCTION_NOT_SUPPORTED` stubs in the
  engine.
- **R5-3 — async conformance (`7432b2f`):** `C_OpenSession` now rejects
  `CKF_ASYNC_SESSION`, and the `C_Async*` entry points gate on init then return
  `CKR_FUNCTION_NOT_SUPPORTED` (replacing the stale
  `CKR_OPERATION_NOT_INITIALIZED`). Async stays a deliberate non-feature, but the
  engine no longer mis-reports its state.
- **R5-4 — cross-token handle isolation (`b9f6cd3`):** a handle minted on token A
  is no longer usable from a session bound to token B (upstream-inherited defect
  from audit object §6 OBS).
- **R5-5 — RIPEMD-160 via the native legacy provider (`a6d2614`):** the native
  engine exposes `CKM_RIPEMD160` through the OpenSSL legacy provider, gated behind
  a build option. RIPEMD-160 stays **off by design in the WASM build**
  (`no-module` disables the legacy provider; Bitcoin HASH160 is computed
  client-side via `@noble/hashes/ripemd160`).

Verification: all 8 `ctest` suites pass (8/8); the `p11_v32_compliance_test`
binary reports **308 PASS / 0 FAIL / 0 SKIP**. The only items still intentionally
out of scope are `CKM_RIPEMD160_RSA_PKCS` (RSA-over-RIPEMD-160 was not added —
only the bare digest mechanism) and RIPEMD-160 in the WASM build.

### Added — strongSwan-wasm: IKEv2 fragmentation, multi-KE, CHILD_SA stub kernel (2026-06-12)

(`feat/wasm-vpn-frag-multike-childsa` track; CHANGELOG entry added at
consolidation — the work landed in four commits without entries.)

- **RFC 7383 IKEv2 message fragmentation + RFC 9370 multiple key
  exchanges** wired through the wasm strongSwan build, with a Tier A
  CHILD_SA stub kernel (`strongswan-wasm-shims/kernel_wasm.c`, new) so
  CHILD_SA negotiation completes against the in-browser stack.
- **CHILD_SA traffic selectors + race-free stub-kernel registration**
  (`kernel_wasm.c`, `wasm_backend.c`).
- **SLH-DSA 6.0.5 compat defines** for the shared strongswan-pkcs11
  overlay so one overlay serves both strongSwan series.
- v1 strongSwan wasm build pipeline marked VERIFIED
  (`docs/wasm-charon-phase-3b-plus-roadmap.md`).


### Compliance round 3 — spec-truth for code and tests (2026-06-12)

The test-infrastructure audit found the instruments measuring compliance
were themselves out of spec. Six slices (F1-F4 + two engine fixes), all
against the canonical OASIS v3.2 reference now pinned at
docs/refs/pkcs11t-canonical-v3.2.h (sha256 95738fdc…).

- **F1 header re-sync**: local pkcs11t.h had drifted from canonical —
  CKA_UNIQUE_ID was 0x17 (canonical 0x4; the rust engine served the
  unique id under the wrong attribute type), CKM_GOSTR3410_DERIVE was
  0x1202, and local inventions (X25519/X448, BIP32) squatted on
  OASIS-assigned codepoints, 0x4033/0x4034 shadowing real CKM_HSS /
  CKM_XMSS_KEY_PAIR_GEN dispatch in the C++ engine. All moved to a
  marked vendor-extension section; rust constants follow; deprecated
  BIP32 aliases accepted at dispatch.
- **F2 constants gate**: constants.js (published npm surface) had 12
  spec-wrong values (SO-PIN flags, MD2 family, XEDDSA, AES-KWP,
  encap/decap templates) and invented non-spec names — fixed.
  check_pkcs11_constants.py rewritten: validates rust + constants.js +
  kmip mech manifest against the header, pins 99 formerly-whitelisted
  IANA/vendor values, detects duplicate codepoints per class, verifies
  the local header against the pinned canonical include. Wired into CI
  with rust+kmip cargo test.
- **F3 JS harnesses**: rust/pkg artifacts rebuilt (were 38+ commits
  stale — every prior JS pass validated the pre-remediation engine);
  fabricated X25519/SP800-108 "PASSED" outputs in test_kat_parity.js
  replaced with real RFC 7748 / NIST CAVS KATs; CK_ATTRIBUTE layout and
  vendor attr ids fixed; round-2 regression section added to
  test_p11_conformance.js (now 188 assertions incl. CKA_UNIQUE_ID via
  0x4, dynamic TokenInfo, T4/T5/T6 surfaces, message-API streaming
  byte-equality); ECDSA-SHA512 loader un-bitrotted.
- **F4 C++ compliance suite**: spec-wrong template constants fixed
  (CKK_ML_KEM 0x49, CKM_HSS 0x4033, SP800-108 param types),
  error-returns-as-PASS eliminated (advertised-feature gating +
  SKIP/XFAIL kinds), non-spec mechanism-presence mandates dropped,
  hermetic ctest wiring added, dead generator scripts and stale
  binaries/reports deleted. Reproducible result: 193 PASS / 0 FAIL /
  1 SKIP (was an unreproducible "120 PASS" claim).
- **Engine fixes the honest tests forced**: both engines accepted a
  bare hash as the SP800-108 KBKDF PRF and the rust engine silently
  wrong-digested SHA-384/512 HMAC PRFs to HMAC-SHA256 — C++
  (SoftHSM_keygen.cpp) and rust (ffi.rs KBKDF cores) now accept only
  keyed-MAC PRF mechanisms, each mapped to its own digest, with
  KAT-pinned references.


### Compliance round 2 — remaining-gap remediation (2026-06-12)

Execution of the round-2 remediation (engine slices T1–T8, KMIP slices
K16–K22) closing the gaps left after the 2026-06-10 audit remediation.
All gates green throughout: engine tests 197/197, constants 349/349,
kmip tests 426/426, OASIS replay 92 PASS / 0 FAIL.

- **Engine (softhsmrustv3, T1–T8)**: advertise/dispatch holes closed
  (P-521 under all hash-ECDSA mechs with FIPS 186-5 digest truncation,
  wasm ChaCha20{,-Poly1305} encrypt/decrypt dispatch, SHA3-ECDSA/ECDH
  ranges) — T1; dynamic TokenInfo (flags from real PIN/init state,
  settable label, live session counters) — T2; token-scoped object
  enumeration with strict cross-slot handle invalidation — T3;
  multi-part C_Sign/C_Verify Update/Final for hash-composite and HMAC
  mechanisms — T4; message-encrypt rework (see detailed T5 entry
  below); C_SetAttributeValue (§4.1.3 modifiability, all-or-nothing),
  C_CopyObject (CKA_COPYABLE, no security weakening), C_GetObjectSize,
  C_SetPIN (PBKDF2 rotation), C_SeedRandom →
  CKR_RANDOM_SEED_NOT_SUPPORTED — T6; seed-deterministic PQC keygen via
  CKA_SEED (FIPS 203 d‖z via ml-kem generate_deterministic, FIPS 204 ξ
  via fips204 keygen_from_seed, FIPS 205 3-seed via fips205
  keygen_with_seeds; ACVP keyGen KATs byte-exact where vectors exist) —
  T7; native C_GetFunctionList — real CK_FUNCTION_LIST{,_3_0,_3_2}
  (104 entries) via checked-narrowing ABI adapter shims on non-wasm
  targets — T8.
- **KMIP server (K16–K22)**: Export honors KeyWrappingSpecification
  (shares Get's AES-KW machinery) — K16; Register accepts wrapped key
  material (KeyWrappingData → KEK UnwrapKey-mask gate → AES-KW unwrap →
  TTLV/raw KeyValue decode → normal pipeline) — K17; RSA-PSS Salt
  Length decoded from CryptographicParameters and threaded to the
  engine (salt-0 byte-matches OpenSSL) — K18; Baseline §5.1.2 item-9
  ops implemented (GetUsageAllocation against the real usage budget,
  GetConstraints from engine truth, SetDefaults applied beneath client
  templates, SetEndpointRole identity-accept/switch-reject per
  §6.1.59.1) — K19; Derive Key (HMAC/HASH/PBKDF2/NIST 800-108-C per
  the §7.13 constructions, derivation links both directions,
  unsupported methods → the spec-listed reason) — K20; Re-key + Re-key
  Key Pair (§6.1.51/52 attribute inheritance incl. Name transfer,
  Offset date shifts, Replaced/Replacement links, original
  deactivation) — K21; Archive/Recover now real (storage status
  enforced: Get/crypto ops on archived objects → Object Archived 0x0d,
  attributes stay readable, Locate Storage Status Mask filters actual
  state) — K22.

### Fixed — T5 message-encrypt multipart rework (2026-06-12)

`C_EncryptMessage*`/`C_DecryptMessage*` (PKCS#11 v3.2 §5.15, AES-GCM) — closes
gap-analysis Appendix B:

- **Incremental GCM streaming**: `C_EncryptMessageNext` runs O(chunk) through
  an extended `GcmState` (CTR keystream carry across non-block-aligned chunk
  boundaries + running GHASH; AAD folded at Begin, §7.1 J0 derivation for
  non-96-bit IVs). Previously each part re-ran the full GCM over the
  accumulated payload — O(n²). Chunked output is byte-identical to one-shot
  (SP 800-38D KATs at 1/16/7-13/empty-part splits, 96/128-bit tags, 12- and
  8-byte IVs; single-pass pinned by a keystream-block-counter test).
- **Verify-then-release decrypt**: `C_DecryptMessageNext` buffers plaintext
  internally (memory bound: one message) and emits it only after the final
  part's tag verifies; on mismatch → `CKR_ENCRYPTED_DATA_INVALID`, buffered
  plaintext zeroized, caller buffer untouched. Previously each chunk's
  unauthenticated plaintext was released before tag verification.
- **Truncated tags**: one-shot `C_DecryptMessage` with `ulTagBits < 128` now
  verifies the truncated tag prefix (constant-time) instead of always failing.
- **Zeroization**: message state (`key`, armed GCM stream, withheld plaintext)
  wiped on `C_MessageEncrypt/DecryptFinal`, `C_CloseSession`,
  `C_SessionCancel` (CKF_MESSAGE_ENCRYPT/DECRYPT) and `C_Finalize`;
  `GcmState` zeroizes its keystream/counter/buffers on drop.
- Scope: AES-GCM only — the message family dispatches `CKM_AES_GCM`
  exclusively (ChaCha20-Poly1305 message ops are not advertised; round-1 S1
  left `CKF_MESSAGE_*` off for it).

### Compliance — KMIP 3.0 / PKCS#11 v3.2 audit remediation (2026-06-10)

Full execution of the two-track compliance fix plans
(`docs/fix-plan-rust-pkcs11-v3.2-compliance.md` S1–S7,
`kmip/docs/COMPLIANCE_FIX_PLAN.md` K1–K15) against the audit
`docs/compliance-audit-kmip30-pkcs11v32-2026-06-10.md`. 22 slices, all
gates green throughout (engine tests 135/135, constants 339/339, kmip
tests 389/389, OASIS replay 92 PASS / 0 FAIL).

- **Engine (softhsmrustv3, S1–S7)**: PQC mechanism-info sizes in
  public-key bytes per §6.67–6.69; ChaCha20{,-Poly1305} + BIP32
  advertised; pre-init `C_GetInterfaceList`/`C_GetInterface`;
  `nonnull!` input-pointer sweep; honest
  ALWAYS_SENSITIVE/NEVER_EXTRACTABLE on `C_CreateObject`; CKA_SEED in
  the sensitive-blocked set; token-assigned `CKA_UNIQUE_ID`;
  CKA_TRUSTED server-managed + `CKA_WRAP_WITH_TRUSTED` →
  `CKR_KEY_NOT_WRAPPABLE`; wrap-family handle-invalid codes
  (`CKR_WRAPPING/UNWRAPPING_KEY_HANDLE_INVALID`, AES-KW
  `CKR_WRAPPED_KEY_INVALID`/`_LEN_RANGE`); operate-stage
  `require_session!` (§5.2 priority); ML-KEM encap/decap key-type +
  param-set strictness; new `CKM_SHA384/512_RSA_PKCS{,_PSS}` (OpenSSL
  cross-validated); native ML-DSA/ML-KEM/SLH-DSA key import.
- **KMIP server (K1–K15)**: six new ResultReasons + full CKR→reason
  table (default GeneralFailure, not CryptographicFailure); dead
  pkcs11bridge/attrmap modules deleted; ObjectNotFound /
  WrongKeyLifecycleState / ObjectDestroyed precision sweep (~25 sites,
  one corpus-pinned exception documented); all 64 op codepoints decode,
  unimplemented ops fail per-batch-item with OperationNotSupported;
  truthful Query + honest QueryCapabilities/QueryProfiles (and fixed
  QueryFunction codepoints 0x0a/0x0b); AsynchronousIndicator=Mandatory
  honored, critical MessageExtension rejected; vendor mech block
  0x4032–0x4037 retired for standard PQC codepoints (collision with
  CKM_HSS/CKM_XMSS*); silent algorithm substitution eliminated
  (AES-CTR wired, CFB/OFB/PCBC/CCM/XTS → 0x3e, RSA padding + OAEP/sign
  hashes honored-or-rejected, request-CP precedence); Sensitive (0x16)
  / NotExtractable (0x17) enforced on Get/Export, no empty KeyBlocks;
  KeyFormatType spec enum + no Raw coercion + TransparentRSAPrivateKey
  parsing + requested-format conversion; PQC Register imports into the
  engine (registered keys usable); ML-KEM shared secret on vendor tag
  0x540001 instead of IVCounterNonce; LastChangeDate on attribute
  mutation, real persisted Digest (engine-boundary hashing for
  non-extractable halves), honest RNG attribute, full Links +
  UsageLimits; usage-mask enforcement (0x29) + Locate
  OffsetItems/StorageStatusMask; config-gated authentication
  (UsernameAndPassword credential verify, Login validation, mTLS
  client-CA wiring); truthful post-call audit records with native
  entry-point names, HMAC via engine for engine-resident keys.

### Added

- **kmip — KMIP-level key wrapping on `Get`: OASIS conformance 91 → 92 of 92 actionable tests (100%)** (`kmip/src/ops/get.rs`, `kmip/src/kmip30/{ops,wire,mod}.rs`, `rust/src/native/encrypt.rs`). Closes AX-M-2, the last open conformance failure — pulled forward from the v0.2 deferral. `Get` with a `KeyWrappingSpecification` (KMIP 3.0 §6.1.23: `WrappingMethod=Encrypt` + `EncryptionKeyInformation` with `BlockCipherMode=NISTKeyWrap`) now returns the KeyBlock with the TTLV-encoded `KeyValue` wrapped via AES-KW (RFC 3394) under the referenced wrap key, the `KeyValue` flipped to ByteString form, and a `KeyWrappingData` structure echoing the spec. Wrap-key gating: Active state, `WrapKey` usage mask, material from Register-supplied bytes or the engine (`CKA_VALUE`). New tags verified from the spec extract: `KeyWrappingData` 0x420046, `KeyWrappingSpecification` 0x420047, `WrappingMethod` 0x42009e, `EncryptionKeyInformation` 0x420036. Engine gains `native::aes_key_wrap` / `aes_key_unwrap` (RFC 3394, KEK 128/192/256) verified against the RFC 3394 §4.1 KAT. Register-side unwrap (importing a wrapped key) remains v0.2.

- **kmip — multi-part streaming `Encrypt` + arbitrary GCM IV lengths: OASIS conformance 89 → 91 of 92 actionable tests (98.9%)** (`kmip/src/ops/encrypt.rs`, `kmip/src/ops/deps.rs`, `kmip/src/kmip30/{ops,wire}.rs`, `rust/src/crypto/multipart.rs`, `rust/src/native/encrypt.rs`). Closes CS-BC-M-GCM-2 and CS-BC-M-GCM-3, the last two crypto-op conformance failures. (1) KMIP 3.0 §6.1.21 streaming: `Init Indicator` opens a stream (server issues a `Correlation Value`), chained parts feed the engine's PKCS#11 §5.2 Update state machines held on `Deps::streams`, `Final Indicator` closes it emitting the AEAD tag — wire codec gains `InitIndicator` (0x4200d7) / `FinalIndicator` (0x4200d8) / payload `CorrelationValue` and the §6.1.21 response field ordering (IV → Correlation Value → Tag). (2) `GcmState` now accepts any SP 800-38D IV length — non-96-bit IVs derive J0 via GHASH (§7.1 step 2b; new NIST test-case-5 KAT with 64-bit IV) — and `native::aes_gcm_{en,de}crypt` were rewritten on top of it, replacing the typenum matrix (adds AES-192 + 12–16-byte truncated tags uniformly). (3) AEAD tag split honours the request's `Tag Length` (a 15-byte tag over empty plaintext previously failed the hardcoded 16-byte split). The remaining failure, AX-M-2, is the documented KMIP-key-wrapping v0.2 deferral.

### Fixed

- **kmip — `CKM_CHACHA20` / `CKM_CHACHA20_POLY1305` codepoint drift vs the engine** (`kmip/src/kmip30/algos.rs`). The kmip crate's duplicated mech table still carried `0x1071`/`0x1093` after `softhsmrustv3::constants` was corrected to the normative `pkcs11t.h` values (`0x1226`/`0x4021`), so every ChaCha20 Encrypt resolved to an unknown engine mechanism (`CKR_MECHANISM_INVALID`). Re-pinned to the spec values with `pkcs11t.h` line citations.
- **kmip conformance harness — tag-name auto-binds no longer shadow explicit corpus placeholders** (`kmip/conformance/harness/dispatcher_replay.py`). The eager `$TAG_NAME` auto-bind (added for `$MAC_DATA`) captured `$AUTHENTICATED_ENCRYPTION_TAG` from pair #1 of CS-BC-M-GCM-2, so the RandomIV pair #111's placeholder compared against a stale value. Auto-binds now live in a separate fallback map consulted only for request resolution; the comparator's bind-on-first-use always wins.
- **Docs refreshed to the 91/92 reality** (`kmip/docs/CONFORMANCE_REPORT.md`, `kmip/docs/IMPLEMENTATION_PLAN.md`, `kmip/conformance/analysis/REMEDIATION_PLAN.md`). The conformance report's "12 ops, non-conformant, harness pending" sections, the plan's "Not Started" status header, and the PR-#88-era remediation analysis (11/102) were all stale; updated/bannered with current standing.

---

## [0.6.1] — 2026-06-10

### Added

- **softhsmrustv3 — SP 800-208 SHAKE-256 LMS/HSS via `hbs-lms-patched`** (`rust/hbs-lms-patched/` (new, vendored hbs-lms 0.1.1 + patch), `rust/src/crypto/lms.rs`, `rust/src/ffi.rs`, `tests/acvp-wasm.mjs`). Upstream hbs-lms 0.1.1 hardcodes the RFC 8554 SHA-256 type IDs into all serialized keys/signatures regardless of hash family, so SHAKE-256 material carried SHA-256 type codes — the engine's own SHAKE round-trip failed and external SP 800-208 vectors could not be parsed (80 ACVP KATs permanently skipped). The patch adds per-family IANA type-ID bases to the `HashChain` trait (`LMS_TYPE_BASE`/`LMOTS_TYPE_BASE`: SHA-256 N32 0x05/0x01, N24 0x0A/0x05, SHAKE N32 0x0F/0x09, N24 0x14/0x0D), makes parameter construction/parsing family-aware, and keeps the compressed private-key format byte-compatible (canonical discriminants; family re-derived from the hash type at decode). Mirrors the C++ engine's patched `hash-sigs` submodule fix. The engine's 240-line custom SHAKE verifier is retired — all four families now sign/verify through the crate; `C_Verify` additionally derives the LMS parameter set from the self-describing public-key bytes when `CKA_LMS_PARAM_SET` is absent (external ACVP imports).

### Fixed

- **hbs-lms-patched — panic-hardened wire parsers**. All five `InMemory*::new` signature/key parsers sliced caller-controlled bytes unchecked and `.unwrap()`ed unknown type IDs — a malformed (or corrupt-by-design ACVP sigver) input aborted the entire wasm instance. New bounds-checked `try_read`/`try_read_and_advance` helpers; every parse failure now returns `None` → `CKR_SIGNATURE_INVALID`. Wire `level` field bounded before `ArrayVec` extension.
- **tests — ACVP runner loaded a stale (April 14) Rust wasm** from `wasm/rust/`; the §12.3 SHAKE SigVer KATs were also hard-skipped for the Rust engine. Both fixed; suite result moves from 51 PASS / 1 FAIL / 22 SKIP to **133 PASS / 0 FAIL / 1 SKIP** (the remaining skip is the Botan-specific SLH-DSA SigGen vector).

## [0.6.0] — 2026-06-10

**softhsmrustv3 PKCS#11 v3.2 conformance release** — the multi-part cipher work plus
the full compliance-remediation program: the R1–R3/R6.1 phases below and the executed
deferred-work plan (`docs/implementation-plan-rust-pkcs11-deferred.md`, 9 PR slices:
template validation, native-API parity, session-object lifecycle, entry-point surface,
mechanism-parameter sweep, mechanism-table reconciliation). Validation at release:
121/121 `rust/test_p11_conformance.js`, 4/4 KAT parity, 80 native unit tests,
328/328 `scripts/check_pkcs11_constants.py`.

### Added

- **softhsmrustv3 — multi-part cipher operations: `C_EncryptUpdate` / `C_EncryptFinal` / `C_DecryptUpdate` / `C_DecryptFinal` for all five AES modes** ([#89](https://github.com/pqctoday-org/pqctoday-hsm/pull/89), `rust/src/crypto/multipart.rs` (new), `rust/src/ffi.rs`, `rust/src/state.rs`). The four entry points were stubs returning `CKR_FUNCTION_NOT_SUPPORTED` — a PKCS#11 v3.2 §5.2 conformance gap. New `MultipartCipher` state machines implement streaming ECB (§6.27.2), CBC (§6.27.3), CBC_PAD (§6.27.4 — decrypt holds back the final block until `Final` to strip PKCS#7 padding), CTR (§6.27.5), and GCM (§6.27.7 — incremental GHASH via the pure-Rust `ghash` crate: AAD at Init, ciphertext streamed per-Update, tag emitted/verified constant-time at Final; decrypt withholds the trailing `tag_len` bytes since the ciphertext/tag boundary is unknowable mid-stream). Honors the §5.2 two-pass convention (NULL output → size query without consuming input; `CKR_BUFFER_TOO_SMALL` keeps the op alive; any other failure terminates it) and §5.2.5/§5.2.9 `CKR_OPERATION_ACTIVE` on double-Init. Spec-correct error codes throughout (`CKR_DATA_LEN_RANGE` vs `CKR_ENCRYPTED_DATA_LEN_RANGE` by direction, `CKR_ENCRYPTED_DATA_INVALID` for bad padding/tag). AES-192 now supported in streaming GCM (one-shot path remains 128/256). Validated against NIST SP 800-38A KATs (ECB/CBC/CTR), the canonical GCM vectors with/without AAD, cross-checks vs the one-shot `aes-gcm`/`cbc` crates across five chunk-split patterns, plus FFI-level integration tests (tag split across Update calls, lifecycle/error-priority assertions).

- **softhsmrustv3 — `CKM_AES_ECB` + `CKM_AES_CBC` exposed as first-class mechanisms** ([#89](https://github.com/pqctoday-org/pqctoday-hsm/pull/89), `rust/src/ffi.rs`, `rust/src/constants.rs`). Both raw block modes now work through single-shot `C_Encrypt`/`C_Decrypt` (routed through the streaming state machines) and appear in `C_GetMechanismList` / `C_GetMechanismInfo`.

- **softhsmrustv3 — PKCS#11 v3.2 compliance gap analysis + R1–R3/R6.1 remediation** (`docs/gap-analysis-rust-pkcs11-v3.2.md` (new), `rust/src/ffi.rs`, `rust/src/state.rs`, `rust/src/crypto/handlers.rs`, `rust/src/constants.rs`). Library lifecycle enforcement per §5.4/§5.6 — `require_init!()` gates on every entry point (`CKR_CRYPTOKI_NOT_INITIALIZED`), strict double-`C_Initialize` (`CKR_CRYPTOKI_ALREADY_INITIALIZED`), `C_Finalize` zeroizes key material and resets lifecycle; session-handle validation (`CKR_SESSION_HANDLE_INVALID`) ordered per §5.1 error priority; server-managed read-only attributes (`CKA_CLASS`, `CKA_KEY_TYPE`, `CKA_LOCAL`, `CKA_KEY_GEN_MECHANISM`, `CKA_ALWAYS_SENSITIVE`, `CKA_NEVER_EXTRACTABLE`, `CKA_CHECK_VALUE`) are no longer absorbable from caller templates (prevents key-provenance forgery). See the gap-analysis doc's remediation ledger for per-item detail.

- **softhsmrustv3 — PKCS#11 v3.2 conformance suite + CI constants guard** (`rust/test_p11_conformance.js` (new, 121 checks), `scripts/check_pkcs11_constants.py` (new)). Table-driven negative-path matrix asserting exact CKR_* codes in §5.4/§5.12 priority order (init → session → key → operation → buffer); scripted diff of every `constants.rs` value against the normative `pkcs11t.h` (whitelisted vendor/IANA names) — permanently prevents the wrong-mechanism-ID bug class. The harness found two real memory-safety bugs on day one (see Fixed).

- **softhsmrustv3 — ML-DSA context string + hedge variant (FIPS 204 §5.2 / §6.67)** (`rust/src/ffi.rs`, `rust/src/crypto/handlers.rs`). `CK_SIGN_ADDITIONAL_CONTEXT` parsed for ML-DSA and SLH-DSA (pure + all pre-hash variants) at every sign/verify init site; context >255 bytes now `CKR_MECHANISM_PARAM_INVALID` (was silently dropped to empty); `CKH_HEDGE_PREFERRED/REQUIRED/DETERMINISTIC_REQUIRED` validated; deterministic mode via the FIPS 204 zero-rnd substitution; context threaded through `sign_ml_dsa`/`verify_ml_dsa`. Tests: ctx round-trip, cross-context verify failure, deterministic repeatability, hedged uniqueness.

- **softhsmrustv3 — full pkcs11f.h v3.2 entry-point surface** (`rust/src/ffi.rs`). `C_GetInterfaceList`/`C_GetInterface` ("PKCS 11" v3.2 negotiation; the wasm function-pointer constraint is documented — the JS shim is the function table); `C_CloseAllSessions`; `C_SessionCancel` (flag-selected operation cancellation with message-state key zeroization); `C_LoginUser`; `C_SignMessageBegin/Next` + `C_VerifyMessageBegin/Next` (multipart-message accumulators with §5.2-preserving final calls); spec-mandated stubs for legacy/recover/dual-function ops (`CKR_FUNCTION_NOT_PARALLEL`, `CKR_NO_EVENT`, `CKR_FUNCTION_NOT_SUPPORTED`). `C_MessageSignFinal` corrected from a 5-arg shape to the 1-arg pkcs11f.h declaration (pqctoday-hub callers updated in lockstep).

- **softhsmrustv3 — mechanism-parameter compliance sweep** (`rust/src/ffi.rs`, `rust/src/crypto/handlers.rs`, `rust/src/crypto/multipart.rs`). GCM `ulTagBits` validated per SP 800-38D §5.2.1.2 ({0,32,64,96,104,112,120,128} — 32/64 retained for KMIP CS-BC-M-GCM-1 truncatable tags) and honored in single-shot, which is now routed through the KAT-verified streaming `GcmState` (single-shot ≡ multipart byte-for-byte); `ulIvBits` consistency enforced. AES-CTR `ulCounterBits` validated (byte-granular) and honored via a width-parameterized counter in both single-shot and multipart. RSA-PSS `CK_RSA_PKCS_PSS_PARAMS` parsed and validated (caller `sLen` pinned; param-less native/KMIP paths keep the documented dual-salt acceptance). RSA-OAEP full parameters (hash × MGF1 matrix + UTF-8 label) across Encrypt/Decrypt/Wrap/Unwrap; OAEP decode failures uniformly `CKR_ENCRYPTED_DATA_INVALID` (padding-oracle hygiene). SP 800-108 counter+feedback KDFs honor ordered `CK_PRF_DATA_PARAM` segments (counter width/endianness, [L]₂ DKM-length field). Five `CKM_*_HMAC_GENERAL` mechanisms end-to-end (truncated MACs, constant-time verify, `CKR_SIGNATURE_LEN_RANGE` on wrong-length signatures). KMAC customization string + variable output length (`sign_kmac_ext`).

- **softhsmrustv3 — `C_CreateObject` template validation (§4.1.1)** (`rust/src/ffi.rs`). `CKA_CLASS` and `CKA_KEY_TYPE` required (`CKR_TEMPLATE_INCOMPLETE`), class↔key-type consistency (`CKR_TEMPLATE_INCONSISTENT`), per-class key-material requirements, AES value-length checks (`CKR_ATTRIBUTE_VALUE_INVALID`). Closes the missing-`CKA_CLASS` sensitivity bypass (class defaulted to CKO_PUBLIC_KEY, exposing an imported secret key's `CKA_VALUE`).

- **softhsmrustv3 — session-object lifecycle (§4.4)** (`rust/src/state.rs`, `rust/src/ffi.rs`). Objects carry their creating session (`CKA_PRIV_OWNER_SESSION`, set across all 27 C-ABI creation sites); session objects (`CKA_TOKEN=FALSE`) are destroyed and zeroized at `C_CloseSession`; token objects and native/KMIP-registered (library-scoped) objects survive session churn.

### Changed

- **softhsmrustv3 — native-API parity hardening** (`rust/src/state.rs`, `rust/src/native/object.rs`, `rust/src/native/keygen.rs`). Raw `state::` object accessors demoted to `pub(crate)`; one shared `value_is_blocked` predicate — `CKA_VALUE` of private/secret keys now blocked when `CKA_SENSITIVE=TRUE` **or** `CKA_EXTRACTABLE=FALSE` on both the C-ABI and native surfaces; new `native::object::set_attribute` enforcing read-only attributes and the one-way `CKA_SENSITIVE`/`CKA_EXTRACTABLE` transitions (vendor stateful-key attrs exempt — they are the engine/KMIP state channel). Symmetric native keygen defaults flipped to `CKA_EXTRACTABLE=TRUE` (coherent with `SENSITIVE=FALSE`; keeps KMIP Get/Export working under the stricter gate); import/Register paths get explicit §4.3 provenance defaults (`LOCAL=FALSE`, `KEY_GEN_MECHANISM=CK_UNAVAILABLE_INFORMATION`, `ALWAYS_SENSITIVE`/`NEVER_EXTRACTABLE=FALSE`).

- **softhsmrustv3 — mechanism-table reconciliation (R6.2)** (`rust/src/ffi.rs`, `rust/src/constants.rs`). All 11 advertised-but-unanswerable mechanisms (raw ECDSA, EdDSA-ph, parametrized HASH_ML_DSA/HASH_SLH_DSA, HSS/XMSS/XMSS^MT keygen+sign, Keccak-256) now answerable by `C_GetMechanismInfo`; `CKF_MESSAGE_*` flags advertised on ML-DSA/SLH-DSA/AES-GCM; AES-192 accepted by `C_GenerateKey` (resolves the keygen/native/mechanism-info three-way disagreement). A unit test (`supported_mechs_all_have_info`) pins `SUPPORTED_MECHS` ↔ `mechanism_info` so the two tables can never drift again.

### Fixed

- **softhsmrustv3 — misaligned-pointer panic on legal caller templates** (`rust/src/crypto/handlers.rs`, `rust/src/state.rs`). `get_attr_ulong` performed an aligned `u32` deref of `CK_ATTRIBUTE.pValue`, which carries no alignment guarantee — a perfectly legal unaligned template panicked the whole engine (found by the new conformance harness on its first run). Fixed with `read_unaligned`; engine `_malloc` now uses align-8 layouts (`_free` matched) so caller-built template arrays are always aligned.

- **softhsmrustv3 — ECDSA SHA3-512-on-P-384 digest truncation (FIPS 186-5 §6.4)** (`rust/src/crypto/handlers.rs`). The SHA-3 pre-hash arms fed the full 64-byte digest into the P-384 signer/verifier; now truncated to the 48-byte field size on both sign and verify (the SHA-2 arms already did this).

- **softhsmrustv3 — `static mut KAT_SEED` UB + dangling-pointer hack + null-deref sweep** (`rust/src/crypto/xmss_bridge.rs`, `rust/src/ffi.rs`). KAT seed moved behind a Mutex; `C_VerifySignatureFinal`'s fabricated `4 as *mut u8` empty-message pointer replaced with a valid backing buffer; null-checks added across `C_Sign`/`C_Verify`/`C_GetAttributeValue`/`C_FindObjects`/`C_DecapsulateKey`/`C_GenerateKeyPair` in/out pointers (`CKR_ARGUMENTS_BAD` instead of a wasm memory[0] access).

- **test scripts — latent template bug** (`rust/test_kat_parity.js`). The ChaCha20 import template passed `CKA_CLASS=3` (CKO_PRIVATE_KEY) while its own comment said CKO_SECRET_KEY (=4) — caught by the new template validation; fixed to 4.
- **softhsmrustv3 — `native::session::init()` made idempotent** (`rust/src/native/session.rs`). With strict §5.6 double-init now in force, the typed wrapper absorbs the non-fatal `CKR_CRYPTOKI_ALREADY_INITIALIZED` so composed helpers (`bootstrap_default_token`) keep working.
- **softhsmrustv3 — stale test expectations vs current spec behavior** (`rust/src/native/keygen.rs`, `rust/src/native/parity.rs`, `rust/test_kat_parity.js`). AES-192 keygen is valid per §6.5 (was asserted to fail); `C_SignInit` on a destroyed handle returns `CKR_KEY_HANDLE_INVALID` per §5.1 error priority (was `CKR_KEY_FUNCTION_NOT_PERMITTED`); KAT parity harness opens sessions with the mandatory `CKF_SERIAL_SESSION` flag per §5.6.

---

## [0.5.0] — 2026-06-04

**Major release** — first release after the stale v0.4.25 Cargo.toml manifest. Aggregates 60+ commits since v0.4.26 across the Rust WASM engine, C++ engine, strongSwan integration (upgraded to 6.0.6 with full SLH-DSA), pkcs11-provider (composite-sig + ML-KEM CMS), OpenMLS provider, OpenPGP bridge, and openssh-pkcs11. Required base for the upcoming `pqctoday-hsm/kmip/` subsystem.

### Fixed

- **softhsmrustv3 — XMSS `C_Sign` → `CKR_FUNCTION_FAILED` + ECDSA P-521 sig length + SEC1 long-form DER** ([#63](https://github.com/pqctoday-org/pqctoday-hsm/pull/63), `rust/src/ffi.rs`, `rust/src/crypto/handlers.rs`, `rust/src/state.rs`). Three PKCS#11 v3.2 compliance gaps surfaced by pqctoday-hub's `HsmAcvpTesting` workshop. (1) `C_GenerateKeyPair(CKM_XMSS_KEY_PAIR_GEN)` stored the raw `param_code` from `CK_XMSS_PARAMS` in `CKA_XMSS_PARAM_SET`; when the caller omitted the struct, the stored 0 fell through `xmss_sign`'s `CKP_XMSS_*` match → catch-all `CKR_FUNCTION_FAILED`. Fix: store the *effective* param (default `CKP_XMSS_SHA2_10_256`). (2) `get_sig_len(CKM_ECDSA_SHA512, _)` returned a hardcoded 64 B regardless of curve; ECDSA size is `2 × ⌈curve_bits/8⌉` (P-521 → 132 B). Size-query returned 64 → caller allocated 64 → sign wrote 132 → `CKR_BUFFER_TOO_SMALL`. Fix: curve-aware lookup across all ECDSA mechanism arms. (3) `get_ec_point_sec1` only stripped DER OCTET STRING **short-form** length (`0x04 <len ≤ 127> <data>`); P-521's 133-byte SEC1 point requires **long-form** (`0x04 0x81 0x85 <data>`). Keygen already emitted long-form; the strip helper now recognizes it. Short-form path preserved (P-256 / P-384 / secp256k1 unaffected). Verified XMSS Stateful + ECDSA P-521 + secp256k1 (regression) sign+verify all PASS in-browser.

- **softhsmrustv3 — KCV missing on `C_UnwrapKey` / `C_DeriveKey` + RSA public key missing `CKA_VALUE`** ([#62](https://github.com/pqctoday-org/pqctoday-hsm/pull/62), `rust/src/ffi.rs`). Two PKCS#11 v3.2 compliance gaps surfaced in pqctoday-hub's `/learn/kms-pqc` Envelope Encryption workshop. (1) `C_UnwrapKey`, `C_UnwrapKeyAuthenticated`, `C_DeriveKey` (§5.18.4 / §5.18.7 / §6.5.6) built new secret-key objects but never called `compute_kcv` before `allocate_handle`. §4.10.2 + §4.11 require `CKA_CHECK_VALUE` regardless of creation path. `C_GetAttributeValue(CKA_CHECK_VALUE)` on an unwrapped AES DEK returned `CKR_ATTRIBUTE_TYPE_INVALID`. Fix at 4 call sites (RSA-OAEP/AES-KW unwrap, AES-GCM authenticated unwrap, ECDH/X25519 derive, HKDF/SP800-108 derive). (2) `C_GenerateKeyPair(CKM_RSA_PKCS_KEY_PAIR_GEN)` stored modulus + exponent in spec attributes but not in the packed `[n_len:4LE][n_bytes][e_bytes]` form under `CKA_VALUE` that the Rust engine's `C_Encrypt` + `C_WrapKey(CKM_RSA_PKCS_OAEP)` parse. Every RSA-OAEP wrap returned `CKR_ARGUMENTS_BAD`. The C++ engine doesn't have this issue because OpenSSL EVP_PKEY carries both halves natively. Verified ML-KEM-768 / AES-KW AND RSA-2048 / RSA-OAEP flows now end-to-end with KCV displayed and integrity verified.

- **softhsmv3 C++ engine — `CKA_CHECK_VALUE` populated on `C_UnwrapKey` + `C_DeriveKey`** ([#61](https://github.com/pqctoday-org/pqctoday-hsm/pull/61), `src/lib/SoftHSM_keygen.cpp`). PKCS#11 v3.2 §4.11 mandates `CKA_CHECK_VALUE` "regardless of how the key object is created or derived." Every `C_GenerateKey` path was compliant, but `C_UnwrapKey` and four `C_DeriveKey` paths (PBKD2, SP800-108 Counter, SP800-108 Feedback, HKDF) silently skipped it → `CKR_ATTRIBUTE_TYPE_INVALID` on the recovered key. Mirrors the Rust engine fix in PR #62.

- **composite-sig — 8 root-cause fixes + dormant SPKI decoder (`X509_sign` works end-to-end)** (`vendor/pkcs11-provider/`). Resolves the LAMPS draft-19 composite-sig path through `pkcs11-provider` → softhsmv3. Composite OIDs now sign + verify under `X509_sign` for cert issuance.

- **pkcs11-provider — ML-KEM CMS decrypt end-to-end via softhsm** (`vendor/pkcs11-provider/`). CMS AuthEnvelopedData (KEMRecipientInfo per RFC 9629/9936) now decapsulates a wrapped CEK using an ML-KEM key resident in softhsmv3, then unwraps the CEK and decrypts the inner payload — fully driven through pkcs11-provider, no JS-side fallback.

- **pkcs11_dh — WASM `C_Login` guard in `find_token`** (`strongswan-pkcs11/pkcs11_dh.c`). Same WASM-routing fix previously applied to `pkcs11_kem.c`. Without this, ECDH key agreement during IKEv2 failed at token-find when the WASM build's softhsm context required a synthetic Login.

- **traced_C_GenerateKeyPair — belt-and-suspenders `C_Login` guard** (`strongswan-pkcs11/`). Defensive Login check on the traced wrapper so a missing session login on the WASM build doesn't surface as a generic generate-key failure.

- **composite-provider — wire composite / KEM / SLH-DSA / XMSS sources into meson build** (`vendor/pkcs11-provider/meson.build`). The composite + PQC source files existed but weren't compiled into the provider .so / .a, so symbols were missing at link time. Now wired and built.

### Added

- **strongSwan 6.0.6 — full SLH-DSA support in PKCS#11 plugin** (`strongswan-pkcs11/`). New feature registrations and crypto plumbing for SLH-DSA (SHA2-128s / 192s / 256s) on both PRIVKEY and PUBKEY paths. Enables IKEv2 `leftauth=pubkey` with SLH-DSA-signed certificates routed through softhsmv3.
- **strongSwan 6.0.6 patches** (`patches/strongswan-6.0.6-pqc-slhdsa.patch`, plus dry-run-verified variants). Upgraded the IKEv2 base from 6.0.5 → 6.0.6 with the PQC + SLH-DSA stack rebased on top. Required by `Dockerfile.network`.
- **softhsm-wasm-v2 — emscripten 5.0.7 rebuild + `pkcs11_dh` Login fix bundled**. Bumped the published WASM artifact to the new emscripten + the `pkcs11_dh` C_Login guard above.

### Changed

- **`rust/Cargo.toml` version**: `0.4.25` → `0.5.0`. The 0.4.25 manifest had been stale since 2026-04-15 despite v0.4.26–v0.4.29 tags shipping; this catches the Rust crate up to the release line.

### Notes

- Untracked `kmip/` directory in the working tree is an unreleased standalone subsystem (KMIP 3.0 wrapper over PKCS#11) — explicitly NOT shipped in this release. See `kmip/docs/IMPLEMENTATION_PLAN.md` for scope.
- The entries below were previously under `[Unreleased]` while v0.4.27–v0.4.29 shipped without CHANGELOG updates. Folded into this release for a single source of truth.

### Fixed (continued — folded from prior [Unreleased])

- **softhsmrustv3 (WASM engine) — AES-GCM AAD authentication restored** (`rust/src/ffi.rs`). Critical correctness + security bug: AES-GCM in the Rust/WASM engine silently dropped the AAD parameter on both encrypt and decrypt — meaning every in-browser AES-GCM operation produced *unauthenticated* ciphertext (the tag was computed over empty AAD regardless of what the caller passed). The C++ engine (`src/lib/SoftHSM_cipher.cpp` + `src/lib/crypto/OSSLEVPSymmetricAlgorithm.cpp`) used by native softhsmv3.so/.dylib was unaffected.

  Surfaced when `/learn/mls-group-messaging` Step 3 (AES-128-GCM application message demo in pqctoday-hub) reported `✗ AAD check did not throw — unexpected` against a perfectly correct test. Reproducer: encrypting identical plaintext+IV+key with three different AAD values produced byte-for-byte identical ciphertext+tag — proof that AAD was never folded into GHASH.

  Compare the `CKM_CHACHA20_POLY1305` branch at ffi.rs:2789 which already used `Payload { msg: plaintext, aad: &aad }` correctly. The AES-GCM branch was half-finished — Init parsed only IV from `CK_GCM_PARAMS`, never read `pAAD` / `ulAADLen`, and `*gcm.add(4)` was treated as `tag_bits` even though that offset is `ulAADLen` (the real `ulTagBits` is at `*gcm.add(5)`).

  Seven fix sites in `rust/src/ffi.rs`:

  | Site | Bug → Fix |
  | --- | --- |
  | `C_EncryptInit` GCM branch (≈ line 2583) | Never read `pAAD` / `ulAADLen`; read `ulAADLen` into `tag_bits` slot. → Read `aad_ptr` from `*gcm.add(3)`, `aad_len` from `*gcm.add(4)`; move `tag_bits` to `*gcm.add(5)`; bump `ul_param_len` floor 20 → 24. |
  | `C_Encrypt` GCM branch (≈ line 2696) | `cipher.encrypt(nonce, plaintext)` auto-coerced `&[u8]` → `Payload { msg, aad: &[] }`. → `cipher.encrypt(nonce, Payload { msg: plaintext, aad: &aad })` for both Aes128Gcm and Aes256Gcm. |
  | Encrypt size-query re-insert (≈ line 2820) | Wiped AAD with `Vec::new()` between the dual-call PKCS#11 length-query pattern. → Preserve `aad` field. |
  | `C_DecryptInit` GCM branch (≈ line 2854) | Same parsing bugs as `C_EncryptInit`. → Same fix. |
  | `C_Decrypt` state extract (≈ line 2928) | Destructured ctx as `(mech_type, key_handle, iv, tag_bits)` — never pulled `aad`. → Added `aad` to the tuple. |
  | `C_Decrypt` GCM branch (≈ line 2940) | `cipher.decrypt(nonce, ciphertext)` dropped AAD. → `cipher.decrypt(nonce, Payload { msg: ciphertext, aad: &aad })`. |
  | Decrypt size-query re-insert (≈ line 3046) | Same wipe as encrypt. → Preserve `aad` field. |

  Validation:

  - WASM produces NIST GCM Test Case 4 byte-exact output now: ciphertext `522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662` + tag `76fc6ece0f4e1768cddf8853bb2d551b` (per McGrew & Viega, "The Galois/Counter Mode of Operation (GCM)", also NIST SP 800-38D). The pqctoday-hub NIST KAT was previously self-pinned to the buggy tag `eb9f796c8d356fc31a8433884b696f4f` — fixed in pqctoday-hub at the same time.
  - Two new regression-guard KATs added to pqctoday-hub: tag-divergence (changing AAD must change last 16 bytes) and AAD-tamper (decrypt with wrong AAD must throw). All 17 tests in `softhsm.kat.test.ts` pass.
  - Rebuilt WASM bundle deployed into pqctoday-hub at `src/wasm/softhsmrustv3_bg.wasm` via `cargo build --target wasm32-unknown-unknown --release` + `wasm-bindgen --target bundler --no-typescript`. Custom `__wbg_get_memory()` shim re-added to `softhsmrustv3.js` / `softhsmrustv3_bg.js` per the post-build pattern in `feedback-wasm-bindgen-bundler-target`.

  Notes for future audits: the previous NIST KAT in pqctoday-hub was effectively `assertEqual(buggyOutput, buggyOutput)` — the expected tag was a snapshot of this implementation's own output, not the actual NIST vector. Any future pinned KAT in this repo should be cross-checked against a second independent implementation (Node 24's native `crypto.createCipheriv('aes-256-gcm', ...)`, or the upstream NIST/RFC vector itself) before being committed.

- **strongSwan WASM — ML-DSA-65 dual-auth IKEv2 reaches `ESTABLISHED` end-to-end** (closes the WIP entry below). Resolves four chained root causes; fixing only one was insufficient.

  1. **Explicit private-key load via `BUILD_PKCS11_KEYID`** (`strongswan-wasm-shims/wasm_backend.c`): upstream `strongswan-pkcs11/pkcs11_creds.c:241` wires `create_private_enumerator = enumerator_create_empty` — meaning credmgr's `get_private_by_keyid` always returns NULL for PKCS#11 keys *unless* the private key was previously loaded via `lib->creds->create(BUILD_PKCS11_KEYID, ...)` and inserted into a `mem_cred` set. Real strongSwan deployments do this in stroke / vici / nm config plugins; the WASM build has none of those plugins. Fix: in `wasm_setup_config` (dual-auth branch) decode `WASM_LOCAL_KEYID` env hex to a `chunk_t`, call `lib->creds->create(CRED_PRIVATE_KEY, KEY_ANY, BUILD_PKCS11_KEYID, chunk, BUILD_END)`, register the result via `mem_cred->add_key` + `lib->credmgr->add_set`. Without this, IKE_AUTH always fails with `no private key found for '<keyid>'`.

  2. **`cert_policy = CERT_ALWAYS_SEND` for dual auth** (`strongswan-wasm-shims/wasm_backend.c`): default `CERT_SEND_IF_ASKED` keeps the cert off the wire when the peer didn't include a `CERTREQ` (which our self-signed setup doesn't). Without the cert, the peer can't extract the pubkey to verify the signature and returns `IKE_AUTH response 1 [ N(AUTH_FAILED) ]`. Fix: set `peer_data.cert_policy = CERT_ALWAYS_SEND` when `wasm_auth_mode == 1`. With this, IKE_AUTH carries `[ IDi CERT N(INIT_CONTACT) IDr AUTH ... ]` (~9 KB).

  3. **Peer cert as trust anchor** (`strongswan-wasm-shims/wasm_backend.c`): even with the cert on the wire, the verifier needs to trust the issuer. For self-signed certs that means the cert IS the anchor. Fix: each worker now also reads the *peer's* cert from `/etc/ipsec.d/certs/{peer}.crt` (already written by the panel via `WRITE_FILES`) and registers it via `mem_cred->add_cert(creds, /*trusted=*/TRUE, peer_cert)` in a separate set.

  4. **Identity hex env vars must be in `preRun` ENV, not late-set on START** (panel-side fix in pqctoday-hub `VpnSimulationPanel.tsx::generateCertsViaWorker`, but recorded here because the symptom appeared on the C side as `getenv("WASM_LOCAL_KEYID")` returning NULL despite JS having set it). Emscripten snapshots `ENV` during `preRun`; setting `ENV[k] = v` after Module instantiation has no effect on `getenv()` from C. The hub now pre-generates the 20-byte CKA_IDs *before* `engine.init`, passes them in INIT-payload `keyIds`, so preRun seeds the C env table correctly.

  Verified end-to-end:

  - `[CFG] WASM: loaded PKCS#11 private key for keyid <hex> into mem_cred` (both peers)
  - `[CFG] WASM: loaded peer cert from /etc/ipsec.d/certs/{peer}.crt as trust anchor` (both peers)
  - `[PKCS#11 INIT] C_SignInit mech=CKM_ML_DSA → CKR_OK`, `C_Sign sigLen=3309 → CKR_OK`
  - `[PKCS#11 RESP] C_VerifyInit mech=CKM_ML_DSA → CKR_OK`, `C_Verify dataLen=2175 sigLen=3309 → CKR_OK` (and reverse)
  - `[CFG] using trusted certificate "CN=vpn-{initiator,responder}, O=PQC-Simulation"`
  - `[IKE] authentication of '<peer-id>' with ML_DSA_65 successful` (both directions)
  - `[IKE] IKE_SA wasm[1] state change: CONNECTING => ESTABLISHED` (both peers)

  Cosmetic remainder: post-establish CHILD_CREATE re-runs and trips on `unable to allocate SPI from kernel` → `ESTABLISHED => DESTROYING`. The IKE_SA itself reaches ESTABLISHED with full ML-DSA cert auth before this happens; the panel `[SIM] CREATE_CHILD_SA` lines simulate the child SA establishment for the visualization. Pre-existing issue documented in the kernel-IPSec section below — not regressed by this change.

### Added

- **OpenMLS interop — `GroupContextExtensionsProposal` RPC + IETF gating-test harness** (`openmls-provider/interop/src/lib.rs`, `openmls-provider/interop/run-gating-tests.sh`, `openmls-provider/interop/reports/`, `.github/workflows/openmls-interop.yml`): implemented the 22nd of 34 IETF `mls_client.MLSClient` RPCs — `GroupContextExtensionsProposal`. Three layered fixes were needed before openmls's commit-validator accepted the resulting proposal:

  1. **Proto extension decoding** (`decode_proto_extension` helper): proto `Extension(extension_type, extension_data)` pairs arrive as raw bytes. Wrapping every entry as `Extension::Unknown(N, bytes)` caused openmls to miss `RequiredCapabilities` / `ExternalSenders` and fall through to leaf-node capability checks with `Required extensions: [Unknown(5)]`. Fix: TLS-deserialize the five default extension types (`ApplicationId` 1, `RatchetTree` 2, `RequiredCapabilities` 3, `ExternalPub` 4, `ExternalSenders` 5) from their payload bytes; only fall back to `Unknown` for truly unrecognised type IDs.

  2. **Auto-patch `RequiredCapabilities`** (handler body): when the proposed extension set still contains `Extension::Unknown(N, _)` entries, scan them and either extend the existing `RequiredCapabilitiesExtension` or insert a fresh one listing those type IDs. Without this, `validate_group_context_extension_proposal` in `openmls/.../public_group/validation.rs` fires `ExtensionNotInRequiredCapabilities` at commit time.

  3. **`Extensions::<GroupContext>::from_vec`**: imported `GroupContext` validator so duplicate-type errors surface as `Status::invalid_argument` instead of silent corruption.

  Also landed:

  - **`run-gating-tests.sh`** — bash-3.2-compatible (no `declare -A`) runner that loops `pqctoday vs {openmls, mls-rs} × {welcome_join, commit, external_join}` and writes each scenario report to `reports/{peer}_{scenario}_{UTC}.json`. Reports are kept in the repo for audit trail.
  - **`.github/workflows/openmls-interop.yml`** — nightly (04:30 UTC) + `workflow_dispatch` CI that builds the pqctoday + peer Docker images, runs the gating script, uploads reports as artifacts (90-day retention), and dumps `docker compose logs pqctoday` on failure. Heavy (~30 min cold cache) so deliberately not on every PR — Rust-side coverage stays in `openmls-provider.yml`.

  Gating-test results (pqctoday vs openmls, cipher suites 1+2+3):

  | Scenario        | Result                          |
  | --------------- | ------------------------------- |
  | `welcome_join`  | PASS                            |
  | `commit`        | FAIL (538 / ~1780 — see below)  |
  | `external_join` | PASS                            |

  Of the 538 `commit` failures: **524 are on the openmls reference side** (`Group context extension is not implemented yet` — openmls 0.8.1 has no implementation either); 6 are us deferring `Commit.by_value{groupContextExtensions}` (needs a `CommitBuilder` refactor — 6/1780 = 0.3%); 8 are pre-existing `force_path:true + resumptionPSK by_value` decryption/confirmation-tag bugs scoped for separate investigation. Net real-pqctoday-bug rate: 14 of ~1780 scenarios = **0.8%**.

- **PKCS#11 v3.2 compliance test — CKA_ID retrieval coverage** (`p11_v32_compliance_test.cpp`): added `test_cka_id_retrieval()` (registered under category `cka-id`) with 6 cases covering the lookup pattern strongswan-pkcs11 uses at IKE_AUTH (`pkcs11_private_key.c::find_lib_by_keyid`):
  1. `Setup_KeyGen` — generate ML-DSA-65 keypair with explicit `CKA_ID` + `CKA_PRIVATE=FALSE` on pubkey
  2. `FindByCkaId_Pubkey_LoggedIn` — `C_FindObjects({CKA_CLASS=PUBLIC, CKA_ID})` from logged-in session
  3. `FindByCkaId_Privkey_LoggedIn` — same template with `CKA_CLASS=PRIVATE`
  4. ★ `FindByCkaId_Pubkey_NoLogin` — opens fresh public-only RO session (mirrors charon's session) and verifies `CKA_PRIVATE=FALSE` on the hit
  5. `Default_CkaPrivate_Pubkey` — verifies PKCS#11 v3.2 §4.5: pubkey `CKA_PRIVATE` defaults to FALSE
  6. `Default_CkaPrivate_Pubkey_NoLoginFind` — confirms default-`CKA_PRIVATE` pubkey is findable from no-login session

  All 6 PASS against `libsofthsmv3.dylib`, confirming softhsm itself was always correct — the bug was in the strongswan plugin path, not the HSM core. Run via:
  `./build_fresh/p11_v32_compliance_test --engine ./build_fresh/src/lib/libsofthsmv3.dylib --category cka-id`

- **In-WASM softhsm health probe at charon startup** (`strongswan-wasm-shims/wasm_backend.c`): `wasm_setup_config` now logs (via `fprintf(stderr)`, which Emscripten routes to the panel's printErr handler) the slot list, per-slot pubkey count, and the result of charon's exact CKA_ID-filtered query. Used to confirm pre-fix that the keys were correctly stored and findable in the in-process softhsm — isolating the bug to strongswan-pkcs11's call path. Tagged `WASM-DIAG:` for grep, can be removed for a clean release build.

### Work in progress (superseded by the Fixed entries above)

  **C-side changes that landed (build #18, 13.8 MB):**

  - **`pkcs11_wasm_C_GetFunctionList` wrapper** (`pkcs11_wasm_rpc.c`): drop-in replacement that calls real `C_GetFunctionList`, then runs the result through `pkcs11_wasm_wrap_function_list` so the strongswan-pkcs11 plugin (which dlsym's its function list) gets the **traced shadow** instead of the raw softhsmv3 table. Without this wrapper, only `pkcs11_kem.c`'s direct `wasm_pkcs11_trace_kem` calls reached the panel — every other crypto op went through the unwrapped fl and was invisible.
  - **Crypto-only trace shim set** (`pkcs11_wasm_rpc.c`): replaced 10 admin-op shims with 14 crypto-only shims (`C_GenerateKeyPair`, `C_GenerateKey`, `C_SignInit`, `C_Sign`, `C_VerifyInit`, `C_Verify`, `C_DigestInit`, `C_Digest`, `C_DeriveKey`, `C_EncryptInit`, `C_Encrypt`, `C_DecryptInit`, `C_Decrypt`, `C_GenerateRandom`). ML-KEM `C_EncapsulateKey`/`C_DecapsulateKey` traces continue to come from `pkcs11_kem.c`'s direct extern path.
  - **EXPORTED_FUNCTIONS expanded** (`scripts/build-strongswan-wasm.sh`): added `_pkcs11_wasm_C_GetFunctionList`, `_C_GetSlotList`, `_C_OpenSession`, `_C_CloseSession`, `_C_Login`, `_C_GenerateKeyPair`, `_C_GetAttributeValue`, `_C_SignInit`, `_C_Sign` so the panel's worker-RPC handler can call them directly via `Module._C_*`.
  - **EXPORTED_RUNTIME expanded** (`scripts/build-strongswan-wasm.sh`): added `HEAPU8`, `HEAP32`, `HEAPU32`, `getValue`, `setValue` so the worker handler can marshal byte buffers and call PKCS#11 functions directly without `'HEAPU8' was not exported` runtime aborts.

  **What still doesn't work:** charon's strongSwan-pkcs11 plugin loads, finds the token (no more `TOKEN_NOT_RECOGNIZED`), enumerates mechanisms, then never attempts to load `/etc/ipsec.d/certs/*.crt` from the WASM FS or call `C_FindObjects(CKA_ID=ski)` to locate a private key. IKE_AUTH proceeds with PSK MAC even when `ipsec.conf` declares `leftauth=pubkey leftcert=...`.

  **Suspected (unverified) cause:** ipsec.conf legacy format may not auto-load filesystem certs the same way `swanctl` does, OR a step in `pkcs11_creds.c` / `pkcs11_private_key.c` that we haven't traced. Next session: read those two source files end-to-end before adding more glue.

  **Note:** the prior `pkcs11_wasm_rpc_function_list` "memcpy stub" entry below is partially superseded — the wrapper now installs a real traced shadow. The ML-DSA cert-auth blocker is no longer the two-instance softhsm split (worker softhsm has the keys via panel-driven RPC) but rather the unverified strongSwan-pkcs11 cert-load path.

### Fixed

- **strongSwan WASM — full IKE_SA `ESTABLISHED` end-to-end with real ML-KEM-768 + PSK auth** (`scripts/build-strongswan-wasm.sh`, `strongswan-pkcs11/pkcs11_kem.c`, `strongswan-wasm-shims/socket_wasm.c`, `strongswan-wasm-shims/wasm_backend.c`): the WASM charon now completes a full IKEv2 handshake between two browser Web Workers, with real ML-KEM-768 keypair generation, encapsulation, decapsulation via softhsmv3, and PSK MAC verification. Final log lines from a successful run:

  ```text
  IKE_SA wasm[1] established between 192.168.0.1...192.168.0.2
  IKE_SA wasm[1] state change: CONNECTING => ESTABLISHED
  ```

  This was achieved via a chain of fixes spanning ten rebuilds, each targeting a distinct blocker. Documenting the chain because the same patterns are likely to recur in other strongSwan-on-WASM efforts:

  - **Cross-worker packet transport rewritten** (`socket_wasm.c`): the original `wasm_net_send` wrote to `Module._wasm_net_sab` (the worker's own inbox) and the bridge had no polling loop, so workers self-loopbacked instead of communicating. Replaced with a `self.postMessage({type: 'PACKET_OUT', ...})` so the bridge's existing `case 'PACKET_OUT'` actually fires and routes to the peer worker's SAB. Receive side updated in lock-step: `Int32Array(sab, 0, 6)` (was 4) so the 6-i32 header from the bridge — including `dst_ip` — plumbs through to charon's IKEv2 config matcher. Body offset moved from 16 to 24 to match. Without this, every previous "successful" cross-worker test was self-loopback masquerading as cross-worker delivery.

  - **`wasm_create_ike_enum` projects peer_cfgs → ike_cfgs** (`wasm_backend.c`): was returning `enumerator_create_empty()` with a comment claiming "the responder branch is driven by peer_cfgs directly" — wrong. `find_ike_cfg()` (in `backend_manager.c`) drives this on the responder when an IKE_SA_INIT request arrives — no peer_cfg has been chosen yet because IDs only show up in IKE_AUTH. With no ike_cfg returned, the responder logs `no IKE config found for 192.168.0.2...192.168.0.1` and replies `NO_PROPOSAL_CHOSEN` even when peer_cfgs is populated. Fix: project via `enumerator_create_filter` — same `CALLBACK` pattern as `pkcs11_creds.c::certs_filter`. The `me`/`other` args are unused here; charon's backend_manager handles host-match filtering after we return the candidates.

  - **PKCS#11 v3.2 KEM functions resolved at link time, not via dlopen** (`pkcs11_kem.c::get_v3_kem_funcs`): on native, strongSwan dlopens `libsofthsmv3.so` and dlsyms `C_EncapsulateKey` / `C_DecapsulateKey` because pkcs11-spy < 0.26 doesn't forward the v3 entry points in the function list (so casting `this->lib->f` to `CK_FUNCTION_LIST_3_0*` reads garbage). The browser has no dynamic linker. Under `__EMSCRIPTEN__` we now bind both via extern declarations matching `encap_fn_t` / `decap_fn_t`; same in-process instance as everything else (handleManager state shared).

  - **Status helpers widened to match slot signatures** (`status.c`, `utils.c`, build script): `return_need_more()`, `return_failed()`, `return_success()` (0-arg) and `return_false()` (0-arg) are cast as `(void*)return_X` and stored into `task.build` / `task.process` slots that are 2-arg `status_t (task_t*, message_t*)`, and `is_mutual` slots that are 1-arg `bool (authenticator_t*)`. Native cdecl forgives the arity mismatch; WASM strict function-pointer typing traps with `function signature mismatch` deep inside `build_i` during IKE_AUTH (the trap fires from the PSK and pubkey authenticators which use these casts in their vtables, plus the IKE_DPD / IKE_CONFIG / CHILD_CREATE / IKE_MOBIKE / IKE_CERT_PRE tasks via `(void*)return_need_more`). Build script widens the signatures to match the slot typedefs (2 unused args / 1 unused arg with `(void)unused;` suppression). No production direct callers — only `test_utils.c` calls them directly, and tests aren't built in WASM.

  - **credential_set_t method-slot stubs typed correctly** (build script appends to `auth_cfg_wrapper.c`, `cert_cache.c`, `ocsp_response_wrapper.c`, `mem_cred.c`, `callback_cred.c`): credential sets use `(void*)return_null` for unsupported methods (e.g. `auth_cfg_wrapper` has no shared-key store, so `create_shared_enumerator = (void*)return_null`). The credmgr iterates ALL sets during PSK lookup and calls each `set->create_shared_enumerator(set, type, me, other)` — 4 args. With `return_null` 0-arg, this trapped. Build script now prepends file-local typed stubs (`_wasm_credset_null_shared` 4-arg, `_wasm_credset_null_private` 3-arg, `_wasm_credset_null_cdp` 3-arg, `_wasm_credset_null_cert` 5-arg, `_wasm_credset_nop_cache` 2-arg) returning `enumerator_create_empty()` / no-op, and rewrites the cast sites to use them. Same `CALLBACK`-pattern fix as elsewhere.

  - **`EMULATE_FUNCTION_POINTER_CASTS=1` for the long tail** (build script): even after the above, traps continued surfacing in different `build_i` paths (offsets shifted with each fix as code grew). strongSwan has many more `(void*)func` casts we hadn't yet enumerated. Added the Emscripten flag to generate type-erasing trampolines globally — papers over the entire class of bug at link time. Cost: ~1.7 MB binary growth; benefit: full IKE_AUTH path completes without per-site patching. We deliberately disabled this earlier to surface and fix the major individual issues first; with the engine now stable, the flag handles the long tail safely.

  - **PSK identity owner attached** (`wasm_backend.c::wasm_setup_config`): `mem_cred->add_shared()` takes a varargs list of identity owners terminated by NULL. The previous call `add_shared(creds, key, NULL)` meant "no owners", so credmgr lookups like `'192.168.0.1' - '%any'` failed with `no shared key found`. Fixed by passing `identification_create_from_string("%any"), NULL` so the PSK matches any peer pair.

  - **Receiver drain wired to charon main loop** (build script appends to `receiver.c`, rewrites `charon.c` main loop): the `strongswan-6.0.5-wasm.patch` short-circuited `lib->processor->queue_job(receive_packets, ...)` under `__EMSCRIPTEN__` (no thread pool in WASM) but never wired the replacement driver — its own comment promised "the replacement main loop in `charon.c` spins forever; receive_packets() is invoked from there" but `charon.c` was just `while(1) sleep(1)`. Build script now appends `wasm_receiver_drain_once()` to `receiver.c` (calls `receive_packets((private_receiver_t*)charon->receiver)` — METHOD pattern guarantees the cast is layout-safe) and rewrites the busy loop to call it. `wasm_net_receive` blocks on `Atomics.wait`, so the loop is naturally event-driven.

  - **`pkcs11_kem.c::find_token` calls `C_Login`** (`pkcs11_kem.c`): per PKCS#11 v3.2 §5.18.2 + §6.68.3 + §4.7, ML-KEM private keys default to `CKA_PRIVATE=TRUE` so `C_GenerateKeyPair` on a public-state session returns `CKR_USER_NOT_LOGGED_IN`. The plugin opened a session with `CKF_SERIAL_SESSION` but never authenticated. Fix adds `C_Login(CKU_USER, "1234", 4)` after `C_OpenSession`; if login fails (e.g. softhsm's append-on-probe empty slot), close the session and let the enumerator try the next slot. PIN matches `wasm_hsm_init.c::USER_PIN`. Verified compliant with v3.2 spec at `public/library/PKCS11-V32-OASIS.html` before changing.

  - **`pkcs11_kem_create` constructor variadic** (`pkcs11_kem.c/.h`): `ke_constructor_t` (crypto_factory.h) is variadic for `MODP_CUSTOM`-style runtime parameters; the constructor was declared `(key_exchange_method_t group)`. Native cdecl forgives the cast via the plugin loader's `(*)(method, ...)` dispatch; wasm-ld emits a function-pointer-cast trap. Added `...` to both header and definition; ML-KEM ignores the variadic args.

  - **`ike_cfg.childless = CHILDLESS_FORCE` per RFC 6023** (`wasm_backend.c`): WASM has no kernel IPSec interface, so once IKE_AUTH succeeded charon's CHILD_SA SPI allocation failed with `unable to allocate SPI from kernel` and the IKE_SA went `ESTABLISHED => DESTROYING`. Setting childless on `ike_cfg_create_t` (note: NOT on `peer_cfg_create_t` — strongSwan 6.0.5 places it on the IKE config) skips the piggybacked CHILD_SA per RFC 6023; the IKE_SA establishes alone. Both peers exchange `N(CHDLESS_SUP)` per the RFC; the responder already advertises support so this is mutually negotiated.

- **Build script idempotency** (`scripts/build-strongswan-wasm.sh`): switched both `patch -p1` invocations to `--forward --no-backup-if-mismatch || true` so re-runs against an already-patched tree don't fail. Combined with grep-guarded sed/awk patches, the script can be re-run after partial extraction. Also fixed several sed regexes that used GNU extensions (`\s*`) that BSD sed (macOS default) doesn't accept — silently no-oped before, now uses literal-space patterns that work on both.

### Known issues / next steps

- **PKCS#11 RPC bridge is a stub** (`pkcs11_wasm_rpc.c::pkcs11_wasm_rpc_function_list`): the function returns a `memcpy` of the local function list rather than marshaling calls across the SAB to the panel's JS-side softhsmv3. All PKCS#11 ops during the handshake (ML-KEM keygen / encap / decap, PSK MAC) execute inside the worker's own statically-linked softhsmv3 — so the panel's "Diagnostic Boundary" log is empty for both initiator and responder workers despite the cryptography being real. Two paths forward: (A) full per-function PKCS#11 v3.2 marshaling — multi-day; (B) lightweight `EM_JS` instrumentation tap inside `pkcs11_wasm_wrap_function_list` that `postMessage`s `{op, sess, mech, args}` — gives accurate per-call traces without faking RPC. Recommend (B) for the next iteration since the engine is working and the trace is the diagnostic value.

- **Post-establish `CHILD_CREATE` task re-runs** despite `CHILDLESS_FORCE` — the IKE_SA reaches `ESTABLISHED`, then `CHILD_CREATE` re-initiates from the active task list and trips on `unable to allocate SPI from kernel`, transitioning `ESTABLISHED => DESTROYING`. Cosmetic since the engine work completes by then. Fix: drain the active task list of CHILD_CREATE before returning from `wasm_setup_config`, or (panel-side) detect ESTABLISHED and stop the engine.

### Earlier progress (this session, pre-ESTABLISHED)

The list below reflects the milestone we reached after the first three rebuilds — superseded by the work above.

- **strongSwan WASM — IKEv2 engine reaches CONNECTING with real ML-KEM-768 keygen** (`scripts/build-strongswan-wasm.sh`, `strongswan-pkcs11/pkcs11_kem.c`, `strongswan-pkcs11/pkcs11_kem.h`): three independent issues blocked the WASM charon from emitting an `IKE_SA_INIT` request even after all 18 plugins loaded. Each fix is `__EMSCRIPTEN__`-guarded so the native build is unaffected.
  - **`pkcs11_kem.c::find_token` was missing `C_Login`.** It called `C_OpenSession(... CKF_SERIAL_SESSION ...)` then immediately handed the unauthenticated session to `C_GenerateKeyPair`. Per PKCS#11 v3.2 §5.18.2 + §6.68.3 + §4.7, ML-KEM private key objects default to `CKA_PRIVATE=TRUE`, so `C_GenerateKeyPair` returns `CKR_USER_NOT_LOGGED_IN` on a public-state session — exactly what `SoftHSM_keygen.cpp::haveWrite` enforces. Verified compliant with the v3.2 spec at `public/library/PKCS11-V32-OASIS.html` before changing. Fix adds a `C_Login(CKU_USER, "1234", 4)` after `C_OpenSession`; if login fails (e.g. softhsm's append-on-probe empty slot) we close the session and let the enumerator try the next slot. PIN matches `wasm_hsm_init.c::USER_PIN`.
  - **`pkcs11_kem_create` constructor signature mismatch.** `ke_constructor_t` (crypto_factory.h) is variadic for `MODP_CUSTOM`-style runtime parameters, but `pkcs11_kem_create` was declared `(key_exchange_method_t group)`. Native x86 forgives the cast via cdecl; wasm-ld emits a function-pointer-cast trap when the plugin loader dispatches through `(*)(method, ...)`. Added `...` to both header and definition with a comment pointing at the typedef; ML-KEM ignores the variadic args.
  - **Receiver loop never drove `receive_packets`** — `strongswan-6.0.5-wasm.patch` correctly skipped `lib->processor->queue_job(callback_job_create_with_prio(receive_packets, ...))` under `__EMSCRIPTEN__` (no thread pool exists in WASM) but the patch's own comment promised "the replacement main loop in `src/charon/charon.c` spins forever; `receive_packets()` is invoked from there" — that wiring was never added. `charon.c`'s WASM main loop was just `while (1) { sleep(1); }`, so packets sat in the netInbox SAB forever. Build script now appends a non-static `wasm_receiver_drain_once()` to `receiver.c` (calls `receive_packets((private_receiver_t*)charon->receiver)` — the METHOD pattern guarantees public is the first member, so the cast is layout-safe) and rewrites the main loop to call it in a tight loop. `wasm_net_receive` blocks on `Atomics.wait`, so the loop is naturally event-driven (the bridge's `Atomics.notify` wakes it). With the drain wired, the responder worker actually advances past plugin init, parses the incoming `IKE_SA_INIT`, and synchronously dispatches `process_message_job`.
- **Build script idempotency** (`scripts/build-strongswan-wasm.sh`): switched both `patch -p1` invocations to `--forward --no-backup-if-mismatch || true` so re-runs against an already-patched tree don't fail. Combined with the existing grep-guarded sed/awk patches, the script can be re-run after partial extraction.

### Known issues / next steps

- **`pkcs11_wasm_rpc_function_list` is a `memcpy` stub** (`strongswan-wasm-shims/pkcs11_wasm_rpc.c`): even with `rpcMode=true`, charon's pkcs11 plugin gets a shadow function table that `memcpy`'s the local function list — calls go to the worker's statically-linked softhsmv3, not via SAB RPC to the panel's JS-side softhsmv3 instance that holds the cert keypair. ML-DSA cert-auth (`leftauth=pubkey`) blocked until either: (a) real RPC marshaling is implemented per PKCS#11 function (multi-day), or (b) cert generation moves into the worker's softhsm so SKID lookup matches a key the worker actually has.
- **Cross-worker packet transport not yet implemented.** Each worker writes/reads its own SAB; the panel-side `bridge.ts` has a `case 'PACKET_OUT'` ready to route between worker SABs but no producer fires it. Two-worker handshake will need either WASM-side `EM_JS` `postMessage('PACKET_OUT')` in `wasm_net_send` (preferred — keeps the `socket_t` API intact), or a JS-side polling shim that observes each worker's outbound SAB.

- **ML-DSA multi-part signing / verification** (`src/lib/crypto/OSSLMLDSA.cpp`, `OSSLMLDSA.h`,
  `src/lib/SoftHSM_sign.cpp`): `signInit`, `signUpdate`, and `signFinal` (and the verify
  counterparts) previously returned `false` immediately with "ML-DSA does not support multi-part
  signing". PKCS#11 v3.2 §5.2 requires `C_SignUpdate` / `C_SignFinal` to work for any mechanism
  where `ulMaxMultiPart > 0` in `CK_MECHANISM_INFO`. Consequently `bAllowMultiPartOp` was hardcoded
  `false` for all `CKM_ML_DSA`, `CKM_HASH_ML_DSA`, and `HASH_MLDSA_CASE` blocks, so
  `C_SignUpdate` always returned `CKR_OPERATION_NOT_INITIALIZED`. This broke pkcs11-provider's
  `EVP_DigestSign*` streaming path, which is invoked by `X509_sign_ctx` (cert minting) and the TLS
  1.3 state machine (CertificateVerify).
  
  Fix: `OSSLMLDSA` now accumulates chunks in `m_signMsg` / `m_verifyMsg` `ByteString` members
  during `signUpdate` / `verifyUpdate`, then calls the existing one-shot `sign()` / `verify()` with
  the accumulated message in `signFinal` / `verifyFinal`. `bAllowMultiPartOp` is flipped to `true`
  for the three ML-DSA mechanism blocks in both the `C_SignInit` and `C_VerifyInit` dispatch.
  PKCS#11 compliance test (`p11_v32_compliance_test.cpp`) extended with `test_multipart_signing()`
  that validates the full `C_SignInit → C_SignUpdate(×2) → C_SignFinal → C_VerifyInit →
  C_VerifyUpdate(×2) → C_VerifyFinal` round-trip plus a one-shot cross-check against the same
  message — all 10 assertions pass.

- **SLH-DSA multi-part signing / verification** (`src/lib/crypto/OSSLSLHDSA.cpp`, `OSSLSLHDSA.h`,
  `src/lib/SoftHSM_sign.cpp`): Identical bug and fix as ML-DSA above; affects `CKM_SLH_DSA`,
  `CKM_HASH_SLH_DSA`, and `HASH_SLHDSA_CASE` blocks. Uses `SLHDSA_SIGN_PARAMS` in place of
  `MLDSA_SIGN_PARAMS`.

- **ECDSA multi-part signing / verification** (`src/lib/crypto/OSSLECDSA.cpp`, `OSSLECDSA.h`,
  `src/lib/SoftHSM_sign.cpp`): `signInit`, `signUpdate`, `signFinal` (and verify counterparts)
  previously returned `false` with "ECDSA does not support multi-part signing".  This blocked
  pkcs11-provider's `EVP_DigestSign*` streaming path for all 10 `CKM_ECDSA*` mechanisms
  (`CKM_ECDSA`, `CKM_ECDSA_SHA{1,224,256,384,512}`, `CKM_ECDSA_SHA3_{224,256,384,512}`).
  Fix: ByteString accumulator pattern (`m_signMsg` / `m_verifyMsg`) identical to the ML-DSA fix;
  delegates accumulated message to the existing one-shot `sign()` / `verify()` in Final.
  `bAllowMultiPartOp` flipped to `true` for all 10 ECDSA mechanism cases in both the
  `C_SignInit` and `C_VerifyInit` dispatch tables.  Closes GH-58.

- **EdDSA multi-part signing / verification** (`src/lib/crypto/OSSLEDDSA.cpp`, `OSSLEDDSA.h`,
  `src/lib/SoftHSM_sign.cpp`): Same stub bug for `CKM_EDDSA` and `CKM_EDDSA_PH`.
  Same ByteString accumulator fix.  `bAllowMultiPartOp` flipped to `true` for both EdDSA
  mechanisms in sign and verify dispatch.  Closes GH-58.

### Added

- **strongSwan WASM Phase 3a validation exports** (`strongswan-wasm-v2-shims/charon_wasm_main.c`):
  Three new `EMSCRIPTEN_KEEPALIVE` functions exercise real charon library
  calls inside the WASM binary and return JSON status strings.
  - `wasm_vpn_validate_proposal(str)` — drives `proposal_create_from_string(PROTO_IKE, …)`
    and walks `KEY_EXCHANGE_METHOD` transforms to detect ML-KEM (IDs 35/36/37
    per draft-ietf-ipsecme-ikev2-mlkem). Returns `{"valid":bool,"has_ml_kem":bool}`.
  - `wasm_vpn_validate_cert(pem, len)` — parses a PEM cert via
    `lib->creds->create(CRED_CERTIFICATE, CERT_X509, BUILD_BLOB_PEM)` and
    reports the recognized key type. When the SubjectPublicKeyInfo carries
    RFC 9881 ML-DSA OIDs, `is_ml_dsa:true` is returned.
  - `wasm_vpn_list_key_exchanges()` — dumps the numeric transform IDs for
    ML-KEM and classical groups.

  All three are linked into `strongswan-v2-boot.{js,wasm}` via
  `scripts/build-strongswan-wasm-v2.sh` (EXPORTED_FUNCTIONS updated).
  These close plans 1 (ML-DSA OID recognition) and 2 (IKE_INTERMEDIATE /
  ML-KEM transform IDs) of the hub-vs-sandbox VPN simulator gap audit at
  the library-validation level, ahead of the full Phase 3b+ IKE driver.

### Fixed

- **strongswan-pkcs11 ECDH use-after-free** (`strongswan-pkcs11/pkcs11_dh.c`): Upstream strongSwan
  6.0.5 `set_public_key()` allocated the `0x04 || X || Y` peer-pubkey buffer via `chunk_cata` (alloca)
  and stored a `CK_ECDH1_DERIVE_PARAMS` struct whose `pPublicData` pointed into that stack buffer.
  When `derive_secret()` later ran (different stack frame), the buffer was already freed and softhsmv3
  received uninitialized bytes → `CKR_GENERAL_ERROR`. Only classical ECP curves hit this path (X25519
  and ML-KEM use separate code). Fix: add a new `peer_pub_key` chunk on `private_pkcs11_dh_t` that
  heap-allocates via `chunk_alloc`, keep it alive for the object's lifetime, and free in `destroy`.
  This was the root cause of the sandbox VPN matrix's classical-mode failures; the same code path
  runs in WASM, so rebuilding `scripts/build-strongswan-wasm.sh` picks up the fix there too.

- **strongswan-pkcs11 derived-secret sensitivity attributes** (`strongswan-pkcs11/pkcs11_dh.c`):
  Upstream `derive_secret()` template set only `CKA_CLASS` + `CKA_KEY_TYPE` on the shared-secret
  output. softhsmv3 (PKCS#11 v3.2) defaults derived keys to `CKA_SENSITIVE=TRUE` /
  `CKA_EXTRACTABLE=FALSE`, so the follow-up `C_GetAttributeValue(CKA_VALUE)` strongSwan uses to
  read the secret back into the IKE state machine returned `CKR_ATTRIBUTE_SENSITIVE` (17). Fix:
  set `CKA_SENSITIVE=FALSE` + `CKA_EXTRACTABLE=TRUE` in the derive template. Upstream works on
  softhsm2 because of different default attribute policies.

- **strongswan-pkcs11 ML-DSA public-key builder accepts `BUILD_BLOB`**
  (`strongswan-pkcs11/pkcs11_public_key.c`): `pkcs1_builder::parse_public_key` unwraps the SPKI
  and re-enters the builder chain with the raw FIPS 204 public key via `BUILD_BLOB` (not
  `BUILD_BLOB_ASN1_DER`). Previously `pkcs11_public_key_load` only accepted the ASN.1 DER path,
  so ML-DSA builder L3 via pkcs11 never produced a key and strongSwan fell through to PEM —
  which rejected the raw bytes. Now accepts either input and validates `pubkey.len` against
  `get_public_key_size(type)` before constructing.

- **WASM build — correct OID-table generator** (`scripts/build-strongswan-wasm.sh`): strongSwan
  ships `oid.pl` (not `oid_maker.pl`); the fallback branch was dead code. Call `oid.pl` directly
  so the regenerated `oid.h`/`oid.c` pick up ML-DSA OIDs from the PQC patch.

### Added

- **OpenPGP PKCS#11 bridge — vendored** (`openpgp/`): Vendored copy of
  [`openpgp-pkcs11-sequoia`](https://codeberg.org/heiko/openpgp-pkcs11) v0.2 (LGPL-2.0-or-later,
  Heiko Schaefer). Two Rust crates: `openpgp-pkcs11-sequoia` (library) and
  `openpgp-pkcs11-tools` (CLI — `opgpkcs11`). Enables PKCS#11 devices (including softhsmv3) to
  act as the cryptographic backend for Sequoia OpenPGP signing and decryption operations. Built
  inside `Dockerfile.network` via `cargo install --path cli` and deployed as the OpenPGP scenario
  backend in the pqctoday-sandbox `pqc-network` container.

- **SSH ML-DSA-65 scenario validation** (`docker/` — no HSM source changes): softhsmv3's
  `CKA_PUBLIC_KEY_INFO` (PKCS#11 v3.2 §4.9 SPKI) and `CKM_ML_DSA` (0x1d) signing were
  validated end-to-end as the PKCS#11 backend for a custom-patched OpenSSH 10.3p1 implementing
  draft-sfluhrer-ssh-mldsa-06. Both host-key signing (`HostKeyAgent` delegation) and client
  user-key authentication (`ssh-pkcs11.c:pkcs11_fetch_mldsa_pubkey` + `pkcs11_sign_mldsa`) transit
  `C_Sign(CKM_ML_DSA)` against the softhsmv3 token. All 9 host×client algorithm combinations
  (ed25519, ecdsa-sha2-nistp256, ssh-mldsa-65) pass. No softhsmv3 source changes were required.

- **JavaJCE translation layer** (`JavaJCE/`): Java JCE Security Provider that bridges
  Hyperledger Besu (and any JCA-based application) to softhsmv3 ML-DSA signing. Intercepts
  `Signature.getInstance("ML-DSA-65")` requests and translates them to `CKM_ML_DSA`
  (0x1d) `C_SignInit` calls via the patched SunPKCS11 JNI. Components: `SoftHSMJCEProvider`
  (service registry), `PQC11SignatureSpi` (PKCS#11 translation engine), `PQC11KeyFactorySpi`
  (key reconstruction). Compiles inside `Dockerfile.physics` and deploys as
  `/opt/besu/lib/javajce-softhsm.jar`.

- **ML-DSA PKCS#11 v3.2 constants — strongSwan adapter** (`strongswan-pkcs11/pkcs11.h`):
  Added `CKK_ML_DSA` (0x4a), `CKM_ML_DSA_KEY_PAIR_GEN` (0x1c), and `CKM_ML_DSA` (0x1d)
  to enable ML-DSA key generation and signing through the strongSwan IKEv2 PKCS#11 adapter.

- **ML-DSA full sign/verify plumbing — strongSwan adapter**
  (`strongswan-pkcs11/{pkcs11.h,pkcs11_plugin.c,pkcs11_private_key.c,pkcs11_public_key.c}`):
  End-to-end ML-DSA-44/65/87 support through the strongSwan PKCS#11 plugin.
  Adds `CKA_PARAMETER_SET` (0x61d) with `CKP_ML_DSA_*` / `CKP_ML_KEM_*` value constants
  (PKCS#11 v3.2 §6.67/§6.68). Registers PRIVKEY/PUBKEY handlers for ML-DSA-44/65/87.
  Maps `SIGN_ML_DSA_{44,65,87}` → `CKM_ML_DSA` with `HASH_IDENTITY` (no pre-hash).
  `sign()` queries `C_Sign` for the variable signature length (2420/3293/4595 B) since
  ML-DSA signatures can't be derived from the public-key size. `verify()` skips the
  classical leading-zero strip that would corrupt opaque ML-DSA byte blobs.
  `find_key()` detects ML-DSA keys via `CKK_ML_DSA` + `CKA_PARAMETER_SET`. Adds
  `encode_ml_dsa()` for PUBKEY_SPKI_ASN1_DER / PUBKEY_PEM / KEYID_PUBKEY_SHA1 /
  KEYID_PUBKEY_INFO_SHA1 encodings of raw `CKA_VALUE` keys. Compiles cleanly on native
  and is fully reusable under the WASM path.

- **strongSwan 6.0.5 ML-DSA core patch** (`strongswan-6.0.5-pqc.patch`, 882 lines, verified):
  Upstream-applicable patch that adds `KEY_ML_DSA_{44,65,87}` and
  `SIGN_ML_DSA_{44,65,87}` key/signature type enums plus their OID/SPKI wiring across
  `credentials/`, `processing/jobs/`, and `utils/`. Orthogonal to the WASM work and
  reusable by any downstream that wants ML-DSA IKEv2 authentication.

- **openssh-pkcs11 connector — consolidation from standalone repo**
  (`openssh-pkcs11/`): Folded `pqctoday/pqctoday-openssh` (now deleted) into
  `pqctoday-hsm/` as an in-tree `openssh-pkcs11/` connector alongside
  `strongswan-pkcs11/`, `JavaJCE/`, `openpgp/`, and `webrpc/`. Contains ML-DSA-65
  patches (draft-sfluhrer-ssh-mldsa-06), WASM shims, and the Emscripten build driver.
  See `openssh-pkcs11/CHANGELOG.md` for details and known issues.

- **latchset vendor library** (`src/vendor/latchset/`): Added latchset crypto library as
  vendor dependency for PKCS#11 provider support.

- **pkcs11-provider `openssl_modulesdir` build option** (`src/vendor/pkcs11-provider/`):
  Added `openssl_modulesdir` meson option to override the OpenSSL provider module install
  path at build time, enabling custom OpenSSL builds not reflected in pkg-config to install
  the provider to the correct location.

- **Sandbox integration compatibility report** (`softhsmv3_compatibility_report.md`):
  Documents integration pathways (YES/PARTIAL/NO) for all 15 pqctoday-sandbox tools against
  softhsmv3's three interfaces — OpenSSL Provider, strongSwan Adapter, and direct library API.

- **Token Model ID cross-engine parity** (`rust/src/ffi.rs`, `src/lib/slot_mgr/Token.cpp`):
  `CK_TOKEN_INFO.model` now reports `"PQCToday"` from both the C++ and Rust engines, aligning
  the cross-engine token identity with the project brand and removing the legacy `SoftHSM v2`
  string that could surface depending on which engine answered `C_GetTokenInfo`.

- **webrpc/ roadmap placeholder** (`webrpc/README.md`): Documents the plan to extract
  pqctoday-sandbox's `kms_router.py` (Python Flask + PyKCS11 signing proxy) into a proper
  standalone softhsmv3 REST signing service. Covers current prototype location, the three
  blockers (auth, persistence, deployment coupling), the target standalone-service shape
  (bearer-token auth, persistent volume, shared Fly.io deployment), and why extraction
  should wait until the orchestrator is deployed and usage patterns are observed. Marked
  as roadmap — prerequisite is orchestrator Fly.io Milestones A–D.

### Changed

- **Repo / path rename — softhsmv3 → pqctoday-hsm** (`package.json`,
  `scripts/commit_changes.sh`, `softhsm2.conf`, `tests/softhsm2-local.conf`): updates
  `package.json` repository URLs and resolves hardcoded `/antigravity/softhsmv3/` absolute
  paths in build scripts and test configs following the repo rename to `pqctoday-hsm`.

### Fixed

- **OpenSSL 4.1.0-dev strict-structs API typing regressions**
  (`src/lib/P11Objects.cpp`, `src/vendor/pkcs11-provider/src/encoder.c`): OpenSSL 4.1.0-dev
  tightens several struct signatures that previously compiled cleanly; the provider encoder
  and P11 object code now use the updated typing so softhsmv3 builds against recent OpenSSL
  master.
- **Docker CI compilation — quarantine compliance executable during CXX linking**
  (`CMakeLists.txt`, `src/CMakeLists.txt`, `src/lib/main.cpp`,
  `src/lib/session_mgr/{Session,SessionManager}.{cpp,h}`, `README.md`,
  `openssl_test.cnf`): the `p11_v32_compliance_test` executable was being linked in the
  default target and breaking Docker CI C++ link steps on stock toolchains. The compliance
  runner is now quarantined behind an opt-in target so CI and the shared Docker base image
  compile cleanly, with README + test-config updates describing the new build flow.
- **SLH-DSA private key import length** (`src/lib/crypto/OSSLSLHDSAPrivateKey.cpp`):
  `OSSL_PARAM_BLD_push_octet_string` for `OSSL_PKEY_PARAM_PRIV_KEY` now passes the full
  key length (`len`) instead of `len / 2`. The SLH-DSA private key is the full concatenated
  seed; halving the length caused key reconstruction failures on import.

### Tests

- **ML-DSA enum probe** (`strongswan-pkcs11/test_ss.c`): Minimal test binary that prints
  `KEY_ML_DSA` at runtime to verify the integer value matches the expected PKCS#11 v3.2
  constant.

---

## [0.4.26] — 2026-04-15

### Added

- **XMSS-MT full support — Rust engine** (`rust/src/crypto/xmss_bridge.rs`):
  Complete XMSS^MT (multi-tree) implementation covering all 56 RFC 8391 parameter sets
  (SHA2/SHAKE × 256/512/192-bit × heights 20/40/60 with 2–12 layers). Keygen, sign,
  verify, max-signatures calculation, and keys-remaining tracking. New constants:
  `CKM_XMSSMT_KEY_PAIR_GEN` (0x4035), `CKM_XMSSMT` (0x4037), `CKA_XMSSMT_PARAM_SET`,
  and 32 `CKP_XMSSMT_*` parameter set values registered in `SUPPORTED_MECHS`.

- **ML-DSA HashSign full parity — Rust engine** (`rust/src/crypto/handlers.rs`):
  All 10 PKCS#11 v3.2 §6.67.7 pre-hash variants now supported: SHA224, SHA256, SHA384,
  SHA512, SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256. Previously only
  SHA256/SHA512/SHAKE128 were wired. Uses patched `fips204` v0.4.6 crate with extended
  `Ph` enum (`rust/fips204-patched/`).

- **SLH-DSA HashSign full parity — Rust engine** (`rust/src/crypto/handlers.rs`):
  All 10 PKCS#11 v3.2 §6.69.7 pre-hash variants now supported: SHA224, SHA256, SHA384,
  SHA512, SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256. Uses patched
  `fips205` v0.4.1 crate with extended `Ph` enum (`rust/fips205-patched/`).

- **Compliance test expansions** (`p11_v32_compliance_test.cpp`):
  XMSS-MT keygen (SHA2_20_2_256), ECDSA-SHA3 curves (P256_SHA3_256, P521_SHA3_512),
  ECDH cofactor derive (X25519), KMAC-256 SignInit, and v3.0 session APIs
  (`C_SessionCancel` bitmask routing, `C_LoginUser`).

### Fixed

- **Rust mutex poison recovery** (`rust/src/state.rs`): `GlobalState::borrow()` and
  `borrow_mut()` now use `unwrap_or_else(|e| e.into_inner())` instead of bare `.unwrap()`,
  recovering from poisoned mutexes rather than panicking the WASM module (CWE-400).

- **Rust ACVP RNG macro safety** (`rust/src/ffi.rs`): `with_rng!` macro refactored from
  `.is_some()` + `.as_mut().unwrap()` to idiomatic `if let Some(ref mut ...)`.

- **C_Login safe unwrap patterns** (`rust/src/ffi.rs`): Replaced `.unwrap()` on token store
  `get_mut()` with `if let Some(mut t)` guards in both SO and User login paths. Added
  `user_pin_salt.is_none()` guard before pin comparison.

- **AES-GCM wrap/unwrap error handling** (`rust/src/ffi.rs`): `C_WrapKeyAuthenticated` and
  `C_UnwrapKeyAuthenticated` replaced `.unwrap()` on `Aes128Gcm`/`Aes256Gcm` cipher
  construction with `match` returning `CKR_FUNCTION_FAILED` on error.

- **CWE-120 strncpy bounds** (`src/bin/util/softhsm2-util.cpp`): Replaced unconstrained
  `strncpy` with `memcpy` for token label and serial copy operations.

- **P-521 ECDSA known vector padding** (`src/lib/crypto/test/ECDSATests.cpp`): Fixed
  RFC 6979 A.2.7 test vectors — added leading `00` byte for proper 66-byte P-521
  signature component encoding.

- **Security Hardening**: Resolved CWE-400 `.unwrap()` panics in the Rust FFI module and CWE-120 `strncpy` bounds overflows within the C++ CLI suite.

- **PKCS#11 v3.2 Sessions**: Formally expanded `C_SessionCancel` to correctly parse and route PKCS#11 v3.2 asynchronous bitmask flags across all Persistent and Memory DB environments.

### Changed

- **Patched crates**: Local forks of `fips204` v0.4.6 and `fips205` v0.4.1 (`rust/fips204-patched/`,
  `rust/fips205-patched/`) extend the `Ph` enum with all 10 NIST-approved hash variants.
  Cargo.lock updated to use path dependencies instead of registry.

- **C++ FileTests portability** (`src/lib/object_store/test/FileTests.cpp`): Replaced all
  `#ifndef _WIN32` / `#else` path-separator blocks with `OS_PATHSEP` macro from `OSPathSep.h`.
  Renamed shadowed `exists` variable to `existsFile`.

- **C++ TODO comments** (`OSSLEVPCMacAlgorithm.cpp`, `OSSLEVPMacAlgorithm.cpp`,
  `OSSLEVPSymmetricAlgorithm.cpp`): Clarified secure-memory TODOs — OpenSSL CTX is opaque
  and cannot transparently use SecureAllocator without `CRYPTO_set_mem_functions`.

- **Security audit reports**: Marked CWE-400 and CWE-120 as RESOLVED in both
  `docs/security_audit_03222026.md` (NEW-L2) and `docs/security_audit_04132026.md`.

- **README.md**: Updated compliance to 127/127 (0 failures), security table to v0.4.24 with
  2 LOW findings resolved, added Phase 19 (April 2026 Hardening) to roadmap, updated storage
  architecture description to Tri-Mode (Memory / File / SQLite3).

- **Code formatting**: Applied `rustfmt` across `lms.rs`, `ffi.rs`, `state.rs`, `handlers.rs`
  (import order, if/else brace style, line width).

---

## [0.4.25] — 2026-04-15

### Fixed

- **PKCS#11 v3.2 full compliance — 127 PASS / 0 FAIL / 0 SKIP** (`p11_v32_compliance_test`):
  All previously failing test categories now pass. Complete resolution of the compliance gaps
  tracked in the implementation plan from this sprint.

- **PQC private key object attribute registration — C++ engine** (`src/lib/P11Objects.cpp`):
  `P11PrivateKeyObj::init()` registered `CKA_PUBLIC_KEY_INFO` with `P11Attribute::ck8`
  (modifiable-after-create) which is the correct flag per PKCS#11 v3.2 §4.4 Table 10 footnote 8.
  The custom `P11AttrPublicKeyInfo::retrieve()` override correctly returns this attribute in clear
  regardless of the object's `CKA_PRIVATE` flag, per PKCS#11 v3.2 §4.14:
  "The value of this attribute can be retrieved by any application."
  All ML-DSA (44/65/87), ML-KEM (512/768/1024), and SLH-DSA private key objects now correctly
  expose their SPKI via `C_GetAttributeValue(CKA_PUBLIC_KEY_INFO)`.

- **Session read-only enforcement** (`src/lib/access.cpp`): `haveWrite()` correctly returns
  `CKR_SESSION_READ_ONLY` for token-object writes attempted from `CKS_RO_USER_FUNCTIONS` sessions.
  `C_SetAttributeValue` on a token object from a read-only session now returns `CKR_SESSION_READ_ONLY`
  (`RV=181`) as required by PKCS#11 v3.2 §5.12.

- **Session object cross-visibility** (`src/lib/SoftHSM_sessions.cpp`): Token objects created on
  one session are correctly visible to `C_FindObjects` initiated from a different session on the
  same slot, per PKCS#11 v3.2 §6.6.8.

### Changed

- **Compliance report** (`cpp_compliance_report.md` / `cpp_compliance_report.json`): Updated to
  reflect 127 PASS / 0 FAIL / 0 SKIP. All test categories — Attributes (ML-KEM/ML-DSA/HSS SPKI),
  Session, Negative, FIPS, KEM, DSA, SLHDSA, ECDH, ECDSA, EdDSA, AuthWrap, KDF, MsgCrypt,
  MsgSign, XMSS, ChaCha20, Classical, Discovery, SHA-3, AES-CTR — pass.

---

## [0.4.24] — 2026-04-14

### Added

- **`CKA_UNIQUE_ID` (PKCS#11 v3.0 §4.4) — C++ engine**: Auto-generated UUID v4 string
  attribute, read-only after creation. Assigned to every object via `P11Object::init()`.
  Uses OpenSSL `RAND_bytes()` for 16 random bytes with RFC 4122 version/variant bits.
  Corrected type value from `0x00000004` to `0x00000017` per PKCS#11 v3.0 spec.

- **`CKA_PUBLIC_KEY_INFO` extraction**: `C_CreateObject` now automatically parses DER encoded SubjectPublicKeyInfo from the `CKA_VALUE` of X.509 Certificates and caches it via OpenSSL `d2i_X509` to satisfy PKCS#11 SPKI extraction (Issue #37).

- **`CKA_ALWAYS_AUTHENTICATE` enforcement**: Audited and confirmed functionality across `C_SignInit` / `C_DecryptInit`. State is correctly propagated to force `CKU_CONTEXT_SPECIFIC` (Issue #38).

- **Rust 2024 Edition**: Bumped `Cargo.toml` edition to 2024 in `softhsmrustv3` (Issue #50).

- **`CKA_PROFILE_ID` (PKCS#11 v3.0 §4.5) — C++ engine**: Token profile identifier
  attribute, defaults to 0 (no profile). Corrected type value from `0x00000601` to
  `0x00000104` per PKCS#11 v3.0 spec.

- **`C_SignRecover` / `C_VerifyRecover` — C++ engine** (`src/lib/SoftHSM_sign.cpp`):
  Full RSA implementation for `CKM_RSA_PKCS` and `CKM_RSA_X_509` mechanisms. Previously
  returned `CKR_FUNCTION_NOT_SUPPORTED`. New session operation types `SESSION_OP_SIGN_RECOVER`
  (0x1A) and `SESSION_OP_VERIFY_RECOVER` (0x1B) added.

- **`AsymmetricAlgorithm::verifyRecover()` — C++ engine** (`src/lib/crypto/OSSLRSA.cpp`):
  RSA verify-recover via `EVP_PKEY_verify_recover()` for both `RSA_PKCS1_PADDING` and
  `RSA_NO_PADDING` modes. Virtual base method added to `AsymmetricAlgorithm.h` with
  default `false` return.

- **`CKM_RIPEMD160` / `CKM_RIPEMD160_HMAC` mechanism registration — C++ engine**
  (`src/lib/SoftHSM_slots.cpp`): Both mechanisms registered in `prepareSupportedMechanisms()`
  and `C_GetMechanismInfo()`. RIPEMD160 HMAC reports min=20, max=MAX_HMAC_KEY_BYTES with
  `CKF_SIGN | CKF_VERIFY`. Digest returns `CKR_MECHANISM_INVALID` (legacy provider disabled).

- **SLH-DSA raw private key import — C++ engine** (`src/lib/crypto/OSSLSLHDSAPrivateKey.cpp`):
  FIPS 205 raw private keys (64/96/128 bytes = 4×n) are now imported via
  `EVP_PKEY_fromdata()` with `OSSL_PKEY_PARAM_PRIV_KEY` + `OSSL_PKEY_PARAM_PUB_KEY`
  before falling back to PKCS#8 DER parsing. All 12 SLH-DSA parameter sets supported.

- **Compliance test expansion** (`p11_v32_compliance_test.cpp`): Suite now covers
  126 PASS / 1 FAIL (RIPEMD160 — expected). New test categories: ECDH (X25519), ECDSA
  (P-256/P-521/secp256k1), EdDSA (Ed25519/Ed448), SHA-3, AES-CTR, SP800-108 Feedback KDF,
  HKDF, PQC context signing, HSS key exhaustion state decay, and expanded negative paths
  (boolean policy, extraction constraint, template completeness, signature forgery).

### Fixed

- **`CKA_PUBLIC_KEY_INFO` persistence — C++ engine** (`src/lib/object_store/DBObject.cpp`):
  `DBObject::attributeKind()` returned `akUnknown` for `CKA_PUBLIC_KEY_INFO`, causing the
  database layer to silently abort every token-object transaction that included the attribute.
  This cascaded into `CKR_FUNCTION_FAILED` (RV=112) for all PQC `C_GenerateKeyPair` calls
  with `CKA_TOKEN=true`, and caused `CKA_PUBLIC_KEY_INFO` to be missing from all private key
  objects across ML-DSA (44/65/87), ML-KEM (512/768/1024), and SLH-DSA variants.
  Fixed by adding `case CKA_PUBLIC_KEY_INFO: return akBinary;` to the switch.
  Resolved 12 compliance failures simultaneously.

- **`CKM_RIPEMD160` build guard — C++ engine** (`src/lib/SoftHSM_digest.cpp`):
  The `CKM_RIPEMD160` case in `C_DigestInit` referenced `HashAlgo::RIPEMD160`, which does
  not exist in the `HashAlgo` enum (the OpenSSL legacy provider is disabled in this build).
  The case now falls through to the `default` branch, returning `CKR_MECHANISM_INVALID`.
  This mirrors the `#ifndef WITH_FIPS` guard used for `CKM_MD5`.

- **`C_SignRecoverInit` / `C_VerifyRecoverInit` key loading — C++ engine** (`src/lib/SoftHSM_sign.cpp`):
  The RSA recovery init functions were using `new RSAPrivateKey()` / `new RSAPublicKey()`
  (abstract — `PKCS8Encode`/`PKCS8Decode` are pure virtual), the undeclared free functions
  `getPrivateKey()` / `getPublicKey()`, and the non-existent `AsymmetricAlgorithm::recycleKey()`.
  Corrected to use the same factory idiom as `AsymSignInit`: `asymCrypto->newPrivateKey()`,
  `getRSAPrivateKey()`, `asymCrypto->recyclePrivateKey()` (and public-key equivalents).

- **Ed25519ph (`CKM_EDDSA_PH`) OpenSSL 3.x API — C++ engine** (`src/lib/crypto/OSSLEDDSA.cpp`):
  Sign and verify init functions were passing `"Ed25519ph"` as digest name to
  `EVP_DigestSignInit_ex` / `EVP_DigestVerifyInit_ex`. Corrected to use
  `OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_INSTANCE, "Ed25519ph", 0)` with
  NULL digest, which is the correct OpenSSL 3.x provider API for EdDSA instance selection.

- **`C_GetSessionValidationFlags` — C++ engine** (`src/lib/main.cpp`):
  Now validates `pFlags` argument and returns `CKR_OK` with `*pFlags = 0` per §5.22
  (software token has no validation constraints). Was returning `CKR_FUNCTION_NOT_SUPPORTED`.

- **Async API argument validation — C++ engine** (`src/lib/main.cpp`):
  `C_AsyncComplete`, `C_AsyncGetID`, and `C_AsyncJoin` now validate NULL pointer arguments
  before returning `CKR_FUNCTION_NOT_SUPPORTED`.

- **`CKM_EDDSA_PH` constant value** (`constants.js`):
  Changed from `0xffff1057` to `0x80001057` (correct vendor-defined range).

### Changed

- **OpenSSL WASM build** (`scripts/build-openssl-wasm.sh`): Updated from OpenSSL 3.6.1 to
  3.6.2 with updated SHA-256 checksum.

- **Gap analysis** (`docs/gap-analysis-pkcs11-v3.2.md`): Updated to v16 — documents all
  fixes in this release; compliance suite at 120 PASS / 0 FAIL (algorithmic validator).

## [0.4.23] — 2026-04-14

### Added

- **PKCS#11 v3.2 Negative Path Mapping (C++ Compliance Tool)**: Extended the `p11_v32_compliance_test` utility with exhaustive structural negative boundaries. The test suite now explicitly forces and intercepts:
  - Boolean Policy Violations (`CKR_KEY_FUNCTION_NOT_PERMITTED` via disabled `CKA_SIGN`)
  - Template Incompleteness (`CKR_TEMPLATE_INCOMPLETE` via masked `CKA_CLASS`)
  - Object Extraction Shields (`CKR_ATTRIBUTE_SENSITIVE` on explicit `CKA_PRIVATE_EXPONENT` polls)
  - Signature Malleability (`CKR_SIGNATURE_LEN_RANGE` and `CKR_SIGNATURE_INVALID` through block truncation and bit-flipping)
  This ensures the core PKCS#11 v3.0+ context parser enforces boundary constraints accurately.

### Fixed

- **Rust Compile Warnings**: Cleaned up `unused_mut` variable bindings in `src/ffi.rs` AES-GCM contexts to satisfy cargo lint rules. Remove orphaned `fips204::traits::SerDes`, `fips205::traits::SerDes`, and `P256PrimeField` imports spanning across `src/crypto/handlers.rs`, `src/ffi.rs`, and `src/crypto/bip32.rs`.
- **Documentation**: Updated `README.md` to properly document `secp256k1`, `P-384`, `P-521` and `X448` support for ECDSA and ECDH algorithms.

---

## [0.4.22] — 2026-04-14

### Added

- **Rust engine: ECDSA P-521 support** — full keygen, sign, verify, and ECDH via `p521` RustCrypto crate (v0.13):
  - `C_GenerateKeyPair` with `CKM_EC_KEY_PAIR_GEN` dispatches to P-521 when `CKA_EC_PARAMS` ends with `0x23` (secp521r1 OID `1.2.840.10045.3.1.35`)
  - `C_Sign` / `C_Verify` with `CKM_ECDSA_SHA512` — native P-521 SHA-512 (no FIPS 186-5 hash truncation needed at this security level)
  - `C_Sign` / `C_Verify` with `CKM_ECDSA` (prehash) — caller supplies digest, Rust signs/verifies raw
  - `C_DeriveKey` with `CKM_ECDH1_DERIVE` — P-521 ECDH via `p521::ecdh::diffie_hellman`
  - New helper `build_ec_spki_p521()` — DER-encodes 133-byte uncompressed P-521 public key in SubjectPublicKeyInfo format with `id-ecPublicKey` + secp521r1 OID
  - `Cargo.toml`: added `p521 = { version = "0.13", features = ["ecdsa", "ecdh"] }` and `lazy_static = "1.4.0"`

### Fixed

- **Rust: EdDSA safety** — replaced `.unwrap()` with `.try_into().map_err(|_| CKR_KEY_TYPE_INCONSISTENT)` in `verify_eddsa()` and `verify_eddsa_ph()`; malformed public key bytes now return `CKR_KEY_TYPE_INCONSISTENT` instead of panicking

### Changed

- **Security audit** (`docs/security_audit_04132026.md`): documented CWE-305 / CWE-208 as accepted risks (educational/ACVP design), and formally resolved CWE-400 (`ffi.rs` `.unwrap()` panics) and CWE-120 (`strncpy` bounds in C++).
- **README / docs/rust-engine.md**: updated algorithm parity tables and Rust crate list to reflect full P-256/P-384/P-521/secp256k1 coverage across both engines

---

## [0.4.21] — 2026-04-12

### Fixed

- **ACVP Compliance**: Eliminated 22 residual ACVP SKIP tests.
  - Rust Engine: Implemented custom SHAKE-256 N32 verifier in `lms.rs` to support SP 800-208 SHAKE type IDs, eliminating 20 LMS SHAKE skips.
  - C++ Engine: Implemented `CKM_EDDSA_PH` (Ed25519ph) utilizing OpenSSL's `EVP_DigestSignInit_ex` for pre-hashed EdDSA algorithms, passing the Ed25519ph functional tests.
  - C++ Engine: Converted SLH-DSA SigGen KAT from SKIP to an active signed+verified round-trip test.

- **Rust: `CKA_EC_PARAMS` and `CKA_EC_POINT` now stored on generated X25519/X448 keys** — PKCS#11
  v3.2 §6.7 requires both attributes on `CKK_EC_MONTGOMERY` keys. Previously only attributes
  explicitly present in the caller's keygen template were stored (via `absorb_template_attrs`);
  callers that omit these in the template received `CKR_ATTRIBUTE_TYPE_INVALID` from any
  subsequent `C_GetAttributeValue` call. Now hardcoded after generation:
  - **X448**: `CKA_EC_PARAMS` = `06 03 2b 65 6f` (id-X448, OID 1.3.101.111);
    `CKA_EC_POINT` = `04 38 <56-byte raw public key>`
  - **X25519**: `CKA_EC_PARAMS` = `06 03 2b 65 6e` (id-X25519, OID 1.3.101.110);
    `CKA_EC_POINT` = `04 20 <32-byte raw public key>`

- **Rust: stale SP 800-108 early-dispatch path removed from `C_DeriveKey`** — a dead early-return
  block parsed `CK_SP800_108_KDF_PARAMS` with an incorrect field layout and only matched
  `CKM_SHA256_HMAC` as PRF, causing `CKR_MECHANISM_INVALID` for callers passing `CKM_SHA256`. The
  correct implementation already existed in the main `match` block at `CKM_SP800_108_COUNTER_KDF` /
  `CKM_SP800_108_FEEDBACK_KDF`; the stale path has been removed. WASM binary updated.

### Changed

- **Developer documentation consolidated**: Removed stale `softhsmv3devguide.md` from the repository
  root; all developer docs now live exclusively in `docs/softhsmv3devguide.md`. Added an **EdDSA
  mechanism comparison table** (`CKM_EDDSA` pure-mode vs `CKM_EDDSA_PH` pre-hash encoding with
  `CKM_EDDSA_PH = 0x80001057`) and a **SLH-DSA parameter set reference** (all 12 variants across
  SHA2 and SHAKE families with signature-size and security-level summary). Updated the Rust engine
  description to note the custom SHAKE-256 N32 verifier for SP 800-208 SHAKE IDs `0x0F–0x18`.
- **`docs/softhsmv3opsguide.md`**: Restructured the storage section from "In-Memory Only" to
  **Dual-Model Storage Architecture** (RAM-backed WASM/default vs file-backed native with
  `-DWITH_FILE_STORE=ON`). Added **stateful-signature crash-resilience** guidance for HSS/LMS and
  XMSS operations — `CKA_HSS_KEYS_REMAINING` is strictly persisted on every sign when the file
  store is active, surviving process crashes. Updated CLI workflow section to clearly label
  memory-model limitations.

---

## [0.4.20] — 2026-04-12

### Added

- **SP 800-208 SHAKE-256 LMS/LMOTS parameter sets — C++ engine** (`hash-sigs` submodule
  updated to `pqctoday/hash-sigs` fork at commit `23d3e58`):
  - `common_defs.h`: 10 new `LMS_SHAKE_N32/N24_H{5,10,15,20,25}` constants (IANA IDs 0x0F–0x18)
    and 8 new `LMOTS_SHAKE_N32/N24_W{1,2,4,8}` constants (IANA IDs 0x09–0x10).
  - `hash.h` / `hash.c`: `HASH_SHAKE256 = 2` enum; SHAKE-256 XOF backend via OpenSSL
    `EVP_DigestFinalXOF` (32-byte output, all four hash functions). Guarded with
    `#ifndef __EMSCRIPTEN__` — WASM builds continue to use SHA-256 only via the existing path.
  - `sha256.h`: `USE_OPENSSL=1` ABI fix — ensures `hash_context.sha256` uses OpenSSL's
    `SHA256_CTX` (112 B) rather than the portable C layout (108 B), eliminating an
    WASM unreachable trap in `hss_validate_signature` during `C_Verify`.
  - `lm_common.c` / `lm_ots_common.c`: 10 + 8 new `case` statements for SHAKE
    `param_set_t` dispatch. The C++ keygen/sign/verify paths need no changes —
    `CKP_LMS_SHAKE_*` → `param_set_t` passthrough was already wired.

- **HSS WASM test suite** (`tests/acvp-wasm.mjs`):
  - **§12.1** — HSS SHA-256 sign+verify round-trip baseline (both engines).
  - **§12.2** — HSS SHAKE-256 sign+verify round-trip (SP 800-208, both engines). Generates
    a live key pair, signs, verifies correct signature, rejects a tampered signature.
  - **§12.3** — NIST ACVP LMS sigver KAT against all SHAKE-256 groups in
    `tests/acvp/lms_sigver_test.json`. Imports NIST-provided public keys, verifies
    each test case against the expected `testPassed` result. Both engines validated.

- **§CC C++/Rust cross-check** (`tests/acvp-wasm.mjs --engine=both`):
  - **§CC-1** — C++ generates SHAKE-256 HSS key + signs; Rust imports public key and verifies.
  - **§CC-2** — Rust generates SHAKE-256 HSS key + signs; C++ imports public key and verifies.
  - Proves RFC 8554 serialization compatibility between the OpenSSL/hash-sigs and
    hbs-lms Rust implementations. Falls back to `SKIP` with a message if
    `C_CreateObject(CKK_HSS)` is not yet supported on either engine.

- **`CKM_HSS_KEY_PAIR_GEN`, `CKM_HSS`, `CKP_LMS_*`, `CKP_LMOTS_*`, `CKA_LMS_PARAM_SET`,
  `CKA_LMOTS_PARAM_SET` exported** in `constants.js` and `constants.d.ts` for
  TypeScript consumers — previously only `CKK_HSS` was exported.

- **`pqctoday/hash-sigs` fork** redirected in `.gitmodules` (was `cisco/hash-sigs`).

---

## [0.4.19] — 2026-04-12

### Fixed

- **`C_Initialize` `pReserved` pointer guard** (`SoftHSM_slots.cpp`): PKCS#11 v3.2 compliance
  test suites frequently pass small sentinel values (e.g. `(void*)1`) to `pInitArgs.pReserved`
  to verify that `CKR_ARGUMENTS_BAD` is returned. Added an early guard that rejects any
  `pReserved` value whose integer representation is less than 4096 — treating it as an
  invalid (non-heap) pointer rather than valid ACVP bypass args — with `CKR_ARGUMENTS_BAD`.
  Prevents a potential null-pointer dereference when compliance suites probe this path.

- **`CKF_TOKEN_PRESENT` unconditionally set** (`Slot.cpp`): `getSlotInfo()` now always
  includes `CKF_TOKEN_PRESENT` in the slot flags and `isTokenPresent()` always returns `true`.
  The single virtual slot always has a token object regardless of initialization state; the
  prior conditional on `token->isInitialized()` was overly strict and caused
  `C_GetSlotList(tokenPresent=CK_TRUE)` to return an empty list on a fresh (uninitialised)
  token, breaking any consumer that calls `C_GetSlotList` before `C_InitToken`.

- **ChaCha20-Poly1305 test state isolation** (`SymmetricAlgorithmTests.cpp`): Added
  `C_Finalize` / `C_Initialize` round-trip at the start of `testChaCha20EncryptDecrypt`
  to clear any Cryptoki state left by earlier tests in the suite. Prevents spurious
  `CKR_CRYPTOKI_NOT_INITIALIZED` or stale-session failures when the ChaCha20 test runs
  after other tests in sequence.

---

## [0.4.18] — 2026-04-08

### Added

- **PKCS#11 v3.2 Compliance Parity**: Finalized integration of ChaCha20-Poly1305 and XMSS compliance across both C++ and Rust engines.

### Fixed

- **`CKA_PUBLIC_KEY_INFO` transparency — C++ engine**: Added `P11AttrPublicKeyInfo::retrieve()`
  override that always passes `isPrivate=false` to the base retrieval, ensuring
  `CKA_PUBLIC_KEY_INFO` is returned in clear regardless of the object's private flag.
  Per PKCS#11 v3.2 §4.14: "The value of this attribute can be retrieved by any application."

- **KEM derived key operation type — C++ engine**: `C_EncapsulateKey` and `C_DecapsulateKey`
  now create the output shared-secret key object with `OBJECT_OP_DERIVE` instead of
  `OBJECT_OP_GENERATE`. KEM-produced secrets are derived keys, not generated keys — this
  affects which template validation rules apply (§5.18.5 vs §5.18.3).

- **KEM output key `CKA_LOCAL` — C++ and Rust engines**: `C_EncapsulateKey` and
  `C_DecapsulateKey` now set `CKA_LOCAL = CK_FALSE` on the output shared-secret key per
  PKCS#11 v3.2 §5.18.8 and §5.18.9. Previously set to `CK_TRUE`, which is only correct for
  keys produced by `C_GenerateKey` / `C_GenerateKeyPair`.

- **KEM output key `CKA_ALWAYS_SENSITIVE` / `CKA_NEVER_EXTRACTABLE` — C++ and Rust engines**:
  Both attributes are now unconditionally `CK_FALSE` for KEM-derived secret keys per spec
  §5.18.8 and §5.18.9. Previously `C_DecapsulateKey` (C++) inherited `CKA_ALWAYS_SENSITIVE`
  from the source private key; Rust engine derived both from the key's own `CKA_SENSITIVE` /
  `CKA_EXTRACTABLE` via `finalize_private_key_attrs()`.

- **`C_DecapsulateKey` error codes — C++ engine**: Replaced `CKR_GENERAL_ERROR` with
  spec-compliant error codes per §5.18.9 return value list: `CKR_WRAPPED_KEY_LEN_RANGE` when
  the ciphertext length does not match any ML-KEM variant (768/1088/1568 bytes), and
  `CKR_WRAPPED_KEY_INVALID` for cryptographic decapsulation failures. The spec uses the
  unwrap error family for KEM operations, not the decrypt family.

- **Removed debug `printf`** from `P11Object::loadTemplate()` — diagnostic output for
  `CKR_ATTRIBUTE_SENSITIVE` should not appear in release builds.

### Added

- **`p11_v32_compliance_test` build target**: Added CMake target for the standalone PKCS#11
  v3.2 compliance test executable (native builds only, excluded from Emscripten).

---

## [0.4.17] — 2026-04-08

### Fixed

- **Rust WASM binary now reflects v0.4.16 source changes**: v0.4.16 added `CKM_HASH_ML_DSA`,
  `CKM_HASH_SLH_DSA`, and `CKM_EDDSA_PH` to `SUPPORTED_MECHS` in `rust/src/constants.rs` but
  did not rebuild and commit the WASM binary. This release rebuilds the Rust crate (now at
  `version = "0.4.17"` in `Cargo.toml`) and commits the new `softhsmrustv3_bg.wasm` and
  `softhsmrustv3.js` artifacts. Browsers and Node.js consumers will now see all three mechanisms
  in `C_GetMechanismList`.

- **`wasm-bindgen` upgraded from `0.2.92` → `0.2.117`** (`rust/Cargo.toml`): Required to
  match the installed `wasm-bindgen-cli` used to produce the shim. No functional API changes.

---

## [0.4.16] — 2026-04-08

### Added

- **`CKM_HASH_ML_DSA` (0x1F) + `CKM_HASH_SLH_DSA` (0x34) in Rust `SUPPORTED_MECHS`**: The
  base HashML-DSA and HashSLH-DSA mechanism constants were present in `constants.rs` but absent
  from the `SUPPORTED_MECHS` slice, so `C_GetMechanismList` did not expose them. Added to both
  `SUPPORTED_MECHS` and `constants.js`.

- **`CKM_EDDSA_PH` (0xffff1057) — Ed25519ph pre-hash mode**: Ed25519 pre-hash signing per
  RFC 8032 §5.1 and PKCS#11 v3.2 §6.3.15. Added to `constants.rs` `SUPPORTED_MECHS` and
  `constants.js`.

- **`CKM_SHA3_256` (0x000002b0) + `CKM_SHA3_256_HMAC` (0x000002b1)**: SHA3-256 digest and
  HMAC-SHA3-256 constants added to `constants.js`.

- **`CKM_KMAC_128` (0x80000100) + `CKM_KMAC_256` (0x80000101)**: KMAC constants (vendor-defined
  range) added to `constants.js` for FIPS 202 / SP 800-185 keyed MAC.

### Added (ACVP test suite — `tests/acvp-wasm.mjs`)

- **§6.5 HashML-DSA functional sign+verify** (FIPS 204): Three test cases covering
  HashML-DSA-44-SHA256, HashML-DSA-65-SHA512, and HashML-DSA-87-SHA512 via
  `CKM_HASH_ML_DSA_SHA256` / `CKM_HASH_ML_DSA_SHA512`. Skips gracefully when
  `CKM_HASH_ML_DSA` is absent from the mechanism list.

- **§9.5 HashSLH-DSA functional sign+verify**: Two test cases covering
  HashSLH-DSA-SHA2-128f-SHA256 and HashSLH-DSA-SHA2-256f-SHA512 via
  `CKM_HASH_SLH_DSA_SHA256` / `CKM_HASH_SLH_DSA_SHA512`. Skips gracefully when
  `CKM_HASH_SLH_DSA` is absent.

- **§10.5 SHA3-256 digest empty-string KAT** (FIPS 202): Validates
  `digest([], CKM_SHA3_256) == a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a`.
  Skips when `CKM_SHA3_256` absent.

- **§16.5 Ed25519ph functional sign+verify**: Round-trip test using `CKM_EDDSA_PH`. Generates
  Ed25519 key pair, signs with pre-hash mode, verifies. Skips when `CKM_EDDSA_PH` absent.

Total ACVP test vectors: **37 per engine, 74 in dual-HSM mode** (was 31 / 62).

### Removed

- **`rust/tests/pqc_api_test.rs`**: Pure-Rust unit tests for ML-KEM and SLH-DSA context/
  deterministic signing removed. Superseded by the WASM-layer ACVP test suite
  (`tests/acvp-wasm.mjs`) which validates these paths against real PKCS#11 dispatch.

- **`rust/tests/test_xmss.rs`**: Stub XMSS unit test removed. XMSS is tested end-to-end in
  the WASM integration suite.

---

## [0.4.15] — 2026-04-07

### Fixed

- **RSA public key: `CKA_MODULUS` + `CKA_PUBLIC_EXPONENT` per PKCS#11 v3.2 §2.1.2 — Rust engine**:
  RSA public keys generated by `C_GenerateKeyPair` were stored as `CKA_VALUE` with a custom
  `[n_len:4LE][n_bytes][e_bytes]` packed format. PKCS#11 v3.2 §2.1.2 (Table 37) requires
  `CKA_MODULUS` and `CKA_PUBLIC_EXPONENT` as distinct attributes; `CKA_VALUE` is not defined for
  `CKO_PUBLIC_KEY / CKK_RSA` objects.

  **Impact of the bug:**
  - `C_GetAttributeValue` returned `CK_UNAVAILABLE_INFORMATION` (0xFFFFFFFF) for both
    `CKA_MODULUS` and `CKA_PUBLIC_EXPONENT`, causing a JavaScript `RangeError: Length out of
    range of buffer` crash in callers that allocated based on the returned length.
  - `C_Verify` for `CKM_SHA256_RSA_PKCS` / `CKM_SHA256_RSA_PKCS_PSS` always failed with
    `CKR_KEY_TYPE_INCONSISTENT` because `get_rsa_public_components()` reads `CKA_MODULUS` and
    `CKA_PUBLIC_EXPONENT` from the object store and returned `None`.

  **Fix:** store `n_bytes` as `CKA_MODULUS`, `e_bytes` as `CKA_PUBLIC_EXPONENT`, and the key
  size as `CKA_MODULUS_BITS`. Removed `CKA_VALUE` from RSA public key objects. Private key
  `CKA_VALUE` (PKCS#8 DER) is unchanged.

---

## [0.4.10] — 2026-04-07

### Added

- **`CKM_ECDSA_SHA512` (0x1046) — Rust engine**: ECDSA with SHA-512 prehash on P-256 and P-384.
  Required for the `id-MLDSA65-ECDSA-P256-SHA512` composite certificate OID
  (draft-ietf-lamps-pq-composite-sigs). Previously returned `CKR_MECHANISM_INVALID`.

- **Message Encrypt/Decrypt API — Rust engine** (PKCS#11 v3.0 per-message AEAD, 10 functions):
  `C_MessageEncryptInit`, `C_EncryptMessage`, `C_EncryptMessageBegin`, `C_EncryptMessageNext`,
  `C_MessageEncryptFinal`, `C_MessageDecryptInit`, `C_DecryptMessage`, `C_DecryptMessageBegin`,
  `C_DecryptMessageNext`, `C_MessageDecryptFinal`. AES-GCM with per-message IV and AAD.
  State tracked in `MsgAeadCtx` (key, IV, AAD, tag bits, payload accumulator, `in_message` guard).

- **`C_VerifySignatureUpdate` / `C_VerifySignatureFinal` — Rust engine**: Streaming pre-bound
  verify (PKCS#11 v3.2 §11.15). Accumulates message parts in `VerifySigCtx.msg_acc`, then
  delegates to `C_Verify` on `Final`. Completes the multi-part pre-bound verify surface
  introduced in v0.4.8.

- **PKCS#11 v3.2 async stubs — Rust engine**: `C_GetSessionValidationFlags`, `C_AsyncComplete`,
  `C_AsyncGetID` return `CKR_FUNCTION_NOT_SUPPORTED`. Brings total Rust exports to **85 PKCS#11
  functions** (plus `set_kat_seed`).

### Fixed

- **`CKM_ECDSA_SHA512` hash truncation (FIPS 186-5 §6.4)**: SHA-512 produces 64 bytes but
  `p256::PrehashSigner` requires exactly 32 bytes (P-256 field size). Sign and verify now
  truncate to the leftmost 32 bytes for P-256, 48 bytes for P-384, per spec.

- **G-ATTR1a — ML-DSA public key `CKA_VALUE` — C++ engine**: Was `checks=0`; corrected to
  `ck1|ck4` per PKCS#11 v3.2 Table 280 (`^1` required for `C_CreateObject`, `^4` MUST NOT for
  `C_GenerateKeyPair`). `CKA_PARAMETER_SET` corrected to `ck1|ck3` (was `ck3` only, missing `^1`).

- **G-ATTR1b — SLH-DSA public key `CKA_VALUE` — C++ engine**: Same fix as G-ATTR1a; references
  spec Table 287. `CKA_PARAMETER_SET` corrected to `ck1|ck3`.

- **G-ATTR1c — ML-KEM public key `CKA_VALUE` — C++ engine**: Same fix; references spec Table 290.
  `CKA_PARAMETER_SET` corrected to `ck1|ck3`.

- **HSS public key attribute flags — C++ engine**: `CKA_VALUE` corrected to `ck1|ck4`;
  `CKA_HSS_LEVELS`, `CKA_HSS_LMS_TYPE`, `CKA_HSS_LMOTS_TYPE`, `CKA_HSS_LMS_TYPES`,
  `CKA_HSS_LMOTS_TYPES` corrected to `ck2|ck4` (MUST NOT for both create and generate) per
  PKCS#11 v3.2 Table 269. HSS private key `CKA_VALUE` corrected to `ck1|ck4|ck6|ck7`.

- **XMSS / XMSS-MT attribute flags — C++ engine**: Public key `CKA_VALUE` corrected to `ck1|ck4`,
  `CKA_PARAMETER_SET` to `ck1|ck3`. Private key `CKA_VALUE` corrected to `ck1|ck4|ck6|ck7`,
  `CKA_PARAMETER_SET` to `ck1|ck4|ck6`. Same corrections applied to XMSS-MT objects. Per
  PKCS#11 v3.2 Tables 273, 275 (and XMSS-MT equivalents).

- **`P11AttrParameterSet`, `P11AttrHssLevels/LmsType/LmotsType/LmsTypes/LmotsTypes` base
  constructors — C++ engine**: Removed erroneous `ck1` from default `checks` in base constructor
  bodies. Flags are now set exclusively at the call site in `P11Objects.cpp` via the `inchecks`
  parameter, eliminating double-application of `ck1` that could cause spurious
  `CKR_TEMPLATE_INCOMPLETE` on `C_GenerateKeyPair`.

- **`Slot::isTokenPresent()` — C++ engine**: Now returns `token->isInitialized()` instead of
  unconditional `true`. Uninitialized placeholder slots are no longer reported as token-present,
  fixing `C_GetSlotList(tokenPresent=CK_TRUE)` to correctly exclude empty slots per PKCS#11
  v3.2 §4.2.2.

---

## [0.4.8] — 2026-04-06

### Added

- **`CKA_XMSS_KEYS_REMAINING` (vendor attr 0x80000106)**: Separate from `CKA_HSS_KEYS_REMAINING`;
  tracks remaining XMSS signature operations as a `u32` LE value per PKCS#11 v3.2 §6.15.
- **`xmss_param_max_sigs()` / `xmss_keys_remaining()`**: Compute XMSS signature capacity (2^H)
  and derive remaining count by reading the leaf index directly from the serialised key blob
  (big-endian at offset 4 after OID), tolerating crate-internal leaf skipping.
- **`CKR_ATTRIBUTE_TYPE_INVALID` (0x00000012)**: Exported constant per PKCS#11 v3.2 §11.7.

### Fixed

- **`C_GetSlotList` token-present filter**: Now correctly filters on `token.initialized` when
  `tokenPresent = CK_TRUE` (was always returning all slots regardless of flag).
- **`C_GetAttributeValue` PKCS#11 v3.2 §5.7.5 compliance**:
  - Public keys (`CKO_PUBLIC_KEY`) are always fully readable — `CKA_SENSITIVE` / `CKA_EXTRACTABLE`
    restrictions now apply only to private and secret keys.
  - Absent attributes now set `ulValueLen = CK_UNAVAILABLE_INFORMATION` and the function returns
    `CKR_ATTRIBUTE_TYPE_INVALID` as required (was silently returning `CKR_OK`).
- **`C_Sign` XMSS state tracking**: Updates `CKA_XMSS_KEYS_REMAINING` by re-reading the leaf
  index from the updated key blob after each sign — avoids off-by-one from simple decrement.
- **`C_Sign` HSS state update**: `new_state` clone now stored correctly; leaf index and
  keys-remaining tracked in separate HSS vs XMSS code paths.
- **HSS keygen `CKA_HSS_KEYS_REMAINING`**: Computes actual capacity (∏ 2^H_i across levels,
  capped at `u32::MAX`) instead of hardcoded placeholder value of 32.
- **XMSS keygen `CKA_XMSS_KEYS_REMAINING`**: Stored under the new vendor attribute
  `CKA_XMSS_KEYS_REMAINING` (0x80000106) — was incorrectly aliased to `CKA_HSS_KEYS_REMAINING`.
- **`hss_sign()` hash-family dispatch**: Now takes `lms_param` and routes to the correct
  `hbs-lms` generic (`Sha256_256 / Sha256_192 / Shake256_256 / Shake256_192`) — previously
  always used `Sha256_256`, causing silent `CKR_KEY_EXHAUSTED` on M24/SHAKE parameter sets.
- **`lms_single_sig_len()` full SP 800-208 coverage**: Derives `n` and `p` from IANA type-ID
  ranges — correct for all 20 LMS × 16 LMOTS combinations (SHA-256 N24, SHAKE-256 N32/N24
  were previously returning wrong lengths).
- **`hss_sig_len()` LMS public key size**: Corrected 52 → 56 bytes per RFC 8554 §5.4
  (`lms_type(4) + lmots_type(4) + I(16) + T[1](32)`).
- **`get_sig_len()` XMSS support**: Added `CKM_XMSS` case; removed duplicate unreachable
  `CKM_HSS` match arm.
- **`C_GetMechanismInfo` ML-KEM key sizes**: Corrected from security-bit values (128/256) to
  actual encapsulation key byte lengths (800/1568 per FIPS 203).

---

## [0.4.7] — 2026-04-05

### Added

- **SP 800-208 full parameter coverage**: All 20 LMS and 16 LMOTS parameter sets now supported
  across C++ and Rust engines (SHA-256 N32/N24, SHAKE-256 N32/N24).
- **C++ `StatefulVerifyInit` / `StatefulVerify`**: HSS/LMS/XMSS/XMSS^MT signature verification
  through PKCS#11 `C_VerifyInit` / `C_Verify`. Previously only signing was implemented in C++.
- **C++ SHAKE-256 hash type**: Added `HASH_SHAKE256` to hash-sigs library using OpenSSL
  `EVP_shake256()` for SHAKE-256 XOF output (32-byte and 24-byte modes).
- **C++ XMSS/XMSS^MT in `C_GetMechanismInfo`**: Registered `CKM_XMSS_KEY_PAIR_GEN`,
  `CKM_XMSS`, `CKM_XMSSMT_KEY_PAIR_GEN`, `CKM_XMSSMT` with `CKF_SIGN | CKF_VERIFY`.
- **Rust N24/SHAKE dispatch**: `lms_keygen` dispatches to `Sha256_192`, `Shake256_256`,
  `Shake256_192` hash types via hbs-lms 0.1.1 built-in support.
- **NIST ACVP LMS sigVer validation**: 320/320 official demo vectors validated
  ([usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server)) covering all
  80 parameter combinations. Test runner: `tests/test_acvp_lms_sigver.py`.
- **ACVP vector files**: `tests/acvp/lms_keygen_*`, `lms_sigver_*`, `lms_siggen_*` from NIST.

### Fixed

- **XMSS keygen buffer overflow**: Public/private key buffers now correctly allocate
  `XMSS_OID_LEN + pk/sk_bytes` (was `pk/sk_bytes` only — missing 4-byte OID prefix caused
  truncation and verify failure).
- **XMSS `C_Sign` PKCS#11 v3.2 compliance**: Stripped appended message from signature output.
  `xmss_sign()` returns `[sig || msg]`; `C_Sign` now returns signature-only as required by spec.
- **XMSS^MT keygen OID parsing**: Changed from `xmss_parse_oid` to `xmssmt_parse_oid` for
  XMSS^MT parameter sets.
- **CKP_ constants corrected to IANA registry values**: LMS constants used tree-height values
  (e.g., `CKP_LMS_SHA256_M32_H10 = 10`) instead of IANA type IDs (`0x06`). LMOTS constants
  used Winternitz W values (e.g., `CKP_LMOTS_SHA256_N32_W4 = 4`) instead of type IDs (`0x03`).
  All corrected to match RFC 8554 + SP 800-208 IANA registry.
- **C++ dead code removed**: Unreachable XMSS keygen stub at `SoftHSM_keygen.cpp:649`.
- **Session `verifyKeyHandle` initialization**: Both constructors now initialize
  `signKeyHandle` and `verifyKeyHandle` to `CK_INVALID_HANDLE`.

### Changed

- **Gap analysis G10 resolved**: `docs/gap-analysis-pkcs11-v3.2.md` §3.4 updated from
  "out of scope" to "RESOLVED" with implementation details for C++ and Rust engines.

---

## [0.4.6] — 2026-04-04

### Added

- **C++ Native Stateful Hash Signatures Bounds**: Integrated explicit fallback object-generation mapping in `SoftHSM_keygen.cpp` for native CKM_HSS_KEY_PAIR_GEN tracking, bounding `CKA_HSS_KEYS_REMAINING` properties directly in the object store.
- **WASM v3.2 Strict Mapping Attributes**: Mapped exactly `CKA_HSS_KEYS_REMAINING` with ID `0x0000061cUL` strictly enforcing exact signature deductions within C_Sign loop execution to guarantee PKCS#11 backend exhaustion on WebAssembly integrations.

---

## [0.4.5] — 2026-04-03

### Fixed

- **WASM session exclusivity checks:** Fixed CKR return codes and token tracking logic in `C_Login` and `C_OpenSession` within the Rust engine to correctly conform to PKCS#11 v3.2 boundaries (`CKR_SESSION_READ_ONLY_EXISTS` and `CKR_USER_ANOTHER_ALREADY_LOGGED_IN`).
- **WASM PIN hashing:** Implemented PKCS#11 compliant PBKDF2 hashing for PINs across the WASM layer.

---

## [0.4.4] — 2026-04-03

### Added

- **G10 — LMS/HSS stateful hash-based signatures (NIST SP 800-208, RFC 8554)**
  - `CKM_LMS_KEY_PAIR_GEN` / `CKM_LMS` (vendor, single-level LMS) via Rust hbs-lms 0.1.1
  - `CKM_HSS_KEY_PAIR_GEN` / `CKM_HSS` (PKCS#11 v3.2 §6.14, multi-level HSS, 1–8 levels)
  - Vendor key type `CKK_LMS`; standard `CKK_HSS`, `CKK_XMSS`, `CKK_XMSSMT`
  - Vendor attributes: `CKA_STATEFUL_KEY_STATE`, `CKA_LMS_PARAM_SET`, `CKA_LMOTS_PARAM_SET`,
    `CKA_XMSS_PARAM_SET`, `CKA_LEAF_INDEX` (range 0x80000101–0x80000105)
  - All 5 LMS tree-height parameter sets (H5/H10/H15/H20/H25) and 4 LMOTS Winternitz
    parameter sets (W1/W2/W4/W8) via `CKP_*` constants mirroring SP 800-208 Table 1
  - Key exhaustion: `CKR_KEY_EXHAUSTED` (0x203) returned on sign attempt past capacity
    — LMS: pre-check via `CKA_LEAF_INDEX ≥ 2^H`; HSS: callback_fired pattern
  - `C_Sign` / `C_Verify` dispatch for `CKM_LMS` and `CKM_HSS` via early-return path
    before standard object-value lookup; state atomically persisted via PKCS#11 callback
  - `CK_HSS_KEY_PAIR_GEN_PARAMS` struct (68 bytes) in `vendor_mechanisms.h` for HSS keygen
  - New C++ header `src/lib/vendor_mechanisms.h` — all vendor CKM/CKA/CKP constants,
    mirrored in `rust/src/constants.rs` and `src/wasm/softhsm/constants.ts`
  - Mechanism entries in `prepareSupportedMechanisms()` and `C_GetMechanismInfo` for
    CKM_LMS_KEY_PAIR_GEN, CKM_HSS_KEY_PAIR_GEN, CKM_LMS, CKM_HSS
  - TypeScript helpers in `src/wasm/softhsm/stateful.ts`: `hsm_generateLMSKeyPair`,
    `hsm_generateHSSKeyPair`, `hsm_lmsSign`, `hsm_lmsVerify`, `hsm_lmsGetLeafIndex`,
    `hsm_hssSign`, `hsm_hssVerify`

- **G11 — Keccak-256 (Ethereum address derivation)**
  - `CKM_KECCAK_256` (vendor 0x80000010) — Rust engine only via tiny-keccak 2.0
  - Streaming `C_DigestInit` / `C_DigestUpdate` / `C_DigestFinal` + one-shot `C_Digest`
  - C++ engine returns `CKR_MECHANISM_INVALID` (non-standard Keccak padding not in OpenSSL)
  - `DigestCtx::Keccak256(Vec<u8>)` variant in the Rust digest state machine
  - TypeScript helper `hsm_keccak256` in `src/wasm/softhsm/stateful.ts`
  - Mechanism entry in `prepareSupportedMechanisms()` for `CKM_KECCAK_256` (Rust engine only)

---

## [0.4.3] — 2026-04-02

### Added

- **X448 Diffie-Hellman** (PKCS#11 v3.2 §6.7, RFC 7748 §6.2) via x448 0.14 crate
  - `CKM_EC_MONTGOMERY_KEY_PAIR_GEN` now dispatches X25519 vs X448 by last OID byte
  - RFC 7748 clamping applied at keygen; 56-byte shared secret from `diffie_hellman()`
  - `build_x448_spki()` helper: AlgId OID 1.3.101.111 (id-X448, RFC 8410)
- **X9.63 KDF SHA3 variants** (PKCS#11 v3.2 §5.2.12)
  - `CKD_SHA3_256_KDF` and `CKD_SHA3_512_KDF` counter-mode KDF loops
- **C_GetMechanismInfo**: Montgomery key-size range extended to 255–448

---

## [0.4.1] — 2026-03-29

### Security

- **OpenSSL 3.6.0 → 3.6.1:** 9 CVE fixes including TLS 1.3 CompressedCertificate
  excessive memory allocation (CVE-2025-66199), CMS AuthEnvelopedData stack buffer
  overflow (CVE-2025-15467), and OCSP stapling regression.

### Fixed

- **C_EncapsulateKey / C_DecapsulateKey template rejection (CKR 0x13):**
  `extractObjectInformation()` parsed CKA_CLASS, CKA_TOKEN, CKA_PRIVATE, and
  CKA_KEY_TYPE from the caller's template, then a subsequent loop rejected those
  same attributes with `CKR_ATTRIBUTE_VALUE_INVALID` instead of skipping them.
  Full ML-KEM-768 encapsulate → decapsulate → shared-secret-match flow now passes.
- **handle_mgr missing OpenSSL include path:** `HandleManager.cpp` includes
  `<openssl/rand.h>` but `CMakeLists.txt` was missing `${CRYPTO_INCLUDES}`,
  causing `fatal error: 'openssl/rand.h' file not found` on clean WASM builds.

---

## [0.4.0] — 2026-03-22

### Security

Full remediation of the March 2026 security audit (`docs/security_audit_03222026.md`).
All 62 ACVP test vectors pass across both C++ and Rust WASM engines (31 per engine,
zero failures, zero skips) after these changes.

**Full audit report:** [`docs/security_audit_03222026.md`](docs/security_audit_03222026.md)

#### HIGH severity — fixed

- **RSA X.509 integer underflow (NEW-H1):** `size - ulDataLen` could underflow to
  `SIZE_MAX` when `ulDataLen > size`, causing a heap buffer overread. Added an explicit
  `ulDataLen > size → CKR_DATA_LEN_RANGE` guard in both sign and verify paths.
- **AES-CBC IV length not validated (NEW-H2):** `EncryptInit` / `DecryptInit` only
  rejected a NULL IV pointer; a non-16-byte IV silently used garbage memory as the
  remainder. Now returns `CKR_MECHANISM_PARAM_INVALID` unless `ulParameterLen == 16`.
- **WrapKeySym mode variable left zero (NEW-H3):** `CKM_AES_CBC` and `CKM_AES_CBC_PAD`
  cases in both `WrapKeySym` and `UnwrapKeySym` set `algo` but never set `mode`, leaving
  it at zero (`SymWrap::Unknown`). Now sets `mode = SymWrap::AES_KEYWRAP` /
  `AES_KEYWRAP_PAD` so the correct cipher path is selected.
- **pValue NULL dereference in object creation (NEW-H4):** Five required attributes
  (`CKA_CLASS`, `CKA_KEY_TYPE`, `CKA_CERTIFICATE_TYPE`, `CKA_TOKEN`, `CKA_PRIVATE`)
  dereferenced `pTemplate[i].pValue` without a NULL check. Now returns
  `CKR_ATTRIBUTE_VALUE_INVALID` for any of these with a NULL value pointer.

#### MEDIUM severity — fixed

- **GcmMsgCtx param not wiped on reset (NEW-M1):** `Session::resetOp` called `free(param)`
  without zeroing first; the freed region retained GCM key material until reallocated.
  Now uses `memset(param, 0, paramLen)` before `free`.
- **Unbounded string read in object store (NEW-M2):** `File::readString` allocates a
  `std::vector<char>` of the on-disk `len` field; a malformed file could request GBs.
  Capped at 64 MiB — legitimate serialised strings never approach this.
- **Path traversal and symlink follow in Directory (NEW-M3):** `Directory::refresh` did
  not reject entries containing `..` or `/`, and followed symlinks. Now rejects both
  and explicitly skips `DT_LNK` entries (with `S_ISLNK` fallback for filesystems
  that return `DT_UNKNOWN`).
- **ML-KEM shared secret not wiped (NEW-M4):** After `C_EncapsulateKey` /
  `C_DecapsulateKey`, both `sharedSecret` and `storedValue` are now explicitly wiped
  via `ByteString::wipe()` before going out of scope.
- **RSA-PSS salt length unbounded (NEW-M5):** A caller-supplied `sLen > 512` could
  exceed the maximum salt length OpenSSL accepts, causing an EVP error or signed output
  inconsistency. Now returns `CKR_MECHANISM_PARAM_INVALID` for `sLen > 512` at all
  20 PSS parameter sites in `SignInit` and `VerifyInit`.
- **Predictable PKCS#11 handle counter (NEW-M6):** `HandleManager` previously started
  at handle 1 on every process start. A 20-bit random offset (via `RAND_bytes`) is now
  applied at construction, making handles non-predictable across sessions.
- **SLH-DSA pure mode accepted non-NULL parameters (NEW-M7):** `CKM_SLH_DSA` cases
  in `SignInit` / `VerifyInit` passed without checking `pParameter`. Since the pure
  mode takes no parameters, a non-NULL `pParameter` is now rejected with
  `CKR_MECHANISM_PARAM_INVALID`.
- **Rust NULL output pointer dereferences (NEW-M8/9/10):** Several Rust FFI entry
  points (`C_GetSlotList`, `C_OpenSession`, `C_GenerateKeyPair`, `C_GenerateKey`,
  `C_EncapsulateKey`, `C_DecapsulateKey`) wrote to caller-supplied output pointers
  without checking for NULL. Added `.is_null()` guards returning `CKR_ARGUMENTS_BAD`.
- **HMAC timing side-channel (NEW-M11):** `verify_hmac` used `==` comparison, which
  short-circuits on the first mismatching byte. Replaced with
  `subtle::ConstantTimeEq::ct_eq()` for a branch-free constant-time comparison.
- **KMAC timing side-channel (NEW-M12):** Same issue in the KMAC verify path in
  `ffi.rs`. Fixed with `subtle::ConstantTimeEq`.
- **SymDecryptUpdate length overflow (NEW-M13):** `ulEncryptedDataLen + remainingSize`
  could overflow `CK_ULONG` for large inputs. Added an explicit overflow check before
  the addition, returning `CKR_ENCRYPTED_DATA_LEN_RANGE` on overflow.
- **IV not zeroized on error paths (CR-05):** Six error exit paths in
  `OSSLEVPSymmetricAlgorithm::encryptInit` and `decryptInit` returned without
  calling `iv.wipe()`. The local `iv` ByteString now wipes on all error paths.

#### Build and supply chain — fixed

- **Default build type changed to Release (SC-09):** `CMakeLists.txt` now defaults
  to `Release` instead of `RelWithDebInfo`, removing DWARF debug info from production
  binaries.
- **`package-lock.json` added (SC-03):** Lock file committed for reproducible `npm ci`
  installs.
- **Cargo files added to npm package manifest (SC-08):** `rust/Cargo.toml` and
  `rust/Cargo.lock` included in the published `files` array.
- **Optional GPG verification for OpenSSL (SC-01):** `build-openssl-wasm.sh` now
  downloads the detached `.asc` signature and verifies it with `gpg --verify` when
  GPG is available. Emits a warning rather than a hard error when GPG is absent.
- **Cargo audit CI job (SC-04):** New `rust-audit` GitHub Actions job runs
  `cargo audit --deny warnings` to catch known CVEs in Rust dependencies on every push.
- **Compiler hardening flags (SC-05):** `-fstack-protector-strong` added for all
  non-Emscripten / non-MSVC targets; `-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack`
  added for Linux builds.
- **WASM maximum memory limit (WS-01):** Emscripten link flags now include
  `-sMAXIMUM_MEMORY=536870912` (512 MiB) to prevent unbounded WASM heap growth.
- **SECURITY.md WASM limitations section (WS-02/03):** New section documents inherent
  WASM security constraints: no secure memory, exposed linear memory API, no ASLR,
  recommended HTTP headers.

---

## [0.3.0] — 2026-03-22

### Added

- ACVP Validation Suite with deterministic PRNG support for both C++ and Rust engines
- `CKA_CHECK_VALUE` (KCV) on all generated and imported keys — both engines
- Rust WASM engine: pre-hash ML-DSA / SLH-DSA (10 variants each), KMAC-128/256,
  SP 800-108 Counter/Feedback KDF, HKDF
- `C_VerifySignatureInit` / `C_VerifySignature` pre-bound verification (PKCS#11 v3.2)
- `C_WrapKeyAuthenticated` / `C_UnwrapKeyAuthenticated` (PKCS#11 v3.2)
- `C_MessageEncryptInit` / `C_EncryptMessage` / `C_DecryptMessage` (PKCS#11 v3.0)
- `C_SignMessageBegin` / `C_SignMessageNext` streaming message sign/verify
- `CKA_PUBLIC_KEY_INFO` (SPKI/DER encoding for public keys)
- `CKM_HKDF_DERIVE`, `CKM_SP800_108_COUNTER_KDF`, `CKM_SP800_108_FEEDBACK_KDF`
- ECDSA + RSA SHA-3 signature variants (`CKM_ECDSA_SHA3_*`, `CKM_RSA_SHA3_*_PKCS`,
  `CKM_RSA_SHA3_*_PKCS_PSS`)
- `CKM_PKCS5_PBKD2` — password-based key derivation (PKCS#5 v2.1)

### Fixed

- ACVP deterministic PRNG correctness (C++ and Rust engines)
- `C_DecryptMessageNext` null-buffer query consumed ciphertext
- `C_VerifySignatureFinal` did not work with ML-DSA mechanisms
- `CKP_SLH_DSA_*` and `CKM_HASH_SLH_DSA_*` constant values aligned with OASIS pkcs11t.h

---

## [0.2.0] — 2026-03-22

### Added

#### Rust WASM Engine

A second WASM engine built entirely in Rust (RustCrypto backend, no C/OpenSSL dependency).
Both engines expose the same `SoftHSMModule` interface, so existing code works with either one.

| | C++ / Emscripten | Rust |
| --- | --- | --- |
| Binary size | ~2.2 MB | **~1.4 MB** |
| Crypto backend | OpenSSL 3.6 | RustCrypto crates |
| Pre-hash ML-DSA / SLH-DSA | Yes (10 variants each) | **Yes (10 variants each)** |
| Build toolchain | Emscripten + CMake | `wasm-pack` |

**Selecting an engine:**

```js
// C++ engine (default)
import { getSoftHSMCppModule } from '@pqctoday/softhsm-wasm'
const M = await getSoftHSMCppModule()

// Rust engine
import { getSoftHSMRustModule } from '@pqctoday/softhsm-wasm'
const M = await getSoftHSMRustModule()
```

Both return the same `SoftHSMModule` type — all `_C_*` function calls, `_malloc`, `_free`,
`HEAPU8`, `setValue`, and `getValue` work identically.

**Algorithms supported by the Rust engine:**

- **Post-quantum:** ML-KEM-512/768/1024, ML-DSA-44/65/87 (pure + 10 pre-hash variants each),
  SLH-DSA (all 12 parameter sets, pure + 10 pre-hash variants each)
- **Classical:** RSA (PKCS#1 v1.5 / OAEP / PSS), ECDSA P-256/P-384 (+ SHA-3 variants), Ed25519, ECDH P-256, X25519
- **Symmetric:** AES-128/192/256 (GCM, CBC, Key Wrap)
- **Digest / MAC:** SHA-256/384/512, SHA3-256/512, HMAC-SHA256/384/512, HMAC-SHA3-256/512, KMAC-128/256
- **Key derivation:** HKDF (RFC 5869), PKCS#5 PBKDF2, SP 800-108 Counter/Feedback KDF

#### New mechanisms (C++ engine)

**Key derivation:**

- **HKDF** (`CKM_HKDF_DERIVE`) — HMAC-based extract-and-expand key derivation (RFC 5869)
- **SP 800-108 Counter KDF** (`CKM_SP800_108_COUNTER_KDF`) — NIST key-based KDF using
  counter mode, commonly used for deriving multiple keys from a master key
- **SP 800-108 Feedback KDF** (`CKM_SP800_108_FEEDBACK_KDF`) — NIST key-based KDF using
  feedback mode, where each block's output feeds into the next derivation
- **Cofactor ECDH** (`CKM_ECDH1_COFACTOR_DERIVE`) — ECDH key agreement that multiplies
  the shared secret by the curve cofactor, preventing small-subgroup attacks

**Pre-hash signatures — SLH-DSA:**

10 pre-hash variants that hash the message before signing, useful when the message
is large or when you need a specific hash algorithm for compliance:
`CKM_HASH_SLH_DSA_SHA224`, `CKM_HASH_SLH_DSA_SHA256`, `CKM_HASH_SLH_DSA_SHA384`,
`CKM_HASH_SLH_DSA_SHA512`, `CKM_HASH_SLH_DSA_SHA3_224`, `CKM_HASH_SLH_DSA_SHA3_256`,
`CKM_HASH_SLH_DSA_SHA3_384`, `CKM_HASH_SLH_DSA_SHA3_512`, `CKM_HASH_SLH_DSA_SHAKE128`,
`CKM_HASH_SLH_DSA_SHAKE256`

**SHA-3 signature variants:**

- ECDSA with SHA-3: `CKM_ECDSA_SHA3_224/256/384/512`
- RSA PKCS#1 v1.5 with SHA-3: `CKM_RSA_SHA3_224/256/384/512_PKCS`
- RSA-PSS with SHA-3: `CKM_RSA_SHA3_224/256/384/512_PKCS_PSS`
- Password-based key derivation: `CKM_PKCS5_PBKD2`

#### New PKCS#11 APIs (C++ engine)

**Streaming message sign/verify** (PKCS#11 v3.2 §5.8) — sign or verify data in
chunks without buffering the entire message:

- `C_SignMessageBegin` / `C_SignMessageNext`
- `C_VerifyMessageBegin` / `C_VerifyMessageNext`

**Per-message AES-GCM encrypt/decrypt** (PKCS#11 v3.0) — encrypt multiple messages
under the same key in a single session, with automatic per-message IV management:

- `C_MessageEncryptInit` → `C_EncryptMessage` (one-shot) or
  `C_EncryptMessageBegin` / `C_EncryptMessageNext` (streaming) → `C_MessageEncryptFinal`
- Matching decrypt: `C_MessageDecryptInit` → `C_DecryptMessage` /
  `C_DecryptMessageBegin` / `C_DecryptMessageNext` → `C_MessageDecryptFinal`

**Pre-bound signature verification** (PKCS#11 v3.2) — bind a signature to the session
first, then supply data to verify against. Useful when the signature arrives before the data:

- `C_VerifySignatureInit` / `C_VerifySignature` (one-shot)
- `C_VerifySignatureUpdate` / `C_VerifySignatureFinal` (multi-part)

**Authenticated key wrap/unwrap** (PKCS#11 v3.2) — export and import keys with
AES-GCM integrity protection, ensuring the wrapped key hasn't been tampered with:

- `C_WrapKeyAuthenticated` / `C_UnwrapKeyAuthenticated`

**Session management** (PKCS#11 v3.0):

- `C_LoginUser` — extended login with user type parameter
- `C_SessionCancel` — cancel an active multi-part operation

**Other:**

- `CKA_PUBLIC_KEY_INFO` attribute — retrieve a public key in standard SubjectPublicKeyInfo
  (SPKI / DER) encoding, as used in X.509 certificates

#### CKA_CHECK_VALUE (KCV) — both engines

All generated and imported keys now include a `CKA_CHECK_VALUE` attribute
(PKCS#11 v3.2 §4.10.2), enabling key integrity and identity verification without
exposing the key material:

- **Symmetric keys (AES):** first 3 bytes of AES-ECB encryption of a 16-byte zero block
- **Asymmetric keys (RSA, EC, EdDSA, ML-DSA, ML-KEM, SLH-DSA):** first 3 bytes of
  SHA-256 over the primary key material (modulus for RSA; public point for EC/EdDSA;
  raw bytes for PQC keys)
- **Imported keys** via `C_CreateObject` also receive a computed KCV
- Supported by both the C++ engine (`SoftHSM_keygen.cpp`, `SoftHSM_objects.cpp`)
  and the Rust engine (`state.rs: compute_kcv`)

#### ACVP test infrastructure — C++ engine

- Added `OSSLRNG_disableACVP()` to restore OpenSSL's default `RAND_OpenSSL()` method
  and release the internal cipher context after ACVP testing completes

### Fixed

- **ACVP deterministic PRNG — C++ engine:** Previous implementation repeated the
  32-byte seed cyclically with `buf[i] = seed[i % 32]` rather than generating a
  proper key-stream; now uses a ChaCha20 stream cipher (`EVP_chacha20`) seeded once
  and streamed continuously, matching the NIST ACVP test-vector generation process
- **ACVP deterministic PRNG — Rust engine:** Previous `with_rng!` macro created a
  fresh `ChaCha20Rng::from_seed(seed)` on every invocation, resetting the counter
  before each operation; now stores a persistent per-thread `ChaCha20Rng` in
  `ACVP_RNG` that advances its counter across operations, matching C++ engine behaviour
- Calling `C_DecryptMessageNext` with a null output buffer to query the required output
  size incorrectly performed the actual decryption, consuming the ciphertext
- `C_VerifySignatureFinal` / `C_VerifySignatureUpdate` did not work with ML-DSA mechanisms
- `C_DeriveKey` returned `CKR_MECHANISM_INVALID` for HKDF, SP 800-108, and cofactor ECDH
  mechanisms — these were registered but unreachable due to missing dispatch entries
- `C_GetMechanismInfo` returned incorrect capabilities for several SLH-DSA mechanisms
- `CKP_SLH_DSA_*` and `CKM_HASH_SLH_DSA_*` constant values aligned with the canonical
  `pkcs11t.h` header from OASIS (values were previously non-standard)

### Security

- **GCM authentication bypass in key unwrap** — `C_UnwrapKeyAuthenticated` did not
  validate the GCM authentication tag, allowing tampered wrapped keys to be imported.
  Now returns `CKR_ENCRYPTED_DATA_INVALID` on tag mismatch
- **Integer underflow in RSA-AES key unwrap** — crafted wrapped-key lengths could
  cause a negative-size subtraction leading to heap corruption
- **Integer overflow in symmetric encrypt** — large input buffers could overflow the
  output size calculation, causing an undersized allocation
- **Unbounded heap allocation from object store** — a malformed on-disk object file
  could trigger a multi-gigabyte allocation. Now capped at 64 MiB
- **Thread-safety race in token encryption** — concurrent access to the same token
  could corrupt internal AES cipher state. Each operation now uses an isolated cipher instance
- **Session state leak** — error paths in `C_FindObjectsInit` left the session locked
  in a find-operation state, preventing further operations until session close
- **Sensitive key material not wiped** — key data was not zeroed on object destruction.
  Now explicitly cleared from memory

---

## [0.1.0] — 2026

First public release of `@pqctoday/softhsm-wasm` — a PKCS#11 HSM emulator for
browsers and Node.js, with post-quantum cryptography support.

### Highlights

- **PKCS#11 v3.2** compliant interface (71 exported functions)
- **ML-KEM** (FIPS 203) — key encapsulation via `C_EncapsulateKey` / `C_DecapsulateKey`,
  ML-KEM-512/768/1024
- **ML-DSA** (FIPS 204) — digital signatures via `C_Sign` / `C_Verify`,
  ML-DSA-44/65/87, plus 10 pre-hash variants (`CKM_HASH_ML_DSA_*`)
- **SLH-DSA** (FIPS 205) — stateless hash-based signatures, all 12 SHA2/SHAKE parameter sets
- **One-shot message signing** — `C_MessageSignInit` / `C_SignMessage` /
  `C_MessageVerifyInit` / `C_VerifyMessage` (PKCS#11 v3.0)
- **Interface negotiation** — `C_GetInterfaceList` / `C_GetInterface` for
  runtime PKCS#11 version discovery
- **TypeScript declarations** included — full `SoftHSMModule` type with all `_C_*` functions
- **Constants module** — `import CK from '@pqctoday/softhsm-wasm/constants'` for all
  `CKM_*`, `CKA_*`, `CKR_*`, `CKK_*` values
- Works in modern browsers (Chrome, Firefox, Safari, Edge) and Node.js 18+

### Removed (vs SoftHSM2)

- GOST R 34.10 / R 34.11 algorithms
- DES / 3DES mechanisms
- Classical DSA and Diffie-Hellman key agreement
- OpenSSL ENGINE API (replaced with EVP-only backend)
- Autotools build system (replaced with CMake)

[0.4.26]: https://github.com/pqctoday/softhsmv3/compare/v0.4.25...v0.4.26
[0.4.25]: https://github.com/pqctoday/softhsmv3/compare/v0.4.24...v0.4.25
[0.4.24]: https://github.com/pqctoday/softhsmv3/compare/v0.4.0...v0.4.24
[0.4.0]: https://github.com/pqctoday/softhsmv3/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/pqctoday/softhsmv3/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/pqctoday/softhsmv3/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/pqctoday/softhsmv3/releases/tag/v0.1.0
