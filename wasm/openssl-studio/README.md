# OpenSSL Studio link inputs

Source files that `scripts/build-openssl-studio-wasm.sh` links into the
`openssl-pkcs11` engine bundle (`openssl.js` + `openssl.wasm`, declared in
`engines/bundles.json`). They moved here from the PQC Today Hub
(`src/wasm/`), which serves the bundle, so the bundle is built and published
from this repository like the other engines.

| File | Origin | Licence |
|---|---|---|
| `shims/tls_simulation.c` | PQC Today Hub, `src/wasm/` | AGPL-3.0-only |
| `shims/tls_simulation_hsm.c` | PQC Today Hub, `src/wasm/` | AGPL-3.0-only |
| `shims/pkcs11_static_shim.c` | PQC Today Hub, `src/wasm/` | AGPL-3.0-only |
| `shims/cms_provider_init.c` | PQC Today Hub, `src/wasm/` | AGPL-3.0-only |
| `shims/cmp_simulation.c` | PQC Today Hub, `src/wasm/` | AGPL-3.0-only |
| `patches/0001-apps_startup-register-pkcs11-provider.patch` | PQC Today, a change to OpenSSL 4.1.1 `apps/openssl.c` | Apache-2.0, the licence of the OpenSSL file it changes |
| `patches/0002-cmp-encrypted-certificate-popo.patch` | PQC Today, changes to OpenSSL 4.1.1 `crypto/cmp` (encrypted-certificate proof of possession, default off) | Apache-2.0, the licence of the OpenSSL files it changes |

The shims are original work, Copyright (c) 2026 PQC Today, LLC. Each carries
an `SPDX-License-Identifier` line; the full text of the GNU Affero General
Public License version 3 is in `LICENSES/AGPL-3.0-only.txt`. They match the
Hub's copies apart from the SPDX line (the Hub moves to AGPL-3.0-only too).
Versions published before 16 October 2026 were GPL-3.0-only.

What each shim does:

- `tls_simulation.c`: an in-process TLS 1.3 client and server joined by
  memory BIOs (`execute_tls_simulation`).
- `tls_simulation_hsm.c`: the HSM mode of the same simulator; the server key
  lives in the PKCS#11 token and signing goes through pkcs11-provider.
- `pkcs11_static_shim.c`: replaces `dlopen`/`dlsym` so pkcs11-provider binds
  to the statically linked PKCS#11 engine.
- `cms_provider_init.c`: registers pkcs11-provider for the CLI and exposes
  the LAMPS composite certificate and CMS helpers.
- `cmp_simulation.c`: an in-process CMP client and server that really issues
  the requested certificate.

The patch makes every `openssl` command register pkcs11-provider at start-up,
because the module is built with `-sEXIT_RUNTIME=1` and each `callMain()`
starts a fresh runtime.

## Why this bundle builds on OpenSSL 4.1.1

Every other engine in this repository builds on OpenSSL 3.5.10 (the
long-term-support line). This bundle carries its own, separately pinned
OpenSSL 4.1.1 (version and SHA-256 in `scripts/build-openssl-studio-wasm.sh`;
tarball cached in `deps/openssl-studio-src`, never shared with the 3.5.10
build). The reason is the ML-KEM encrypted-certificate key update that
`patches/0002-cmp-encrypted-certificate-popo.patch` enables: it needs CMS
KEMRecipientInfo (RFC 9629), which OpenSSL added in 3.6 and 3.5 does not have.
Measured with `tests/openssl-studio/cmp_transaction_test.c` and
`cmp_key_update_test.c` on the patched trees: 20 of 20 cases pass on 4.1.1 (and on
3.6.3); on 3.5.10 the `valid` cases fail with `error setting recipientinfo`.

The pkcs11-provider archive linked here is compiled by the same script against
the 4.1.1 headers of the tree it links with, into `build-wasm/openssl-studio-lib/`,
not the `build-wasm/lib/` archive the other engines use.

Deprecation warnings that remain in this bundle's own code (each replacement
exists only in OpenSSL 4.x, so the call stays until the shims no longer need to
build on 3.x): `ASN1_STRING_length` and `ASN1_STRING_set` (4.1; replacements
`ASN1_STRING_get_length`, `ASN1_STRING_set1_data`), `X509_NAME_get_text_by_NID`
and `X509_cmp_time` (4.0), and a const-qualifier warning where
`tls_simulation_hsm.c` fills a freshly created certificate's subject name.
