#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# TEST-ONLY LMS checker: a separate OpenSSL 3.6.5 built with `enable-lms`.
#
# Why it exists: the engines and every shipped bundle use OpenSSL 3.5.10 (the
# long-term-support line). OpenSSL 3.5 has no LMS support at all; 3.6 added a
# native, independent LMS verifier (off by default, needs `enable-lms`). The
# gate proves HSS/LMS signatures made by the engines are valid by checking them
# with that unrelated implementation (scripts/lms-xdr-verify.c, harness cases
# T24/T24c and the Rust-arm case in scripts/test-openssl-provider.sh).
#
# Rules for this build:
#   - OpenSSL 3.6 is end of life (2026-11-01). Use it ONLY to verify LMS
#     signatures in tests. Never link it into an engine, the provider, a WASM
#     bundle or anything that is published.
#   - It lives under its own prefix (default /opt/openssl-lms-oracle) and never
#     replaces /usr/local/ssl (3.5.10). Only the lms_xdr_verify target links it
#     (CMake option LMS_ORACLE_ROOT).
#   - It is a plain, unmodified OpenSSL release configured with enable-lms.
#
# usage: openssl-lms-oracle.sh install|verify [prefix]
set -euo pipefail
version=3.6.5
sha256=a2157c2830efdec3788939b00c9b0638306d3f0bbb76dc4832ee503bb397df98
mode=${1:?install or verify}
prefix=${2:-/opt/openssl-lms-oracle}

case "$mode" in
  install)
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    cd "$tmp"
    archive="openssl-$version.tar.gz"
    curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-$version/$archive"
    echo "$sha256  $archive" | sha256sum -c -
    tar xzf "$archive"
    cd "openssl-$version"
    ./Configure --prefix="$prefix" --openssldir="$prefix/ssl" shared --libdir=lib enable-lms
    make -j"$(nproc)"
    make install_sw
    ;;
  verify) ;;
  *) exit 2 ;;
esac

export LD_LIBRARY_PATH="$prefix/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
actual="$("$prefix/bin/openssl" version)"
echo "$actual  (test-only LMS checker, end-of-life line)"
[[ "$actual" == "OpenSSL $version "* ]]
grep -iq 'LMS' <<< "$("$prefix/bin/openssl" list -signature-algorithms)"
