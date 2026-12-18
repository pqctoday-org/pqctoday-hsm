cmake_minimum_required(VERSION 3.16)
project(softhsmv3 C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ---- Build Options ----------------------------------------------------------

option(BUILD_TESTS "Compile tests along with libraries" OFF)
# Defaults to ON whenever tests are built: a failing test whose engine errors
# go only to syslog tells you nothing, which is exactly how the 2026-08 p11test
# flake stayed unexplained. Off for production builds.
option(LOG_TO_STDERR "Mirror engine log messages to stderr (default: on for test builds)" ${BUILD_TESTS})
option(DISABLE_NON_PAGED_MEMORY "Disable non-paged memory for secure storage" OFF)
option(DISABLE_VISIBILITY "Disables and unsets -fvisibility=hidden" OFF)
option(ENABLE_PEDANTIC "Enable pedantic compile mode" OFF)
option(ENABLE_STRICT "Enable strict compile mode" ON)
option(ENABLE_STATIC "Build static libraries" ON)
option(WITH_OBJECTSTORE_BACKEND_DB "Build with object store backend database (SQLite3)" OFF)
# Classic McEliece (BSI TR-02102-1 §2.4.2) has no OpenSSL-EVP route (oqs-provider
# dropped it in 0.8.0+, open-quantum-safe/oqs-provider discussion #646). The C++
# engine therefore calls the pure-Rust classic-mceliece-multi crate (the same code
# the Rust engine carries) through a four-function C ABI, rust/mceliece-capi, built
# with cargo into a static library. This makes cargo a build prerequisite; use
# -DWITH_MCELIECE_RUST=OFF to build the engine without Classic McEliece (it then
# does not advertise the two mechanisms). Always off under Emscripten (D-4).
# Replaced liboqs on 2026-12-18.
option(WITH_MCELIECE_RUST "Classic McEliece via rust/mceliece-capi (needs cargo)" ON)

if(EMSCRIPTEN AND WITH_OBJECTSTORE_BACKEND_DB)
    set(WITH_OBJECTSTORE_BACKEND_DB OFF CACHE BOOL "Force disabled for WebAssembly backend" FORCE)
endif()
if(EMSCRIPTEN AND WITH_MCELIECE_RUST)
    set(WITH_MCELIECE_RUST OFF CACHE BOOL "Force disabled for WebAssembly backend (D-4)" FORCE)
endif()

# ECC and EdDSA are always enabled — required for PQC roadmap.
# CompilerOptions.cmake tests ENABLE_ECC / ENABLE_EDDSA; WITH_ECC / WITH_EDDSA
# are set by CompilerOptions after the feature tests pass.
set(ENABLE_ECC ON)
set(ENABLE_EDDSA ON)

# ---- Version ----------------------------------------------------------------

set(VERSION "3.0.0")
set(VERSION_MAJOR 3)
set(VERSION_MINOR 0)
set(VERSION_PATCH 0)

set(PACKAGE "softhsmv3")
set(PACKAGE_NAME "SoftHSMv3")
set(PACKAGE_VERSION "${VERSION}")
set(PACKAGE_STRING "${PACKAGE_NAME} ${PACKAGE_VERSION}")
set(PACKAGE_TARNAME "${PACKAGE}")
set(PACKAGE_BUGREPORT "https://github.com/pqctoday-org/pqctoday-hsm/issues")
set(PACKAGE_URL "https://github.com/pqctoday-org/pqctoday-hsm")

# ---- Paths ------------------------------------------------------------------

if(NOT DEFINED CMAKE_INSTALL_SYSCONFDIR)
    set(CMAKE_INSTALL_SYSCONFDIR "/etc")
endif()
if(NOT DEFINED CMAKE_INSTALL_LOCALSTATEDIR)
    set(CMAKE_INSTALL_LOCALSTATEDIR "/var")
endif()
include(GNUInstallDirs)

set(DEFAULT_LOG_LEVEL "INFO"
    CACHE STRING "The default log level")
set(DEFAULT_OBJECTSTORE_BACKEND "file"
    CACHE STRING "Default storage backend for token objects")
set(DEFAULT_PKCS11_LIB "${CMAKE_INSTALL_FULL_LIBDIR}/softhsm/libsofthsmv3${CMAKE_SHARED_LIBRARY_SUFFIX}"
    CACHE STRING "The default PKCS#11 library")
set(DEFAULT_SOFTHSM2_CONF "${CMAKE_INSTALL_FULL_SYSCONFDIR}/softhsmv3.conf"
    CACHE STRING "The default location of softhsmv3.conf")
set(DEFAULT_TOKENDIR "${CMAKE_INSTALL_FULL_LOCALSTATEDIR}/lib/softhsmv3/tokens/"
    CACHE STRING "The default location of the token directory")
set(DEFAULT_UMASK "0077"
    CACHE STRING "The default file mode creation mask")

set(MAX_PIN_LEN 255 CACHE STRING "Maximum PIN length")
set(MIN_PIN_LEN 4 CACHE STRING "Minimum PIN length")

# ---- Build Type -------------------------------------------------------------

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

message(STATUS "Build Configuration: ${CMAKE_BUILD_TYPE}")
message(STATUS "C++ Standard: C++${CMAKE_CXX_STANDARD}")

# ---- Crypto Backend: OpenSSL only -------------------------------------------

set(CMAKE_MODULE_PATH ${CMAKE_MODULE_PATH}
                      ${CMAKE_SOURCE_DIR}/cmake/modules)

# CompilerOptions.cmake drives crypto backend detection via WITH_CRYPTO_BACKEND.
# Phase 1: EVP-only API; OpenSSL >= 3.3 required (Ubuntu 24.04 ships 3.3).
# Phase 2 will re-raise to 3.5 when ML-DSA/ML-KEM EVP support is needed.
set(WITH_CRYPTO_BACKEND "openssl")

# ---- Compiler Options -------------------------------------------------------

include(CompilerOptions)
include(CompilerSanitizers)

# Enforce minimum OpenSSL version after CompilerOptions resolved the library.
if(OPENSSL_VERSION VERSION_LESS "3.5.0")
    message(FATAL_ERROR "OpenSSL >= 3.5.0 is required (found ${OPENSSL_VERSION})")
endif()
include(GenerateExportHeader)

# ---- Classic McEliece (Rust, rust/mceliece-capi) ---------------------------
#
# cargo builds a static library from rust/mceliece-capi (which depends on the
# in-repo rust/classic-mceliece-multi). --locked: the committed Cargo.lock is the
# reviewed dependency set. The first build needs the crates.io registry (or a
# warm cargo cache); nothing prebuilt is stored in the repository.
if(WITH_MCELIECE_RUST)
    find_program(CARGO_EXECUTABLE cargo)
    if(NOT CARGO_EXECUTABLE)
        message(FATAL_ERROR
            "Classic McEliece (WITH_MCELIECE_RUST=ON, the default) is built with cargo, "
            "but no 'cargo' was found in PATH. Install a Rust toolchain (https://rustup.rs) "
            "or configure with -DWITH_MCELIECE_RUST=OFF to build the engine without "
            "Classic McEliece.")
    endif()
    set(MCELIECE_CAPI_DIR "${CMAKE_SOURCE_DIR}/rust/mceliece-capi")
    set(MCELIECE_CARGO_TARGET "${CMAKE_BINARY_DIR}/mceliece-capi-target")
    set(MCELIECE_CAPI_LIB "${MCELIECE_CARGO_TARGET}/release/libmceliece_capi.a")
    file(GLOB_RECURSE MCELIECE_CAPI_SOURCES CONFIGURE_DEPENDS
        "${MCELIECE_CAPI_DIR}/src/*.rs" "${CMAKE_SOURCE_DIR}/rust/classic-mceliece-multi/src/*.rs")
    add_custom_command(
        OUTPUT "${MCELIECE_CAPI_LIB}"
        COMMAND ${CMAKE_COMMAND} -E env "CARGO_TARGET_DIR=${MCELIECE_CARGO_TARGET}"
                ${CARGO_EXECUTABLE} build --release --locked
                --manifest-path "${MCELIECE_CAPI_DIR}/Cargo.toml"
        DEPENDS ${MCELIECE_CAPI_SOURCES}
                "${MCELIECE_CAPI_DIR}/Cargo.toml" "${MCELIECE_CAPI_DIR}/Cargo.lock"
                "${CMAKE_SOURCE_DIR}/rust/classic-mceliece-multi/Cargo.toml"
        COMMENT "cargo build mceliece-capi (Classic McEliece, Rust)"
        VERBATIM)
    add_custom_target(mceliece_capi_build DEPENDS "${MCELIECE_CAPI_LIB}")
    add_library(mceliece_capi STATIC IMPORTED GLOBAL)
    set_target_properties(mceliece_capi PROPERTIES
        IMPORTED_LOCATION "${MCELIECE_CAPI_LIB}"
        INTERFACE_INCLUDE_DIRECTORIES "${MCELIECE_CAPI_DIR}/include"
        INTERFACE_LINK_LIBRARIES "${CMAKE_DL_LIBS};pthread;m")
    add_dependencies(mceliece_capi mceliece_capi_build)
endif()

# ---- Object Store -----------------------------------------------------------

if(WITH_OBJECTSTORE_BACKEND_DB)
    set(HAVE_OBJECTSTORE_BACKEND_DB 1)
    set(WITH_SQLITE3 ON)
    message(STATUS "Building with SQLite3 object store backend")
else()
    message(STATUS "Building with file object store backend")
endif()

# ---- Tests ------------------------------------------------------------------

enable_testing()

# ---- Config Header ----------------------------------------------------------

include_directories(${CMAKE_BINARY_DIR})

# ---- pkg-config .pc file (fixes OSS gap C2) ---------------------------------
# Generated into the build directory; installed to <libdir>/pkgconfig so that
# consumers can discover include paths and link flags via pkg-config.
configure_file(
    ${CMAKE_SOURCE_DIR}/softhsmv3.pc.in
    ${CMAKE_BINARY_DIR}/softhsmv3.pc
    @ONLY
)
install(FILES ${CMAKE_BINARY_DIR}/softhsmv3.pc
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig
        )

# ---- API Documentation (Doxygen, optional — fixes OSS gap M5) ---------------
find_package(Doxygen OPTIONAL_COMPONENTS dot)
if(DOXYGEN_FOUND)
    configure_file(
        ${CMAKE_SOURCE_DIR}/Doxyfile.in
        ${CMAKE_BINARY_DIR}/Doxyfile
        @ONLY
    )
    add_custom_target(docs
        COMMAND ${DOXYGEN_EXECUTABLE} ${CMAKE_BINARY_DIR}/Doxyfile
        WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
        COMMENT "Generating API documentation (output: ${CMAKE_BINARY_DIR}/docs/html/index.html)"
        VERBATIM
    )
    message(STATUS "Doxygen ${DOXYGEN_VERSION}: run 'cmake --build build --target docs' to generate API docs")
else()
    message(STATUS "Doxygen not found — 'cmake --build build --target docs' is unavailable")
endif()

# ---- Subdirectories ---------------------------------------------------------

if(EMSCRIPTEN)
    # WASM build: compile only the PKCS#11 library; skip utility binaries
    # (softhsm2-util, softhsm2-keyconv, softhsm2-dump require POSIX CLI)
    add_subdirectory(src/lib)
else()
    add_subdirectory(src)
endif()

# C ABI of the Rust Classic McEliece code: sizes, round trips for all ten sets,
# implicit rejection, wrong-length and RNG-failure negative cases.
if(WITH_MCELIECE_RUST AND BUILD_TESTS)
    add_executable(mceliece_capi_test tests/test_mceliece_capi.c)
    target_link_libraries(mceliece_capi_test mceliece_capi)
    add_test(NAME mceliece_capi COMMAND mceliece_capi_test)
endif()

if(NOT EMSCRIPTEN AND BUILD_TESTS)
    add_executable(p11_v32_compliance_test p11_v32_compliance_test.cpp)
    # OpenSSL is used as an INDEPENDENT reference oracle for KCV tests —
    # the test computes SHA-1(keyBits)[0:3] / AES-ECB(zero block)[0:3]
    # locally and compares against what the HSM returned. Without an
    # independent oracle the test can't tell a buggy KCV from a buggy
    # SHA-1 digest in the HSM that happens to fail in the same direction.
    target_include_directories(p11_v32_compliance_test PRIVATE ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(p11_v32_compliance_test dl ${OPENSSL_LIBRARIES})
    # NIST ACVP vector files the harness reads at run time (plan 2.F: the
    # SP 800-108 double-pipeline KDF vectors). ctest runs from the build dir.
    target_compile_definitions(p11_v32_compliance_test PRIVATE ACVP_VECTOR_DIR="${CMAKE_SOURCE_DIR}/tests/acvp")

    # Run the PKCS#11 v3.2 compliance suite under ctest against the freshly
    # built engine. Hermetic: token store + softhsm2.conf + reports all live
    # in the build directory (no /tmp or source-tree pollution). The binary
    # exits non-zero only on unexpected FAILs (documented XFAILs do not fail
    # the test; they are reported in cpp_compliance_report.{md,json}).
    add_test(NAME p11_v32_compliance
             COMMAND p11_v32_compliance_test
                     --engine $<TARGET_FILE:softhsmv3>
                     --workdir ${CMAKE_BINARY_DIR}/p11_v32_compliance_workdir
                     --report ${CMAKE_BINARY_DIR}/cpp_compliance_report
             WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

    # composite-sig-probe: phase-4 R7 test helper for the pkcs11-provider's
    # composite (draft-lamps-pq-composite-sigs) signature support. Calls
    # into pkcs11-provider.so's composite bridge (its two exported C
    # symbols for exactly this — see composite.h) because the standard
    # openssl CLI cannot reach that path: there is no keymgmt GEN for
    # composite keys, only a two-subkey-URI bridge. Driven by
    # scripts/test-openssl-provider.sh's T21 (COMPSIG) cases, not run
    # under ctest directly (it needs a live per-case token arena the
    # harness script builds, same as every other T-case).
    #
    # pkcs11-provider is a MODULE library (add_library(... MODULE), no
    # "lib" prefix, per provider-loading convention). Build-time linking
    # an executable directly against it is not portable: on Linux a
    # MODULE .so is an ordinary ELF shared object and GNU ld/gold/lld can
    # link it (the earlier fix here used the -l:exact-filename form to
    # dodge CMake re-deriving a bare, unresolvable -lpkcs11-provider flag
    # from the lib-prefix-less target); on macOS a MODULE target builds
    # as a Mach-O bundle (MH_BUNDLE, via -bundle) and Apple's ld refuses
    # to link against bundles at all ("unsupported mach-o filetype" —
    # only MH_OBJECT/MH_DYLIB are linkable there), so no linker-flag
    # spelling fixes it. Both platforms' dlopen()/dlsym() load MH_BUNDLE
    # and ELF .so identically, so composite-sig-probe.c resolves its two
    # needed symbols (p11prov_composite_profile_by_oid,
    # p11prov_composite_evp_pkey_from_uris) via dlopen at runtime instead
    # of a build-time library dependency — same idiom already used by
    # scripts/dp-kdf-counter-probe.cpp and scripts/hss-pubkey-dump.c for
    # comparable cross-module boundaries. No linker flags, no platform
    # branch, needed for this target at all.
    add_executable(composite_sig_probe scripts/composite-sig-probe.c)
    target_include_directories(composite_sig_probe PRIVATE
        ${OPENSSL_INCLUDE_DIR}
        ${CMAKE_SOURCE_DIR}/src/vendor/pkcs11-provider
        ${CMAKE_SOURCE_DIR}/src/vendor/pkcs11-provider/src)
    add_dependencies(composite_sig_probe pkcs11-provider)
    target_compile_definitions(composite_sig_probe PRIVATE
        PKCS11_PROVIDER_SO_PATH="${CMAKE_BINARY_DIR}/src/vendor/pkcs11-provider/pkcs11-provider.so")
    target_link_libraries(composite_sig_probe
        ${OPENSSL_LIBRARIES}
        ${CMAKE_DL_LIBS})

    # dump-int-param: phase-4 R20 (F36-5) test helper — reads back an
    # arbitrary EVP_PKEY int param (OSSL_PKEY_PARAM_SECURITY_CATEGORY)
    # via the standard EVP API. Unlike composite_sig_probe this needs no
    # pkcs11-provider.so internal symbols — the provider is loaded at
    # runtime via openssl.cnf like any normal application, so plain
    # OpenSSL linking is enough.
    add_executable(dump_int_param scripts/dump-int-param.c)
    target_include_directories(dump_int_param PRIVATE ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(dump_int_param ${OPENSSL_LIBRARIES})

    # lms-xdr-verify: phase-4 R9 test helper. Verifies an HSS-token-signed
    # signature using OpenSSL's own native LMS implementation,
    # independent of the pkcs11-provider and the engine — see the file's
    # own header comment for why the openssl CLI can't reach this path
    # (the "xdr" LMS decoder has no PEM/DER auto-detect entry) and why two
    # HSS-vs-bare-LMS wire-format strips are needed first. Driven by T24.
    #
    # TEST-ONLY CHECKER ON AN END-OF-LIFE LINE. The engines and provider use
    # OpenSSL 3.5 (long-term support), which has no LMS. Native LMS arrived in
    # 3.6 (off by default, needs `enable-lms`). So this one target links a
    # SEPARATE OpenSSL 3.6.5 built with enable-lms under its own prefix
    # (scripts/gate-container/openssl-lms-oracle.sh, /opt/openssl-lms-oracle),
    # selected with -DLMS_ORACLE_ROOT=<prefix>. It is never linked into an
    # engine, the provider or any shipped bundle. Without LMS_ORACLE_ROOT the
    # target is not built and the LMS cross-check cannot run (the gate fails
    # loudly instead of passing without it).
    set(LMS_ORACLE_ROOT "" CACHE PATH
        "Prefix of the test-only OpenSSL 3.6 built with enable-lms (LMS checker); empty = no LMS checker")
    if(LMS_ORACLE_ROOT)
        find_library(LMS_ORACLE_CRYPTO NAMES crypto
                     HINTS ${LMS_ORACLE_ROOT}/lib ${LMS_ORACLE_ROOT}/lib64
                     NO_DEFAULT_PATH)
        if(NOT LMS_ORACLE_CRYPTO OR NOT EXISTS ${LMS_ORACLE_ROOT}/include/openssl/evp.h)
            message(FATAL_ERROR "LMS_ORACLE_ROOT=${LMS_ORACLE_ROOT} has no libcrypto/headers")
        endif()
        get_filename_component(LMS_ORACLE_LIBDIR ${LMS_ORACLE_CRYPTO} DIRECTORY)
        add_executable(lms_xdr_verify scripts/lms-xdr-verify.c)
        # The oracle's headers must win over the 3.5 headers used elsewhere.
        target_include_directories(lms_xdr_verify BEFORE PRIVATE ${LMS_ORACLE_ROOT}/include)
        target_link_libraries(lms_xdr_verify ${LMS_ORACLE_CRYPTO})
        # DT_RPATH (not RUNPATH) so the oracle's libcrypto.so.3 is found even
        # when LD_LIBRARY_PATH points at the 3.5 build, as the harness sets it.
        set_target_properties(lms_xdr_verify PROPERTIES
            BUILD_RPATH ${LMS_ORACLE_LIBDIR} SKIP_BUILD_RPATH OFF)
        target_link_options(lms_xdr_verify PRIVATE -Wl,--disable-new-dtags)
        message(STATUS "lms_xdr_verify: LMS checker = ${LMS_ORACLE_CRYPTO} (test-only, not an engine dependency)")
    else()
        message(STATUS "lms_xdr_verify: NOT built (set -DLMS_ORACLE_ROOT=<OpenSSL 3.6 with enable-lms prefix> for the LMS cross-check)")
    endif()

    # hss-pubkey-dump: phase-4 R9 test helper — raw CKA_VALUE export for a
    # token's HSS public key via direct PKCS#11 calls (no SPKI encoder
    # exists for HSS in the pkcs11-provider; see the file's own header).
    add_executable(hss_pubkey_dump scripts/hss-pubkey-dump.c)
    target_include_directories(hss_pubkey_dump PRIVATE
        ${CMAKE_SOURCE_DIR}/src/lib/pkcs11)
    target_link_libraries(hss_pubkey_dump ${CMAKE_DL_LIBS})

    # hss-w4-keygen: phase-5 R25 test helper — generates an HSS keypair
    # with explicit non-default CK_HSS_KEY_PAIR_GEN_PARAMS (LMOTS W4) via
    # direct PKCS#11 calls, proving sig/hss.c's hss_sig_size() computes a
    # genuinely different, per-parameter-set signature length rather than
    # a constant that happens to be right once (see the file's own
    # header). Driven by T24c.
    add_executable(hss_w4_keygen scripts/hss-w4-keygen.c)
    target_include_directories(hss_w4_keygen PRIVATE
        ${CMAKE_SOURCE_DIR}/src/lib/pkcs11)
    target_link_libraries(hss_w4_keygen ${CMAKE_DL_LIBS})

    # hss-fallback-fixture: phase-6 R29 test helper — creates a public
    # HSS key object via direct C_CreateObject holding a real CKA_VALUE
    # but WITHOUT the official CKA_HSS_LEVELS/LMS_TYPE/LMOTS_TYPE attrs,
    # simulating a pre-R25-engine or imported key so hss_sig_size_for_
    # key()'s own CKA_VALUE-parsing fallback leg (never live-tested when
    # R25 landed, for want of a fixture) can finally be proven (see the
    # file's own header for why it's built from a W4, not W8, key).
    add_executable(hss_fallback_fixture scripts/hss-fallback-fixture.c)
    target_include_directories(hss_fallback_fixture PRIVATE
        ${CMAKE_SOURCE_DIR}/src/lib/pkcs11)
    target_link_libraries(hss_fallback_fixture ${CMAKE_DL_LIBS})

    # aead-probe: phase-5 R26 test helper — exercises the full EVP AEAD
    # workflow (AAD, tag get/set, both sabotage controls) for
    # CKM_AES_GCM / CKM_CHACHA20_POLY1305, since `openssl enc` refuses
    # AEAD ciphers outright (see the file's own header).
    add_executable(aead_probe scripts/aead-probe.c)
    target_include_directories(aead_probe PRIVATE ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(aead_probe ${OPENSSL_LIBRARIES})

    # aead-edge-probe: phase-6 R30 test helper — over-ceiling decrypt
    # (must fail cleanly, never crash/corrupt) and AAD-only/empty-
    # plaintext AEAD decrypt, purpose-built rather than folded into
    # aead-probe.c's own happy-path+sabotage shape (see the file's own
    # header).
    add_executable(aead_edge_probe scripts/aead-edge-probe.c)
    target_include_directories(aead_edge_probe PRIVATE ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(aead_edge_probe ${OPENSSL_LIBRARIES})

    # aes-wrap-probe: OpenSSL-provider remediation item (2026-08-30) test
    # helper for CKM_AES_KEY_WRAP/CKM_AES_KEY_WRAP_KWP -- wrap+unwrap round
    # trip for all three AES key sizes and both plain/padded variants,
    # plus a tampered-blob rejection check (RFC 3394/5649's own built-in
    # integrity check). Plain OpenSSL linking -- the provider is loaded at
    # runtime via openssl.cnf, same as aead_probe/aead_edge_probe.
    add_executable(aes_wrap_probe scripts/aes-wrap-probe.c)
    target_include_directories(aes_wrap_probe PRIVATE ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(aes_wrap_probe ${OPENSSL_LIBRARIES})

    # aes-xts-probe: OpenSSL-provider remediation item (2026-08-30) test
    # helper for CKM_AES_XTS's own OSSL_OP_CIPHER registration -- a
    # multi-call streaming round trip that genuinely exercises ciphertext
    # stealing at a real update()/update() boundary (not just a single
    # one-shot non-aligned call), cross-checked byte-for-byte against
    # OpenSSL's own independent software AES-XTS (provider=default) to
    # confirm the double-width raw key material is split into its two
    # AES-XTS sub-keys correctly.
    add_executable(aes_xts_probe scripts/aes-xts-probe.c)
    target_include_directories(aes_xts_probe PRIVATE ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(aes_xts_probe ${OPENSSL_LIBRARIES})

    # skey-flow-probe: phase-5 R24 (F36-3) test helper — exercises the
    # EVP_SKEY opaque-key API (generate/derive_SKEY/init_SKEY) against
    # this provider's SKEYMGMT/HKDF/HMAC, cross-checking the derived
    # key's correctness against independent software computation without
    # ever exporting the intermediate key material. Plain OpenSSL linking
    # (loads pkcs11-provider at runtime like any application), no
    # provider-internal symbols needed.
    # Built only if the OpenSSL in use really has EVP_KDF_derive_SKEY (a
    # feature check, not a version test): OpenSSL 3.5 has EVP_SKEY but not the
    # derive-to-SKEY KDF calls (added in 3.6). The gate reports the probe's
    # cases as SKIPPED with this reason, never as passed.
    include(CheckSymbolExists)
    set(CMAKE_REQUIRED_INCLUDES ${OPENSSL_INCLUDE_DIR})
    check_symbol_exists(EVP_KDF_derive_SKEY "openssl/kdf.h" HAVE_EVP_KDF_DERIVE_SKEY)
    unset(CMAKE_REQUIRED_INCLUDES)
    if(HAVE_EVP_KDF_DERIVE_SKEY)
        add_executable(skey_flow_probe scripts/skey-flow-probe.c)
        target_include_directories(skey_flow_probe PRIVATE ${OPENSSL_INCLUDE_DIR})
        target_link_libraries(skey_flow_probe ${OPENSSL_LIBRARIES})
    else()
        message(STATUS "skey_flow_probe: SKIPPED — OpenSSL ${OPENSSL_VERSION} has no EVP_KDF_derive_SKEY (3.6+)")
    endif()

    # shake-sign-probe: phase-8 R38 test helper — drives EVP_DigestSign*
    # directly with a SHAKE128/256 digest name, bypassing the openssl(1)
    # CLI apps, both of which refuse this combination for reasons that
    # have nothing to do with this provider (dgst: "Signing key cannot be
    # specified for XOF" is apps/dgst.c's own hardcoded refusal; pkeyutl:
    # -digest's algorithm allowlist doesn't include ML-DSA) — confirmed
    # live before writing this probe, see the file's own header. Plain
    # OpenSSL linking, same as skey-flow-probe.
    add_executable(shake_sign_probe scripts/shake-sign-probe.c)
    target_include_directories(shake_sign_probe PRIVATE ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(shake_sign_probe ${OPENSSL_LIBRARIES})

    # generic-hash-mldsa-probe: phase-8 R37 step-1 live-confirm fixture --
    # drives the raw PKCS#11 C_* API directly (same reason hss-w4-keygen.c
    # does: nothing routes to the bare generic CKM_HASH_ML_DSA mechanism
    # through the OpenSSL provider by design, so there is no CLI/EVP-API
    # surface to reach it at all). Cross-verifies the generic mechanism's
    # actual signed content against the hash-specific mechanism (the
    # conformant oracle) and against plain CKM_ML_DSA (the "pure path" bug
    # detector) -- see the file's own header for the full hypothesis set.
    add_executable(generic_hash_mldsa_probe scripts/generic-hash-mldsa-probe.c)
    target_include_directories(generic_hash_mldsa_probe PRIVATE
        ${CMAKE_SOURCE_DIR}/src/lib/pkcs11 ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(generic_hash_mldsa_probe ${CMAKE_DL_LIBS} ${OPENSSL_LIBRARIES})

    # hash-pqc-crosscheck / hash-pqc-provider-probe: remediation item 5
    # (2026-08-30) verification pair for the OpenSSL-provider's own NEW
    # HASH-ML-DSA/HASH-SLH-DSA algorithms (sig/mldsa.c, sig/slhdsa.c).
    # generic_hash_mldsa_probe above already independently confirmed the
    # ENGINE's bare CKM_HASH_ML_DSA/CKM_HASH_SLH_DSA mechanisms are
    # spec-conformant; this pair cross-checks the NEW PROVIDER-layer code
    # against that same already-proven engine, across two processes
    # sharing one token directory: hash-pqc-crosscheck drives the raw
    # PKCS#11 API (keygen with a fixed CKA_ID, plus sign/verify) so a
    # signature produced by ONE side can be hex-piped into a verify call
    # on the OTHER side.
    add_executable(hash_pqc_crosscheck scripts/hash-pqc-crosscheck.c)
    target_include_directories(hash_pqc_crosscheck PRIVATE
        ${CMAKE_SOURCE_DIR}/src/lib/pkcs11 ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(hash_pqc_crosscheck ${CMAKE_DL_LIBS} ${OPENSSL_LIBRARIES})

    add_executable(hash_pqc_provider_probe scripts/hash-pqc-provider-probe.c)
    target_include_directories(hash_pqc_provider_probe PRIVATE ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(hash_pqc_provider_probe ${OPENSSL_LIBRARIES})

    # mu-gen-probe: phase-8 R39 regression fixture -- drives the raw
    # PKCS#11 C_Digest* API directly (this mechanism is engines-only by
    # design, no OpenSSL-provider wiring) to prove
    # CKM_ML_DSA_EXTERNAL_MU_GEN's incremental mu computation is correct.
    add_executable(mu_gen_probe scripts/mu-gen-probe.c)
    target_include_directories(mu_gen_probe PRIVATE
        ${CMAKE_SOURCE_DIR}/src/lib/pkcs11 ${OPENSSL_INCLUDE_DIR})
    target_link_libraries(mu_gen_probe ${CMAKE_DL_LIBS} ${OPENSSL_LIBRARIES})
endif()
