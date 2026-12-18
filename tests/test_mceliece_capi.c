/* SPDX-License-Identifier: AGPL-3.0-only */
/*
 * test_mceliece_capi.c - tests of the Rust C ABI (rust/mceliece-capi) that the
 * C++ engine uses for Classic McEliece, independent of the PKCS#11 layer:
 *   - sizes of all ten parameter sets against the published values;
 *   - keypair -> encaps -> decaps round trip for all ten sets;
 *   - implicit rejection (flipped ciphertext bit: success, different secret);
 *   - negative cases that must return an error and never crash: bad set id,
 *     null pointers, every length wrong by one (too short and too long, using
 *     exact-size heap buffers so a read or write past the end trips ASan/the
 *     allocator), missing RNG callback;
 *   - a failing RNG callback returns PQC_MCELIECE_ERR_RNG and the outputs are
 *     zeroised.
 * Known-answer vectors for the official NIST Round-4 files are checked by
 * tests/test_classic_mceliece_kat.cpp (through the engine) and by the crate's
 * own tests/kat_verification.rs.
 * Linked against libmceliece_capi.a by CMake (ctest name mceliece_capi).
 */
#include "pqc_mceliece.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(c, ...) do { if (!(c)) { g_fail++; printf("  FAIL: "); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* Deterministic-per-run xorshift: this test is about the ABI, not randomness
 * quality, and must be reproducible. */
static uint64_t g_state = 0x9E3779B97F4A7C15ULL;
static int test_rng(void *ctx, uint8_t *buf, size_t len)
{
    (void)ctx;
    for (size_t i = 0; i < len; i++) {
        g_state ^= g_state << 13; g_state ^= g_state >> 7; g_state ^= g_state << 17;
        buf[i] = (uint8_t)(g_state >> 24);
    }
    return 0;
}
static int failing_rng(void *ctx, uint8_t *buf, size_t len) { (void)ctx; (void)buf; (void)len; return 1; }

static const char *NAMES[10] = {"348864", "348864f", "460896", "460896f", "6688128",
                                "6688128f", "6960119", "6960119f", "8192128", "8192128f"};
/* public key, secret key, ciphertext - Classic McEliece round-4 sizes. */
static const size_t EXPECT[10][3] = {
    {261120, 6492, 96},    {261120, 6492, 96},    {524160, 13608, 156},  {524160, 13608, 156},
    {1044992, 13932, 208}, {1044992, 13932, 208}, {1047319, 13948, 194}, {1047319, 13948, 194},
    {1357824, 14120, 208}, {1357824, 14120, 208}};

static int all_zero(const uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) if (p[i]) return 0; return 1; }

int main(void)
{
    pqc_mceliece_sizes_t sz;
    CHECK(pqc_mceliece_sizes(-1, &sz) == PQC_MCELIECE_ERR_PARAM_SET, "set -1 accepted");
    CHECK(pqc_mceliece_sizes(10, &sz) == PQC_MCELIECE_ERR_PARAM_SET, "set 10 accepted");
    CHECK(pqc_mceliece_sizes(0, NULL) == PQC_MCELIECE_ERR_ARGUMENT, "NULL sizes out accepted");

    for (int set = 0; set < 10; set++) {
        printf("[%s]\n", NAMES[set]);
        CHECK(pqc_mceliece_sizes(set, &sz) == PQC_MCELIECE_OK, "sizes failed");
        CHECK(sz.public_key == EXPECT[set][0] && sz.secret_key == EXPECT[set][1]
              && sz.ciphertext == EXPECT[set][2] && sz.shared_secret == 32, "sizes differ from the published values");
        uint8_t *pk = malloc(sz.public_key), *sk = malloc(sz.secret_key);
        uint8_t *ct = malloc(sz.ciphertext), ss1[32], ss2[32], ss3[32];
        if (!pk || !sk || !ct) { printf("oom\n"); return 2; }

        /* RNG failure: error code and zeroised outputs. */
        memset(pk, 0xAA, sz.public_key); memset(sk, 0xAA, sz.secret_key);
        CHECK(pqc_mceliece_keypair(set, pk, sz.public_key, sk, sz.secret_key, failing_rng, NULL) == PQC_MCELIECE_ERR_RNG,
              "failing RNG not reported");
        CHECK(all_zero(pk, sz.public_key) && all_zero(sk, sz.secret_key), "outputs not zeroised after RNG failure");

        CHECK(pqc_mceliece_keypair(set, pk, sz.public_key, sk, sz.secret_key, test_rng, NULL) == PQC_MCELIECE_OK, "keypair failed");
        CHECK(!all_zero(pk, sz.public_key) && !all_zero(sk, sz.secret_key), "keypair returned zeros");
        CHECK(pqc_mceliece_encaps(set, ct, sz.ciphertext, ss1, 32, pk, sz.public_key, test_rng, NULL) == PQC_MCELIECE_OK, "encaps failed");
        CHECK(pqc_mceliece_decaps(set, ss2, 32, ct, sz.ciphertext, sk, sz.secret_key) == PQC_MCELIECE_OK, "decaps failed");
        CHECK(memcmp(ss1, ss2, 32) == 0, "round trip secrets differ");

        /* implicit rejection */
        ct[0] ^= 1;
        CHECK(pqc_mceliece_decaps(set, ss3, 32, ct, sz.ciphertext, sk, sz.secret_key) == PQC_MCELIECE_OK, "flipped ct returned an error");
        CHECK(memcmp(ss1, ss3, 32) != 0, "flipped ct produced the original secret");
        ct[0] ^= 1;

        /* RNG failure in encaps: zeroised outputs. */
        memset(ss3, 0xAA, 32); memset(ct, 0xAA, sz.ciphertext);
        CHECK(pqc_mceliece_encaps(set, ct, sz.ciphertext, ss3, 32, pk, sz.public_key, failing_rng, NULL) == PQC_MCELIECE_ERR_RNG, "encaps RNG failure not reported");
        CHECK(all_zero(ct, sz.ciphertext) && all_zero(ss3, 32), "encaps outputs not zeroised after RNG failure");

        /* Wrong lengths, exact-size heap buffers: error, no crash. */
        for (int delta = -1; delta <= 1; delta += 2) {
            size_t l_pk = sz.public_key + delta, l_sk = sz.secret_key + delta, l_ct = sz.ciphertext + delta, l_ss = 32 + delta;
            uint8_t *bpk = malloc(l_pk), *bsk = malloc(l_sk), *bct = malloc(l_ct), *bss = malloc(l_ss);
            memset(bpk, 1, l_pk); memset(bsk, 1, l_sk); memset(bct, 1, l_ct);
            CHECK(pqc_mceliece_keypair(set, bpk, l_pk, sk, sz.secret_key, test_rng, NULL) == PQC_MCELIECE_ERR_ARGUMENT, "keypair pk len %+d", delta);
            CHECK(pqc_mceliece_keypair(set, pk, sz.public_key, bsk, l_sk, test_rng, NULL) == PQC_MCELIECE_ERR_ARGUMENT, "keypair sk len %+d", delta);
            CHECK(pqc_mceliece_encaps(set, bct, l_ct, ss1, 32, pk, sz.public_key, test_rng, NULL) == PQC_MCELIECE_ERR_ARGUMENT, "encaps ct len %+d", delta);
            CHECK(pqc_mceliece_encaps(set, ct, sz.ciphertext, bss, l_ss, pk, sz.public_key, test_rng, NULL) == PQC_MCELIECE_ERR_ARGUMENT, "encaps ss len %+d", delta);
            CHECK(pqc_mceliece_encaps(set, ct, sz.ciphertext, ss1, 32, bpk, l_pk, test_rng, NULL) == PQC_MCELIECE_ERR_ARGUMENT, "encaps pk len %+d", delta);
            CHECK(pqc_mceliece_decaps(set, bss, l_ss, ct, sz.ciphertext, sk, sz.secret_key) == PQC_MCELIECE_ERR_ARGUMENT, "decaps ss len %+d", delta);
            CHECK(pqc_mceliece_decaps(set, ss1, 32, bct, l_ct, sk, sz.secret_key) == PQC_MCELIECE_ERR_ARGUMENT, "decaps ct len %+d", delta);
            CHECK(pqc_mceliece_decaps(set, ss1, 32, ct, sz.ciphertext, bsk, l_sk) == PQC_MCELIECE_ERR_ARGUMENT, "decaps sk len %+d", delta);
            free(bpk); free(bsk); free(bct); free(bss);
        }
        /* nulls, no rng */
        CHECK(pqc_mceliece_keypair(set, NULL, sz.public_key, sk, sz.secret_key, test_rng, NULL) == PQC_MCELIECE_ERR_ARGUMENT, "keypair NULL pk");
        CHECK(pqc_mceliece_keypair(set, pk, sz.public_key, sk, sz.secret_key, NULL, NULL) == PQC_MCELIECE_ERR_ARGUMENT, "keypair NULL rng");
        CHECK(pqc_mceliece_encaps(set, ct, sz.ciphertext, ss1, 32, NULL, sz.public_key, test_rng, NULL) == PQC_MCELIECE_ERR_ARGUMENT, "encaps NULL pk");
        CHECK(pqc_mceliece_encaps(set, ct, sz.ciphertext, ss1, 32, pk, sz.public_key, NULL, NULL) == PQC_MCELIECE_ERR_ARGUMENT, "encaps NULL rng");
        CHECK(pqc_mceliece_decaps(set, ss1, 32, NULL, sz.ciphertext, sk, sz.secret_key) == PQC_MCELIECE_ERR_ARGUMENT, "decaps NULL ct");
        CHECK(pqc_mceliece_decaps(set, ss1, 32, ct, sz.ciphertext, NULL, sz.secret_key) == PQC_MCELIECE_ERR_ARGUMENT, "decaps NULL sk");
        CHECK(pqc_mceliece_decaps(set, ss1, 32, ct, sz.ciphertext, sk, 0) == PQC_MCELIECE_ERR_ARGUMENT, "decaps zero-length sk");
        free(pk); free(sk); free(ct);
    }
    CHECK(pqc_mceliece_decaps(99, NULL, 0, NULL, 0, NULL, 0) == PQC_MCELIECE_ERR_PARAM_SET, "bad set in decaps");

    printf("%s (%d failure%s)\n", g_fail ? "FAILED" : "PASSED", g_fail, g_fail == 1 ? "" : "s");
    return g_fail ? 1 : 0;
}
