/* SPDX-License-Identifier: AGPL-3.0-only */
/*
 * pqc_mceliece.h - C ABI of rust/mceliece-capi (Classic McEliece, all ten
 * parameter sets, backed by the pure-Rust classic-mceliece-multi crate).
 *
 * Parameter-set ids: 0 348864, 1 348864f, 2 460896, 3 460896f, 4 6688128,
 * 5 6688128f, 6 6960119, 7 6960119f, 8 8192128, 9 8192128f.
 * Every length argument must equal the size reported by pqc_mceliece_sizes()
 * exactly; any mismatch returns PQC_MCELIECE_ERR_ARGUMENT before any memory
 * is read or written. On any error the output buffers are zeroised.
 */
#ifndef PQC_MCELIECE_H
#define PQC_MCELIECE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PQC_MCELIECE_OK            0
#define PQC_MCELIECE_ERR_PARAM_SET (-1)
#define PQC_MCELIECE_ERR_ARGUMENT  (-2)
#define PQC_MCELIECE_ERR_RNG       (-3)
#define PQC_MCELIECE_ERR_INTERNAL  (-4)

/* Fill buf[0..len) with cryptographically secure random bytes; return 0 on success. */
typedef int (*pqc_mceliece_rng_fn)(void *ctx, uint8_t *buf, size_t len);

typedef struct {
    size_t public_key;
    size_t secret_key;
    size_t ciphertext;
    size_t shared_secret;
} pqc_mceliece_sizes_t;

int pqc_mceliece_sizes(int set, pqc_mceliece_sizes_t *out);

int pqc_mceliece_keypair(int set, uint8_t *pk, size_t pk_len, uint8_t *sk, size_t sk_len,
                         pqc_mceliece_rng_fn rng, void *rng_ctx);

int pqc_mceliece_encaps(int set, uint8_t *ct, size_t ct_len, uint8_t *ss, size_t ss_len,
                        const uint8_t *pk, size_t pk_len,
                        pqc_mceliece_rng_fn rng, void *rng_ctx);

int pqc_mceliece_decaps(int set, uint8_t *ss, size_t ss_len,
                        const uint8_t *ct, size_t ct_len,
                        const uint8_t *sk, size_t sk_len);

#ifdef __cplusplus
}
#endif
#endif
