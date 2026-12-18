/* Modified by PQC Today, LLC, 2026: key management for ML-KEM, ML-DSA, SLH-DSA, HSS/LMS, XMSS, X25519/X448. */
/* Copyright (C) 2022 Simo Sorce <simo@redhat.com>
   SPDX-License-Identifier: Apache-2.0 */

#include "provider.h"
#include "platform/endian.h"
#include "openssl/rand.h"
#include <string.h>

#define DFLT_DIGEST "SHA256"

/* Non-static: shared with kem/mlkem.c's keymgmt GEN table, a separate
 * translation unit (declared in keymgmt.h). */
int p11prov_common_gen_set_params(void *genctx, const OSSL_PARAM params[]);
void p11prov_common_gen_cleanup(void *genctx);

DISPATCH_KEYMGMT_FN(rsa, new);
DISPATCH_KEYMGMT_FN(rsa, gen_init);
DISPATCH_KEYMGMT_FN(rsa, gen);
DISPATCH_KEYMGMT_FN(rsa, gen_settable_params);
DISPATCH_KEYMGMT_FN(rsa, load);
DISPATCH_KEYMGMT_FN(rsa, free);
DISPATCH_KEYMGMT_FN(rsa, has);
DISPATCH_KEYMGMT_FN(rsa, match);
DISPATCH_KEYMGMT_FN(rsa, import);
DISPATCH_KEYMGMT_FN(rsa, import_types);
DISPATCH_KEYMGMT_FN(rsa, export);
DISPATCH_KEYMGMT_FN(rsa, export_types);
DISPATCH_KEYMGMT_FN(rsa, query_operation_name);
DISPATCH_KEYMGMT_FN(rsa, get_params);
DISPATCH_KEYMGMT_FN(rsa, gettable_params);

#define X962_PRIME_OID 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01
#define X962_PRIME_OID_LEN 7
#define SECG_OID 0x2B, 0x81, 0x04, 0x00
#define SECG_OID_LEN 4
#define OID_ID 0x06

#define DEF_EC_PARAM(cname, base, num) \
    const CK_BYTE cname##_param[] = { OID_ID, base##_LEN + 1, base, num }
#define NAME_TO_PARAM(cname) \
    { \
        .name = #cname, .ec_param = cname##_param, \
        .ec_param_size = sizeof(cname##_param) \
    }
#define ALIAS_TO_PARAM(alias, cname) \
    { \
        .name = alias, .ec_param = cname##_param, \
        .ec_param_size = sizeof(cname##_param) \
    }

DEF_EC_PARAM(secp112r1, SECG_OID, 0x06);
DEF_EC_PARAM(secp112r2, SECG_OID, 0x07);
DEF_EC_PARAM(secp128r1, SECG_OID, 0x1C);
DEF_EC_PARAM(secp128r2, SECG_OID, 0x1D);
DEF_EC_PARAM(secp160k1, SECG_OID, 0x09);
DEF_EC_PARAM(secp160r1, SECG_OID, 0x08);
DEF_EC_PARAM(secp160r2, SECG_OID, 0x1E);
DEF_EC_PARAM(secp192k1, SECG_OID, 0x1F);
DEF_EC_PARAM(secp224k1, SECG_OID, 0x20);
DEF_EC_PARAM(secp224r1, SECG_OID, 0x21);
DEF_EC_PARAM(secp256k1, SECG_OID, 0x0A);
DEF_EC_PARAM(secp384r1, SECG_OID, 0x22);
DEF_EC_PARAM(secp521r1, SECG_OID, 0x23);
DEF_EC_PARAM(prime192v1, X962_PRIME_OID, 0x01);
DEF_EC_PARAM(prime192v2, X962_PRIME_OID, 0x02);
DEF_EC_PARAM(prime192v3, X962_PRIME_OID, 0x03);
DEF_EC_PARAM(prime239v1, X962_PRIME_OID, 0x04);
DEF_EC_PARAM(prime239v2, X962_PRIME_OID, 0x05);
DEF_EC_PARAM(prime239v3, X962_PRIME_OID, 0x06);
DEF_EC_PARAM(prime256v1, X962_PRIME_OID, 0x07);

struct {
    const char *name;
    const CK_BYTE *ec_param;
    CK_ULONG ec_param_size;
} ec_name_to_params[] = {
    /* secg curves */
    NAME_TO_PARAM(secp112r1),
    NAME_TO_PARAM(secp112r2),
    NAME_TO_PARAM(secp128r1),
    NAME_TO_PARAM(secp128r2),
    NAME_TO_PARAM(secp160k1),
    NAME_TO_PARAM(secp160r1),
    NAME_TO_PARAM(secp160r2),
    NAME_TO_PARAM(secp192k1),
    NAME_TO_PARAM(secp224k1),
    NAME_TO_PARAM(secp224r1),
    NAME_TO_PARAM(secp256k1),
    NAME_TO_PARAM(secp384r1),
    NAME_TO_PARAM(secp521r1),
    /* X9.62 prime curves */
    NAME_TO_PARAM(prime192v1),
    NAME_TO_PARAM(prime192v2),
    NAME_TO_PARAM(prime192v3),
    NAME_TO_PARAM(prime239v1),
    NAME_TO_PARAM(prime239v2),
    NAME_TO_PARAM(prime239v3),
    NAME_TO_PARAM(prime256v1),
    /* NIST aliases */
    ALIAS_TO_PARAM("P-192", prime192v1),
    ALIAS_TO_PARAM("P-224", secp224r1),
    ALIAS_TO_PARAM("P-256", prime256v1),
    ALIAS_TO_PARAM("P-384", secp384r1),
    ALIAS_TO_PARAM("P-521", secp521r1),
    { NULL, NULL, 0 },
};

struct key_generator {
    P11PROV_CTX *provctx;

    CK_KEY_TYPE type;

    P11PROV_URI *uri;
    char *key_usage;

    CK_MECHANISM mechanism;

    union {
        struct {
            CK_ULONG modulus_bits;
            CK_BYTE exponent[8];
            CK_ULONG exponent_size;
            CK_MECHANISM_TYPE *allowed_types;
            CK_ULONG allowed_types_size;
        } rsa;
        struct {
            const CK_BYTE *ec_params;
            CK_ULONG ec_params_size;
        } ec;
        struct {
            CK_ML_DSA_PARAMETER_SET_TYPE param_set;
        } mldsa;
        struct {
            CK_SLH_DSA_PARAMETER_SET_TYPE param_set;
        } slhdsa;
        struct {
            CK_ML_KEM_PARAMETER_SET_TYPE param_set;
        } mlkem;
        /* Remediation R41 (phase 8): CKA_PARAMETER_SET (RFC 8391 oid) is
         * MANDATORY on the generated public key template per PKCS#11 v3.2
         * SS6.66.6 -- both engines require it (or, for Rust, silently
         * default; the provider itself always sets it explicitly, never
         * relying on either engine's own default behavior). One hardcoded
         * default oid each for XMSS/XMSS^MT (same "single documented
         * default" scope sig/hss.c's own keymgmt already established for
         * HSS -- XMSS/XMSS^MT between them have 33 RFC 8391 combinations,
         * too many for a per-variant algorithm-name split the way
         * ML-DSA/SLH-DSA/ML-KEM use; a non-default set is reachable the
         * same way hss-w4-keygen.c's own precedent already established
         * for HSS -- direct C_GenerateKeyPair with an explicit
         * CK_XMSS_KEY_PAIR_GEN template, bypassing this keymgmt). */
        struct {
            CK_ULONG param_set;
        } xmss;
    } data;

    OSSL_CALLBACK *cb_fn;
    void *cb_arg;
};

const CK_MECHANISM_TYPE p11prov_rsapss_mechs[P11PROV_N_RSAPSS_MECHS] = {
    CKM_SHA1_RSA_PKCS_PSS,     CKM_SHA224_RSA_PKCS_PSS,
    CKM_SHA256_RSA_PKCS_PSS,   CKM_SHA384_RSA_PKCS_PSS,
    CKM_SHA512_RSA_PKCS_PSS,   CKM_SHA3_224_RSA_PKCS_PSS,
    CKM_SHA3_256_RSA_PKCS_PSS, CKM_SHA3_384_RSA_PKCS_PSS,
    CKM_SHA3_512_RSA_PKCS_PSS, CKM_RSA_PKCS_PSS
};

int p11prov_common_gen_set_params(void *genctx, const OSSL_PARAM params[])
{
    struct key_generator *ctx = (struct key_generator *)genctx;
    const OSSL_PARAM *p;
    int ret;

    if (!ctx) {
        return RET_OSSL_ERR;
    }

    if (params == NULL) {
        return RET_OSSL_OK;
    }

    p = OSSL_PARAM_locate_const(params, P11PROV_PARAM_URI);
    if (p) {
        if (p->data_type != OSSL_PARAM_UTF8_STRING) {
            return RET_OSSL_ERR;
        }
        if (!p->data || p->data_size == 0) {
            return RET_OSSL_ERR;
        }
        if (ctx->uri) {
            p11prov_uri_free(ctx->uri);
        }
        ctx->uri = p11prov_parse_uri(ctx->provctx, (const char *)p->data);
        if (!ctx->uri) {
            return RET_OSSL_ERR;
        }
    }

    p = OSSL_PARAM_locate_const(params, P11PROV_PARAM_KEY_USAGE);
    if (p) {
        if (p->data_type != OSSL_PARAM_UTF8_STRING) {
            return RET_OSSL_ERR;
        }
        ret = OSSL_PARAM_get_utf8_string(p, &ctx->key_usage, 0);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }

    switch (ctx->type) {
    case CKK_RSA:
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_BITS);
        if (p) {
            size_t nbits;
            ret = OSSL_PARAM_get_size_t(p, &nbits);
            if (ret != RET_OSSL_OK) {
                return ret;
            }
            ctx->data.rsa.modulus_bits = nbits;
        }
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_PRIMES);
        if (p) {
            size_t primes;
            ret = OSSL_PARAM_get_size_t(p, &primes);
            if (ret != RET_OSSL_OK) {
                return ret;
            }
            if (primes != 2) {
                P11PROV_raise(ctx->provctx, CKR_ARGUMENTS_BAD,
                              "No multi-prime support");
                return RET_OSSL_ERR;
            }
        }
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_E);
        if (p) {
            if (p->data_type == OSSL_PARAM_UNSIGNED_INTEGER) {
                if (p->data_size > 8) {
                    P11PROV_raise(ctx->provctx, CKR_ARGUMENTS_BAD,
                                  "Unsupported RSA exponent size");
                    return RET_OSSL_ERR;
                }
                /* fix byte order if necessary while copying */
                byteswap_buf(p->data, ctx->data.rsa.exponent, p->data_size);
                ctx->data.rsa.exponent_size = p->data_size;
            } else {
                P11PROV_raise(ctx->provctx, CKR_ARGUMENTS_BAD,
                              "Only unsigned integers for RSA Exponent");
                return RET_OSSL_ERR;
            }
        }
        break;
    case CKK_EC:
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
        if (p) {
            int i;
            if (p->data_type != OSSL_PARAM_UTF8_STRING) {
                return RET_OSSL_ERR;
            }
            for (i = 0; ec_name_to_params[i].name != NULL; i++) {
                if (strcmp(ec_name_to_params[i].name, p->data) == 0) {
                    break;
                }
            }
            if (ec_name_to_params[i].name == NULL) {
                P11PROV_raise(ctx->provctx, CKR_ARGUMENTS_BAD,
                              "Unknown Curve %*s", (int)p->data_size,
                              (char *)p->data);
                return RET_OSSL_ERR;
            }
            ctx->data.ec.ec_params = ec_name_to_params[i].ec_param;
            ctx->data.ec.ec_params_size = ec_name_to_params[i].ec_param_size;
        }
        break;
    case CKK_EC_EDWARDS:
        p = OSSL_PARAM_locate_const(params, "p11prov_edname");
        if (p) {
            if (p->data_type != OSSL_PARAM_UTF8_STRING) {
                return RET_OSSL_ERR;
            }
            if (strcmp(p->data, ED25519) == 0) {
                ctx->data.ec.ec_params = ed25519_ec_params;
                ctx->data.ec.ec_params_size = ED25519_EC_PARAMS_LEN;
            } else if (strcmp(p->data, ED448) == 0) {
                ctx->data.ec.ec_params = ed448_ec_params;
                ctx->data.ec.ec_params_size = ED448_EC_PARAMS_LEN;
            } else {
                P11PROV_raise(ctx->provctx, CKR_ARGUMENTS_BAD,
                              "Unknown edwards curve '%*s'", (int)p->data_size,
                              (char *)p->data);
                return RET_OSSL_ERR;
            }
        }
        break;
    case CKK_EC_MONTGOMERY:
        /* remediation R4 — same "p11prov_edname" trick as CKK_EC_EDWARDS
         * above, curve names per the C++ engine's own parser
         * (OSSLUtil.cpp byteString2oid: "curve25519"/"curve448"). */
        p = OSSL_PARAM_locate_const(params, "p11prov_edname");
        if (p) {
            if (p->data_type != OSSL_PARAM_UTF8_STRING) {
                return RET_OSSL_ERR;
            }
            if (strcmp(p->data, X25519_NAME) == 0) {
                ctx->data.ec.ec_params = x25519_ec_params;
                ctx->data.ec.ec_params_size = X25519_EC_PARAMS_LEN;
            } else if (strcmp(p->data, X448_NAME) == 0) {
                ctx->data.ec.ec_params = x448_ec_params;
                ctx->data.ec.ec_params_size = X448_EC_PARAMS_LEN;
            } else {
                P11PROV_raise(ctx->provctx, CKR_ARGUMENTS_BAD,
                              "Unknown montgomery curve '%*s'",
                              (int)p->data_size, (char *)p->data);
                return RET_OSSL_ERR;
            }
        }
        break;
    case CKK_ML_DSA:
    case CKK_ML_KEM:
    case CKK_SLH_DSA:
        /* R5: found live — TLS's ephemeral-key generation path (unlike a
         * bare `genpkey` CLI call, which passes NULL/empty params and
         * returns before this switch is ever reached) passes a real,
         * non-empty OSSL_PARAM array into gen_init, hitting this switch's
         * default case with "Invalid key gen type 73" (CKK_ML_KEM) for
         * the very first `s_client -groups MLKEM768` attempt. Same latent
         * gap for CKK_SLH_DSA, not yet triggered by anything but real by
         * the same reasoning — fixed together. Neither type has anything
         * curve/exponent-specific to parse here (mirrors ML-DSA's own
         * no-op case, already correct). */
        break;
    case CKK_XMSS:
    case CKK_XMSSMT:
        /* Remediation R41 (phase 8): same R5 lesson as above — nothing
         * curve/exponent-specific to parse here either; the param_set
         * default was already set by gen_init before this function ran. */
        break;
    default:
        P11PROV_raise(ctx->provctx, CKR_ARGUMENTS_BAD,
                      "Invalid key gen type %lu", ctx->type);
        return RET_OSSL_ERR;
    }
    return RET_OSSL_OK;
}

static CK_RV common_gen_callback(void *cbarg)
{
    struct key_generator *ctx = (struct key_generator *)cbarg;
    OSSL_PARAM params[] = { OSSL_PARAM_END, OSSL_PARAM_END, OSSL_PARAM_END };
    int data = 0;
    int ret;

    if (!ctx->cb_fn) {
        return CKR_OK;
    }

    params[0] = OSSL_PARAM_construct_int(OSSL_GEN_PARAM_POTENTIAL, &data);
    params[1] = OSSL_PARAM_construct_int(OSSL_GEN_PARAM_ITERATION, &data);

    ret = ctx->cb_fn(params, ctx->cb_arg);
    if (ret != RET_OSSL_OK) {
        return CKR_CANCEL;
    }

    return CKR_OK;
}

/* Common attributes that may currently be added to the template
 * CKA_ID
 * CKA_LABEL
 */
#define COMMON_TMPL_SIZE 2

const CK_BBOOL val_true = CK_TRUE;
const CK_BBOOL val_false = CK_FALSE;
#define DISCARD_CONST(x) (void *)(x)

static void set_bool_val(CK_ATTRIBUTE *attr, bool val)
{
    if (val) {
        attr->pValue = DISCARD_CONST(&val_true);
    } else {
        attr->pValue = DISCARD_CONST(&val_false);
    }
}

static void common_key_usage_set_attrs(CK_ATTRIBUTE *template, int tsize,
                                       bool enc, bool sig, bool der, bool wrap)
{
    for (int i = 0; i < tsize; i++) {
        switch (template[i].type) {
        case CKA_ENCRYPT:
        case CKA_DECRYPT:
            set_bool_val(&template[i], enc);
            break;
        case CKA_VERIFY:
        case CKA_VERIFY_RECOVER:
        case CKA_SIGN:
        case CKA_SIGN_RECOVER:
            set_bool_val(&template[i], sig);
            break;
        case CKA_DERIVE:
            set_bool_val(&template[i], der);
            break;
        case CKA_WRAP:
        case CKA_UNWRAP:
            set_bool_val(&template[i], wrap);
            break;
        default:
            break;
        }
    }
}

/*
 * Takes a Key Usage string, which must be a space separated list of tokens.
 * The tokens are the Key usage flag names as defined in ISO/IEC 9594-8 (X.509)
 * Only the following tokens are recognized:
 *  - dataEncipherment
 *  - digitalSignature
 *  - keyAgreement
 *  - keyEncipherment
 * uses: Table 25 from pkcs#11 3.1 spec for mappings for public keys
 * and an analogous mapping for private keys
 */
static CK_RV common_key_usage_to_tmpl(struct key_generator *ctx,
                                      CK_ATTRIBUTE *pubtmpl,
                                      CK_ATTRIBUTE *privtmpl, int pubtsize,
                                      int privtsize)
{
    const char *str = NULL;
    size_t len = 0;
    bool enc = false;
    bool sig = false;
    bool der = false;
    bool wrap = false;

    if (!ctx->key_usage) {
        /* leave defaults as set by templates */
        return CKR_OK;
    }

    str = ctx->key_usage;
    len = strlen(ctx->key_usage);
    while (str) {
        const char *tok = str;
        size_t toklen = len;
        const char *p = strchr(str, ' ');
        if (p) {
            toklen = p - str;
            len -= toklen + 1;
            p += 1;
        }
        str = p;
        if (strncmp(tok, "dataEncipherment", toklen) == 0) {
            enc = true;
        } else if (strncmp(tok, "digitalSignature", toklen) == 0) {
            sig = true;
        } else if (strncmp(tok, "keyAgreement", toklen) == 0) {
            der = true;
        } else if (strncmp(tok, "keyEncipherment", toklen) == 0) {
            wrap = true;
        } else {
            return CKR_ARGUMENTS_BAD;
        }
    }

    common_key_usage_set_attrs(pubtmpl, pubtsize, enc, sig, der, wrap);
    common_key_usage_set_attrs(privtmpl, privtsize, enc, sig, der, wrap);

    return CKR_OK;
}

static int p11prov_common_gen(struct key_generator *ctx,
                              CK_ATTRIBUTE *pubkey_template,
                              CK_ATTRIBUTE *privkey_template, int pubtsize,
                              int privtsize, OSSL_CALLBACK *cb_fn, void *cb_arg,
                              void **key)
{
    CK_SLOT_ID slotid = CK_UNAVAILABLE_INFORMATION;
    CK_BYTE id[16];
    CK_OBJECT_HANDLE privkey;
    CK_OBJECT_HANDLE pubkey;
    P11PROV_SESSION *session = NULL;
    CK_SESSION_HANDLE sh;
    P11PROV_OBJ *pub_key = NULL;
    P11PROV_OBJ *priv_key = NULL;
    CK_ATTRIBUTE cka_id = { 0 };
    CK_ATTRIBUTE label = { 0 };
    CK_RV ret;

    ret = common_key_usage_to_tmpl(ctx, pubkey_template, privkey_template,
                                   pubtsize, privtsize);
    if (ret != CKR_OK) {
        P11PROV_raise(ctx->provctx, ret, "Failed to map Key Usage");
        return ret;
    }

    if (ctx->uri) {
        cka_id = p11prov_uri_get_id(ctx->uri);
        label = p11prov_uri_get_label(ctx->uri);
    }

    ret = p11prov_get_session(ctx->provctx, &slotid, NULL, ctx->uri,
                              ctx->mechanism.mechanism, NULL, NULL, true, true,
                              &session);
    if (ret != CKR_OK) {
        return ret;
    }

    if (cb_fn) {
        ctx->cb_fn = cb_fn;
        ctx->cb_arg = cb_arg;
        p11prov_session_set_callback(session, common_gen_callback, ctx);
    }

    sh = p11prov_session_handle(session);

    if (cka_id.ulValueLen == 0) {
        int err = RET_OSSL_ERR;
        /* generate unique id for the key */
        err = RAND_bytes_ex(p11prov_ctx_get_libctx(ctx->provctx), id,
                            sizeof(id), 0);
        if (err != RET_OSSL_OK) {
            ret = CKR_GENERAL_ERROR;
            P11PROV_raise(ctx->provctx, ret, "Failed to source random buffer");
            goto done;
        }
        cka_id.type = CKA_ID;
        cka_id.pValue = id;
        cka_id.ulValueLen = 16;
    }
    pubkey_template[pubtsize] = cka_id;
    pubtsize++;
    privkey_template[privtsize] = cka_id;
    privtsize++;
    if (label.ulValueLen != 0) {
        pubkey_template[pubtsize] = label;
        pubtsize++;
        privkey_template[privtsize] = label;
        privtsize++;
    }

    ret = p11prov_GenerateKeyPair(ctx->provctx, sh, &ctx->mechanism,
                                  pubkey_template, pubtsize, privkey_template,
                                  privtsize, &pubkey, &privkey);
    if (ret != CKR_OK) {
        goto done;
    }

    ret = p11prov_obj_from_handle(ctx->provctx, session, pubkey, &pub_key);
    if (ret != CKR_OK) {
        goto done;
    }

    ret = p11prov_obj_from_handle(ctx->provctx, session, privkey, &priv_key);
    if (ret != CKR_OK) {
        goto done;
    }

    /* set the public key object as associated object of the private key,
     * this way a public key can always be found from the private key and
     * operations that assume an EVP_PKEY represent both can find what
     * they need.
     * This operation takes a reference so we can safely free pub_key */
    p11prov_obj_set_associated(priv_key, pub_key);

done:
    if (ret != CKR_OK) {
        p11prov_obj_free(priv_key);
        priv_key = NULL;
    }
    p11prov_return_session(session);
    p11prov_obj_free(pub_key);
    *key = priv_key;
    return ret;
}

void p11prov_common_gen_cleanup(void *genctx)
{
    struct key_generator *ctx = (struct key_generator *)genctx;

    P11PROV_debug("common gen_cleanup %p", genctx);

    OPENSSL_free(ctx->key_usage);
    p11prov_uri_free(ctx->uri);

    if (ctx->type == CKK_RSA) {
        if (ctx->data.rsa.allowed_types_size) {
            OPENSSL_free(ctx->data.rsa.allowed_types);
        }
    }

    OPENSSL_clear_free(genctx, sizeof(struct key_generator));
}

static int p11prov_common_match(const void *keydata1, const void *keydata2,
                                CK_KEY_TYPE type, int selection)
{
    P11PROV_OBJ *key1 = (P11PROV_OBJ *)keydata1;
    P11PROV_OBJ *key2 = (P11PROV_OBJ *)keydata2;
    int cmp_type = OBJ_CMP_KEY_TYPE;

    if (key1 == key2) {
        return RET_OSSL_OK;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        cmp_type |= OBJ_CMP_KEY_PUBLIC;
    }
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        cmp_type |= OBJ_CMP_KEY_PRIVATE;
    }

    return p11prov_obj_key_cmp(key1, key2, type, cmp_type);
}

/* RSA gen key */
static void *p11prov_rsa_gen_init(void *provctx, int selection,
                                  const OSSL_PARAM params[])
{
    struct key_generator *ctx = NULL;
    /* big endian 65537 */
    unsigned char def_e[] = { 0x01, 0x00, 0x01 };
    int ret;

    P11PROV_debug("rsa gen_init %p", provctx);

    ret = p11prov_ctx_status(provctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
        P11PROV_raise(provctx, CKR_ARGUMENTS_BAD, "Unsupported selection");
        return NULL;
    }

    ctx = OPENSSL_zalloc(sizeof(struct key_generator));
    if (ctx == NULL) {
        P11PROV_raise(provctx, CKR_HOST_MEMORY, "Failed to get key_generator");
        return NULL;
    }
    ctx->provctx = (P11PROV_CTX *)provctx;
    ctx->type = CKK_RSA;

    /* set defaults */
    ctx->mechanism.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN;
    ctx->data.rsa.modulus_bits = 2048;
    ctx->data.rsa.exponent_size = sizeof(def_e);
    memcpy(ctx->data.rsa.exponent, def_e, ctx->data.rsa.exponent_size);

    ret = p11prov_common_gen_set_params(ctx, params);
    if (ret != RET_OSSL_OK) {
        p11prov_common_gen_cleanup(ctx);
        ctx = NULL;
    }
    return ctx;
}

static int p11prov_rsa_gen_internal(void *genctx, OSSL_CALLBACK *cb_fn,
                                    void *cb_arg, void **key,
                                    bool add_allow_mechs)
{
    struct key_generator *ctx = (struct key_generator *)genctx;

    /* always leave space for CKA_ID and CKA_LABEL */
#define RSA_PUBKEY_TMPL_SIZE 6
    CK_ATTRIBUTE pubkey_template[RSA_PUBKEY_TMPL_SIZE + COMMON_TMPL_SIZE] = {
        { CKA_ENCRYPT, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_VERIFY, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_WRAP, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_TOKEN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_MODULUS_BITS, &ctx->data.rsa.modulus_bits,
          sizeof(ctx->data.rsa.modulus_bits) },
        { CKA_PUBLIC_EXPONENT, &ctx->data.rsa.exponent,
          ctx->data.rsa.exponent_size },
    };
#define RSA_PRIVKEY_TMPL_SIZE 6
#define RSA_PRIVKEY_MAX RSA_PRIVKEY_TMPL_SIZE + 1 + COMMON_TMPL_SIZE
    CK_ATTRIBUTE privkey_template[RSA_PRIVKEY_MAX] = {
        { CKA_TOKEN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_PRIVATE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_SENSITIVE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_DECRYPT, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_SIGN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_UNWRAP, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        /* 7. Optional CKA_ALLOWED_MECHANISMS */
        /* TODO?
         * CKA_SUBJECT
         * CKA_COPYABLE = true ?
         */
    };

    int pubtsize = RSA_PUBKEY_TMPL_SIZE;
    int privtsize = RSA_PRIVKEY_TMPL_SIZE;

    if (add_allow_mechs) {
        privkey_template[privtsize].type = CKA_ALLOWED_MECHANISMS;
        privkey_template[privtsize].pValue =
            DISCARD_CONST(ctx->data.rsa.allowed_types);
        privkey_template[privtsize].ulValueLen =
            ctx->data.rsa.allowed_types_size;
        privtsize++;
    }

    P11PROV_debug("rsa gen %p %p %p", genctx, cb_fn, cb_arg);

    return p11prov_common_gen(ctx, pubkey_template, privkey_template, pubtsize,
                              privtsize, cb_fn, cb_arg, key);
}

static void *p11prov_rsa_gen(void *genctx, OSSL_CALLBACK *cb_fn, void *cb_arg)
{
    struct key_generator *ctx = (struct key_generator *)genctx;
    void *key;
    CK_RV ret;

    ret = p11prov_rsa_gen_internal(genctx, cb_fn, cb_arg, &key, false);
    if (ret != CKR_OK) {
        P11PROV_raise(ctx->provctx, ret, "RSA Key Gen failed");
        return NULL;
    }
    return key;
}

static const OSSL_PARAM *p11prov_rsa_gen_settable_params(void *genctx,
                                                         void *provctx)
{
    static OSSL_PARAM p11prov_rsa_params[] = {
        OSSL_PARAM_utf8_string(P11PROV_PARAM_URI, NULL, 0),
        OSSL_PARAM_size_t(OSSL_PKEY_PARAM_RSA_BITS, NULL),
        OSSL_PARAM_size_t(OSSL_PKEY_PARAM_RSA_PRIMES, NULL),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
        OSSL_PARAM_END,
    };
    return p11prov_rsa_params;
}

static void *p11prov_rsa_new(void *provctx)
{
    P11PROV_CTX *ctx = (P11PROV_CTX *)provctx;
    CK_RV ret;

    P11PROV_debug("rsa new");

    ret = p11prov_ctx_status(ctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    return p11prov_obj_new(provctx, CK_UNAVAILABLE_INFORMATION,
                           CK_P11PROV_IMPORTED_HANDLE,
                           CK_UNAVAILABLE_INFORMATION);
}

static void p11prov_rsa_free(void *key)
{
    P11PROV_debug("rsa free %p", key);
    p11prov_obj_free((P11PROV_OBJ *)key);
}

static void *p11prov_rsa_load(const void *reference, size_t reference_sz)
{
    P11PROV_debug("rsa load %p, %ld", reference, reference_sz);
    return p11prov_obj_from_typed_reference(reference, reference_sz, CKK_RSA);
}

static int p11prov_rsa_has(const void *keydata, int selection)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;

    P11PROV_debug("rsa has %p %d", key, selection);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        if (p11prov_obj_get_class(key) != CKO_PRIVATE_KEY) {
            return RET_OSSL_ERR;
        }
    }

    /* We always return OK when asked for a PUBLIC KEY, even if we only have a
     * private key, as we can try to fetch the associated public key as needed
     * if asked for an export (main reason to do this), or other operations */

    return RET_OSSL_OK;
}

static int p11prov_rsa_match(const void *keydata1, const void *keydata2,
                             int selection)
{
    P11PROV_debug("rsa match %p %p %d", keydata1, keydata2, selection);

    return p11prov_common_match(keydata1, keydata2, CKK_RSA, selection);
}

static int p11prov_rsa_import(void *keydata, int selection,
                              const OSSL_PARAM params[])
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    CK_OBJECT_CLASS class = CKO_PUBLIC_KEY;
    CK_RV rv;

    P11PROV_debug("rsa import %p", key);

    if (!key) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        class = CKO_PRIVATE_KEY;
    }

    /* NOTE: the following is needed because of bug:
     * https://github.com/openssl/openssl/issues/21596
     * it can be removed once we can depend on a recent enough version
     * after it is fixed */
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        const OSSL_PARAM *p;
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_D);
        if (!p) {
            /* not really a private key */
            class = CKO_PUBLIC_KEY;
        }
    }

    rv = p11prov_obj_import_key(key, CKK_RSA, class, 0, params);
    if (rv != CKR_OK) {
        return RET_OSSL_ERR;
    }
    return RET_OSSL_OK;
}

#define PUBLIC_PARAMS \
    OSSL_KEYMGMT_SELECT_PUBLIC_KEY | OSSL_KEYMGMT_SELECT_ALL_PARAMETERS

static int p11prov_rsa_export(void *keydata, int selection,
                              OSSL_CALLBACK *cb_fn, void *cb_arg)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    P11PROV_CTX *ctx = p11prov_obj_get_prov_ctx(key);
    CK_OBJECT_CLASS class = p11prov_obj_get_class(key);

    P11PROV_debug("rsa export %p, selection= %d", keydata, selection);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    if (p11prov_ctx_allow_export(ctx) & DISALLOW_EXPORT_PUBLIC) {
        return RET_OSSL_ERR;
    }

    /* if anything else is asked for we can't provide it, so be strict */
    if ((class == CKO_PUBLIC_KEY) || (selection & ~(PUBLIC_PARAMS)) == 0) {
        return p11prov_obj_export_public_key(key, CKK_RSA, true, false, cb_fn,
                                             cb_arg);
    }

    return RET_OSSL_ERR;
}

#define RSA_KEY_ATTRS_SIZE 2
static const OSSL_PARAM p11prov_rsa_key_types[RSA_KEY_ATTRS_SIZE + 1] = {
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
    OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
    OSSL_PARAM_END,
};

static const OSSL_PARAM *p11prov_rsa_import_types(int selection)
{
    P11PROV_debug("rsa import types");
    if (selection == OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        return p11prov_rsa_key_types;
    }
    return NULL;
}

static const OSSL_PARAM *p11prov_rsa_export_types(int selection)
{
    P11PROV_debug("rsa export types");
    if (selection == OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        return p11prov_rsa_key_types;
    }
    return NULL;
}

static const char *p11prov_rsa_query_operation_name(int operation_id)
{
    return P11PROV_NAME_RSA;
}

static int p11prov_rsa_secbits(int bits)
{
    /* common values from various NIST documents */
    switch (bits) {
    case 2048:
        return 112;
    case 3072:
        return 128;
    case 4096:
        return 152;
    case 6144:
        return 176;
    case 7680:
        return 192;
    case 8192:
        return 200;
    case 15360:
        return 256;
    }

    /* TODO: do better calculations,
     * see ossl_ifc_ffc_compute_security_bits() */

    /* NOLINTBEGIN(readability-braces-around-statements) */
    if (bits >= 15360) return 256;
    if (bits >= 8192) return 200;
    if (bits >= 7680) return 192;
    if (bits >= 6144) return 176;
    if (bits >= 4096) return 152;
    if (bits >= 3072) return 128;
    if (bits >= 2048) return 112;
    /* NOLINTEND(readability-braces-around-statements) */

    return 0;
}

static int p11prov_rsa_get_params(void *keydata, OSSL_PARAM params[])
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    CK_ATTRIBUTE *modulus;
    OSSL_PARAM *p;
    int ret;

    P11PROV_debug("rsa get params %p", keydata);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    modulus = p11prov_obj_get_attr(key, CKA_MODULUS);
    if (!modulus) {
        return RET_OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p) {
        /* TODO: may want to try to get CKA_MODULUS_BITS,
         * and fallback only if unavailable */
        ret = OSSL_PARAM_set_int(p, modulus->ulValueLen * 8);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p) {
        /* TODO: as above, plus use log() for intermediate values */
        int secbits = p11prov_rsa_secbits(modulus->ulValueLen * 8);
        ret = OSSL_PARAM_set_int(p, secbits);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p) {
        ret = OSSL_PARAM_set_int(p, modulus->ulValueLen);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_DEFAULT_DIGEST);
    if (p) {
        ret = OSSL_PARAM_set_utf8_string(p, DFLT_DIGEST);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_RSA_N);
    if (p) {
        if (p->data_type != OSSL_PARAM_UNSIGNED_INTEGER) {
            return RET_OSSL_ERR;
        }
        p->return_size = modulus->ulValueLen;
        if (p->data) {
            if (p->data_size < modulus->ulValueLen) {
                return RET_OSSL_ERR;
            }
            byteswap_buf(modulus->pValue, p->data, modulus->ulValueLen);
            p->data_size = modulus->ulValueLen;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_RSA_E);
    if (p) {
        CK_ATTRIBUTE *exp;

        if (p->data_type != OSSL_PARAM_UNSIGNED_INTEGER) {
            return RET_OSSL_ERR;
        }
        exp = p11prov_obj_get_attr(key, CKA_PUBLIC_EXPONENT);
        if (!exp) {
            return RET_OSSL_ERR;
        }
        p->return_size = exp->ulValueLen;
        if (p->data) {
            if (p->data_size < exp->ulValueLen) {
                return RET_OSSL_ERR;
            }
            byteswap_buf(exp->pValue, p->data, exp->ulValueLen);
            p->data_size = exp->ulValueLen;
        }
    }

    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_rsa_gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_DEFAULT_DIGEST, NULL, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
        /* PKCS#11 does not have restrictions associated to keys so
         * we can't support OSSL_PKEY_PARAM_MANDATORY_DIGEST yet */
        OSSL_PARAM_END,
    };
    return params;
}

const OSSL_DISPATCH p11prov_rsa_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(rsa, NEW, new),
    DISPATCH_KEYMGMT_ELEM(rsa, GEN_INIT, gen_init),
    DISPATCH_KEYMGMT_ELEM(rsa, GEN, gen),
    DISPATCH_KEYMGMT_ELEM(common, GEN_SET_PARAMS, gen_set_params),
    DISPATCH_KEYMGMT_ELEM(rsa, GEN_SETTABLE_PARAMS, gen_settable_params),
    DISPATCH_KEYMGMT_ELEM(common, GEN_CLEANUP, gen_cleanup),
    DISPATCH_KEYMGMT_ELEM(rsa, LOAD, load),
    DISPATCH_KEYMGMT_ELEM(rsa, FREE, free),
    DISPATCH_KEYMGMT_ELEM(rsa, HAS, has),
    DISPATCH_KEYMGMT_ELEM(rsa, MATCH, match),
    DISPATCH_KEYMGMT_ELEM(rsa, IMPORT, import),
    DISPATCH_KEYMGMT_ELEM(rsa, IMPORT_TYPES, import_types),
    DISPATCH_KEYMGMT_ELEM(rsa, EXPORT, export),
    DISPATCH_KEYMGMT_ELEM(rsa, EXPORT_TYPES, export_types),
    DISPATCH_KEYMGMT_ELEM(rsa, QUERY_OPERATION_NAME, query_operation_name),
    DISPATCH_KEYMGMT_ELEM(rsa, GET_PARAMS, get_params),
    DISPATCH_KEYMGMT_ELEM(rsa, GETTABLE_PARAMS, gettable_params),
    { 0, NULL },
};

DISPATCH_KEYMGMT_FN(rsapss, gen);
DISPATCH_KEYMGMT_FN(rsa, gen_settable_params);

static CK_RV set_default_rsapss_mechanisms(struct key_generator *ctx)
{
    size_t mechs_size = sizeof(CK_MECHANISM_TYPE) * P11PROV_N_RSAPSS_MECHS;
    ctx->data.rsa.allowed_types = OPENSSL_malloc(mechs_size);
    if (ctx->data.rsa.allowed_types == NULL) {
        P11PROV_raise(ctx->provctx, CKR_HOST_MEMORY, "Allocating data");
        return CKR_HOST_MEMORY;
    }
    memcpy(ctx->data.rsa.allowed_types, p11prov_rsapss_mechs, mechs_size);
    ctx->data.rsa.allowed_types_size = mechs_size;

    return CKR_OK;
}

static void *p11prov_rsapss_gen(void *genctx, OSSL_CALLBACK *cb_fn,
                                void *cb_arg)
{
    struct key_generator *ctx = (struct key_generator *)genctx;
    CK_BBOOL token_supports_allowed_mechs = CK_TRUE;
    bool set_quirk = false;
    void *key = NULL;
    CK_RV ret;

    /* check if we can add CKA_ALLOWED_MECHANISMS at all */
    ret = p11prov_token_sup_attr(ctx->provctx, p11prov_obj_get_slotid(key),
                                 GET_ATTR, CKA_ALLOWED_MECHANISMS,
                                 &token_supports_allowed_mechs);
    if (ret != CKR_OK) {
        P11PROV_raise(ctx->provctx, ret,
                      "Failed to probe CKA_ALLOWED_MECHANISMS quirk");
        goto done;
    }

    if (token_supports_allowed_mechs) {
        /* We always want to restrict PSS keys to just the PSS mechanisms.
         * If a specific restriction is not already set then set defaults */
        if (!ctx->data.rsa.allowed_types) {
            ret = set_default_rsapss_mechanisms(ctx);
            if (ret != CKR_OK) {
                P11PROV_raise(ctx->provctx, ret,
                              "Failed to set default pss params");
                goto done;
            }
        }

        ret = p11prov_rsa_gen_internal(genctx, cb_fn, cb_arg, &key, true);
        switch (ret) {
        case CKR_OK:
            break;
        case CKR_ATTRIBUTE_TYPE_INVALID:
            /* Failed: This may be because the token does not support
             * CKA_ALLOWED_MECHANISMS, so we retry again later without it. */
            P11PROV_debug("Failed to Generate PSS key with restrictions");

            token_supports_allowed_mechs = CK_FALSE;
            /* if the quirk has never been set we'll get back what we
             * defaulted to, if that is the case then set the quirk.
             * Otherwise the quirk was successfully probed earlier
             * and we'll ignore setting anything as this may also be
             * a fluke or a key specific failure */
            ret = p11prov_token_sup_attr(
                ctx->provctx, p11prov_obj_get_slotid(key), GET_ATTR,
                CKA_ALLOWED_MECHANISMS, &token_supports_allowed_mechs);
            if (ret != CKR_OK) {
                P11PROV_raise(ctx->provctx, ret, "Failed to probe quirk");
            } else if (token_supports_allowed_mechs == CK_FALSE) {
                /* The previous check didn't hit a stored quirk, so
                 * signal to set one later based on the outcome of the
                 * next attempt. */
                set_quirk = true;
            }
            break;
        default:
            /* In theory we should consider this error fatal, but given
             * NSS sotoken returns CKR_GENERAL_ERROR just because it does
             * not understand one attribute in the template we better
             * retry anyway, as other tokens may return other errors too.
             * The only penalty is that we won't set the quirk and keep
             * retrying because we can't be sure the attribute is not
             * valid in general ... */
            break;
        }
    }

    if (!key) {
        ret = p11prov_rsa_gen_internal(genctx, cb_fn, cb_arg, &key, false);
        if (ret != CKR_OK) {
            goto done;
        }

        if (set_quirk) {
            token_supports_allowed_mechs = CK_FALSE;
            (void)p11prov_token_sup_attr(
                ctx->provctx, p11prov_obj_get_slotid(key), SET_ATTR,
                CKA_ALLOWED_MECHANISMS, &token_supports_allowed_mechs);
        }
    }

    ret = CKR_OK;

done:
    if (ret != CKR_OK) {
        P11PROV_raise(ctx->provctx, ret, "Failed to generate RSA-PSS key");
        return NULL;
    }
    return key;
}

static int p11prov_rsapss_gen_set_params(void *genctx,
                                         const OSSL_PARAM params[])
{
    struct key_generator *ctx = (struct key_generator *)genctx;
    const OSSL_PARAM *p;
    int ret;

    if (!ctx) {
        return RET_OSSL_ERR;
    }

    if (params == NULL) {
        return RET_OSSL_OK;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_DIGEST);
    if (p) {
        CK_MECHANISM_TYPE digest_mech = CK_UNAVAILABLE_INFORMATION;
        CK_MECHANISM_TYPE allowed_mech = CK_UNAVAILABLE_INFORMATION;
        const char *digest = NULL;
        CK_RV rv;

        ret = OSSL_PARAM_get_utf8_string_ptr(p, &digest);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
        rv = p11prov_digest_get_by_name(digest, &digest_mech);
        if (rv != CKR_OK) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DIGEST);
            return RET_OSSL_ERR;
        }
        allowed_mech = p11prov_digest_to_rsapss_mech(digest_mech);
        P11PROV_debug("Restrict RSAPSS DIGEST to %s (mech: %lu)", digest,
                      allowed_mech);
        if (allowed_mech == CK_UNAVAILABLE_INFORMATION) {
            ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_DIGEST);
            return RET_OSSL_ERR;
        }
        /* overwrites any previous setting */
        ctx->data.rsa.allowed_types_size = sizeof(CK_MECHANISM_TYPE);
        ctx->data.rsa.allowed_types = OPENSSL_realloc(
            ctx->data.rsa.allowed_types, ctx->data.rsa.allowed_types_size);

        if (!ctx->data.rsa.allowed_types) {
            ctx->data.rsa.allowed_types_size = 0;
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
            return RET_OSSL_ERR;
        }
        ctx->data.rsa.allowed_types[0] = allowed_mech;
    }

    return p11prov_common_gen_set_params(genctx, params);
}

static const OSSL_PARAM *p11prov_rsapss_gen_settable_params(void *genctx,
                                                            void *provctx)
{
    static OSSL_PARAM p11prov_rsapss_params[] = {
        OSSL_PARAM_utf8_string(P11PROV_PARAM_URI, NULL, 0),
        OSSL_PARAM_size_t(OSSL_PKEY_PARAM_RSA_BITS, NULL),
        OSSL_PARAM_size_t(OSSL_PKEY_PARAM_RSA_PRIMES, NULL),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_RSA_DIGEST, NULL, 0),
        /* unsupportable yet:
         * OSSL_PKEY_PARAM_RSA_DIGEST_PROPS
         * OSSL_PKEY_PARAM_RSA_MASKGENFUNC
         * OSSL_PKEY_PARAM_RSA_MGF1_DIGEST
         * OSSL_PKEY_PARAM_RSA_PSS_SALTLEN */
        OSSL_PARAM_END,
    };
    return p11prov_rsapss_params;
}

const OSSL_DISPATCH p11prov_rsapss_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(rsa, NEW, new),
    DISPATCH_KEYMGMT_ELEM(rsa, GEN_INIT, gen_init),
    DISPATCH_KEYMGMT_ELEM(rsapss, GEN, gen),
    DISPATCH_KEYMGMT_ELEM(rsapss, GEN_SET_PARAMS, gen_set_params),
    DISPATCH_KEYMGMT_ELEM(rsapss, GEN_SETTABLE_PARAMS, gen_settable_params),
    DISPATCH_KEYMGMT_ELEM(common, GEN_CLEANUP, gen_cleanup),
    DISPATCH_KEYMGMT_ELEM(rsa, LOAD, load),
    DISPATCH_KEYMGMT_ELEM(rsa, FREE, free),
    DISPATCH_KEYMGMT_ELEM(rsa, HAS, has),
    DISPATCH_KEYMGMT_ELEM(rsa, MATCH, match),
    DISPATCH_KEYMGMT_ELEM(rsa, IMPORT, import),
    DISPATCH_KEYMGMT_ELEM(rsa, IMPORT_TYPES, import_types),
    DISPATCH_KEYMGMT_ELEM(rsa, EXPORT, export),
    DISPATCH_KEYMGMT_ELEM(rsa, EXPORT_TYPES, export_types),
    DISPATCH_KEYMGMT_ELEM(rsa, QUERY_OPERATION_NAME, query_operation_name),
    DISPATCH_KEYMGMT_ELEM(rsa, GET_PARAMS, get_params),
    DISPATCH_KEYMGMT_ELEM(rsa, GETTABLE_PARAMS, gettable_params),
    { 0, NULL },
};

DISPATCH_KEYMGMT_FN(ec, new);
DISPATCH_KEYMGMT_FN(ec, gen_init);
DISPATCH_KEYMGMT_FN(ec, gen);
DISPATCH_KEYMGMT_FN(ec, gen_set_params);
DISPATCH_KEYMGMT_FN(ec, gen_settable_params);
DISPATCH_KEYMGMT_FN(ec, load);
DISPATCH_KEYMGMT_FN(ec, free);
DISPATCH_KEYMGMT_FN(ec, has);
DISPATCH_KEYMGMT_FN(ec, match);
DISPATCH_KEYMGMT_FN(ec, import);
DISPATCH_KEYMGMT_FN(ec, import_types);
DISPATCH_KEYMGMT_FN(ec, export);
DISPATCH_KEYMGMT_FN(ec, export_types);
DISPATCH_KEYMGMT_FN(ec, query_operation_name);
DISPATCH_KEYMGMT_FN(ec, get_params);
DISPATCH_KEYMGMT_FN(ec, gettable_params);
DISPATCH_KEYMGMT_FN(ec, set_params);
DISPATCH_KEYMGMT_FN(ec, settable_params);

static void *p11prov_ec_new(void *provctx)
{
    P11PROV_CTX *ctx = (P11PROV_CTX *)provctx;
    CK_RV ret;

    P11PROV_debug("ec new");

    ret = p11prov_ctx_status(ctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    return p11prov_obj_new(provctx, CK_UNAVAILABLE_INFORMATION,
                           CK_P11PROV_IMPORTED_HANDLE,
                           CK_UNAVAILABLE_INFORMATION);
}

static void *p11prov_ec_gen_init(void *provctx, int selection,
                                 const OSSL_PARAM params[])
{
    struct key_generator *ctx = NULL;
    int ret;

    P11PROV_debug("ec gen_init %p", provctx);

    ret = p11prov_ctx_status(provctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    /* we need to allow to initialize a generation of just domain parameters,
     * as this is used by OpenSSL for ECDH, to set the expected parameters
     * first and then import the received public peer key */
    if ((selection & OSSL_KEYMGMT_SELECT_ALL) == 0) {
        P11PROV_raise(provctx, CKR_ARGUMENTS_BAD, "Unsupported selection");
        return NULL;
    }

    ctx = OPENSSL_zalloc(sizeof(struct key_generator));
    if (ctx == NULL) {
        P11PROV_raise(provctx, CKR_HOST_MEMORY, "Failed to get key_generator");
        return NULL;
    }
    ctx->provctx = (P11PROV_CTX *)provctx;
    ctx->type = CKK_EC;

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0) {
        ctx->mechanism.mechanism = CKM_EC_KEY_PAIR_GEN;
    } else {
        ctx->mechanism.mechanism = CK_UNAVAILABLE_INFORMATION;
    }

    /* set defaults */
    ctx->data.ec.ec_params = prime256v1_param;
    ctx->data.ec.ec_params_size = sizeof(prime256v1_param);

    /* the EC wrapper, not the common handler: a caller may pass
     * pkcs11_ec_extra_bits at gen_init time rather than in a later
     * EVP_PKEY_CTX_set_params() call, and both must work */
    ret = p11prov_ec_gen_set_params(ctx, params);
    if (ret != RET_OSSL_OK) {
        p11prov_common_gen_cleanup(ctx);
        ctx = NULL;
    }
    return ctx;
}

/* Q-6 / plan item X1. OpenSSL has no standard parameter for choosing an EC
 * key-generation METHOD, so the choice between FIPS 186-5 A.2.2 ("extra
 * random bits") and the default is carried by a provider-specific
 * parameter. Everything else is delegated to the common handler. */
static int p11prov_ec_gen_set_params(void *genctx, const OSSL_PARAM params[])
{
    struct key_generator *ctx = (struct key_generator *)genctx;
    const OSSL_PARAM *p;

    if (!ctx) {
        return RET_OSSL_ERR;
    }
    if (params == NULL) {
        return RET_OSSL_OK;
    }

    p = OSSL_PARAM_locate_const(params, P11PROV_PARAM_EC_EXTRA_BITS);
    if (p) {
        int extra_bits = 0;

        if (OSSL_PARAM_get_int(p, &extra_bits) != RET_OSSL_OK) {
            ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_TO_SET_PARAMETER);
            return RET_OSSL_ERR;
        }
        /* Only ever moves BETWEEN the two keypair-generation mechanisms.
         * A paramgen-only selection leaves the mechanism at
         * CK_UNAVAILABLE_INFORMATION (see gen_init), and must keep it
         * there — p11prov_ec_gen() reads exactly that value to decide it
         * is producing a mock public key rather than calling the token. */
        if (ctx->mechanism.mechanism != CK_UNAVAILABLE_INFORMATION) {
            ctx->mechanism.mechanism = extra_bits
                                           ? CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS
                                           : CKM_EC_KEY_PAIR_GEN;
            P11PROV_debug("EC keygen mechanism set to %lu (extra_bits=%d)",
                          ctx->mechanism.mechanism, extra_bits);
        }
    }

    return p11prov_common_gen_set_params(genctx, params);
}

static void *p11prov_ec_gen(void *genctx, OSSL_CALLBACK *cb_fn, void *cb_arg)
{
    struct key_generator *ctx = (struct key_generator *)genctx;
    void *key;
    CK_RV ret;

    if (ctx->mechanism.mechanism == CK_UNAVAILABLE_INFORMATION) {
        /* OpenSSL asked for a paramgen, basically it wants an
         * empty key of a specific group that it will be filling
         * up with public params later */
        CK_ATTRIBUTE ec_params = {
            .type = CKA_EC_PARAMS,
            .pValue = (CK_VOID_PTR)ctx->data.ec.ec_params,
            .ulValueLen = (CK_ULONG)ctx->data.ec.ec_params_size,
        };

        return mock_pub_ec_key(ctx->provctx, ctx->type, &ec_params);
    }

    /* always leave space for CKA_ID and CKA_LABEL */
#define EC_PUBKEY_TMPL_SIZE 6
    CK_ATTRIBUTE pubkey_template[EC_PUBKEY_TMPL_SIZE + COMMON_TMPL_SIZE] = {
        { CKA_TOKEN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_DERIVE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_VERIFY, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_WRAP, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_EC_PARAMS, (CK_BYTE *)ctx->data.ec.ec_params,
          ctx->data.ec.ec_params_size },
        /* remediation R4: the C++ engine's generateED() (shared by
         * CKM_EC_EDWARDS_KEY_PAIR_GEN and CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
         * confirmed by reading SoftHSM_keygen.cpp directly — the mechanism
         * itself is never passed into that function) determines the
         * resulting object's CKK_* type SOLELY from an explicit
         * CKA_KEY_TYPE on the public-key template, defaulting to
         * CKK_EC_EDWARDS when absent. EC/Edwards never needed this
         * (the default already matches them); Montgomery does, or the
         * engine silently creates an Edwards-typed key instead — found
         * live, not assumed: genpkey succeeded, but the resulting object
         * read back as CKK_EC_EDWARDS (0x40), not CKK_EC_MONTGOMERY. */
        { CKA_KEY_TYPE, DISCARD_CONST(&ctx->type), sizeof(CK_KEY_TYPE) },
    };
#define EC_PRIVKEY_TMPL_SIZE 6
    CK_ATTRIBUTE privkey_template[EC_PRIVKEY_TMPL_SIZE + COMMON_TMPL_SIZE] = {
        { CKA_TOKEN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_DERIVE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_PRIVATE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_SENSITIVE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_SIGN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_UNWRAP, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        /* TODO?
         * CKA_SUBJECT
         * CKA_COPYABLE = true ?
         */
    };
    /* EC/Edwards keep the pre-existing 5-attribute template (unchanged, to
     * carry zero risk to their already-working paths); Montgomery adds the
     * CKA_KEY_TYPE slot above. */
    int pubtsize = (ctx->type == CKK_EC_MONTGOMERY) ? EC_PUBKEY_TMPL_SIZE
                                                    : EC_PUBKEY_TMPL_SIZE - 1;
    int privtsize = EC_PRIVKEY_TMPL_SIZE;

    P11PROV_debug("ec gen %p %p %p", ctx, cb_fn, cb_arg);

    ret = p11prov_common_gen(ctx, pubkey_template, privkey_template, pubtsize,
                             privtsize, cb_fn, cb_arg, &key);
    if (ret != CKR_OK) {
        P11PROV_raise(ctx->provctx, ret, "EC Key generation failed");
        return NULL;
    }
    return key;
}

static const OSSL_PARAM *p11prov_ec_gen_settable_params(void *genctx,
                                                        void *provctx)
{
    static OSSL_PARAM p11prov_ec_params[] = {
        OSSL_PARAM_utf8_string(P11PROV_PARAM_URI, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_int(P11PROV_PARAM_EC_EXTRA_BITS, NULL),
        OSSL_PARAM_END,
    };
    return p11prov_ec_params;
}

static void p11prov_ec_free(void *key)
{
    P11PROV_debug("ec free %p", key);
    p11prov_obj_free((P11PROV_OBJ *)key);
}

static void *p11prov_ec_load(const void *reference, size_t reference_sz)
{
    P11PROV_debug("ec load %p, %ld", reference, reference_sz);
    return p11prov_obj_from_typed_reference(reference, reference_sz, CKK_EC);
}

static int p11prov_ec_has(const void *keydata, int selection)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;

    P11PROV_debug("ec has %p %d", key, selection);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        if (p11prov_obj_get_class(key) != CKO_PRIVATE_KEY) {
            return RET_OSSL_ERR;
        }
    }

    /* We always return OK when asked for a PUBLIC KEY, even if we only have a
     * private key, as we can try to fetch the associated public key as needed
     * if asked for an export (main reason to do this), or other operations */

    return RET_OSSL_OK;
}

static int p11prov_ec_match(const void *keydata1, const void *keydata2,
                            int selection)
{
    P11PROV_debug("ec match %p %p %d", keydata1, keydata2, selection);

    return p11prov_common_match(keydata1, keydata2, CKK_EC, selection);
}

static int p11prov_ec_import_genr(CK_KEY_TYPE key_type, void *keydata,
                                  int selection, const OSSL_PARAM params[])
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    CK_OBJECT_CLASS class = CK_UNAVAILABLE_INFORMATION;
    CK_RV rv;

    P11PROV_debug("ec import %p", key);

    if (!key) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        class = CKO_PRIVATE_KEY;
    } else if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        class = CKO_PUBLIC_KEY;
    } else if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) {
        class = CKO_DOMAIN_PARAMETERS;
    }

    /* NOTE: the following is needed because of bug:
     * https://github.com/openssl/openssl/issues/21596
     * it can be removed once we can depend on a recent enough version
     * after it is fixed */
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        const OSSL_PARAM *p;
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
        if (!p) {
            /* not really a private key */
            class = CKO_PUBLIC_KEY;
        }
    }

    if (class == CKO_DOMAIN_PARAMETERS && key_type != CKK_EC) {
        P11PROV_debug("ec import of key %p domain parameters is not for EC",
                      key);
        /* There are no Domain parameters associated with an
         * ECX or RSA key in OpenSSL, so there is nothing really
         * we can import */
        return RET_OSSL_ERR;
    }

    rv = p11prov_obj_import_key(key, key_type, class, 0, params);
    if (rv != CKR_OK) {
        return RET_OSSL_ERR;
    }
    return RET_OSSL_OK;
}

static int p11prov_ec_import(void *keydata, int selection,
                             const OSSL_PARAM params[])
{
    return p11prov_ec_import_genr(CKK_EC, keydata, selection, params);
}

static int p11prov_ec_export(void *keydata, int selection, OSSL_CALLBACK *cb_fn,
                             void *cb_arg)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    P11PROV_CTX *ctx = p11prov_obj_get_prov_ctx(key);
    bool params_only = true;

    P11PROV_debug("ec export %p", keydata);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        /* can't export private keys */
        return RET_OSSL_ERR;
    }

    if (p11prov_ctx_allow_export(ctx) & DISALLOW_EXPORT_PUBLIC) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        params_only = false;
    }

    return p11prov_obj_export_public_key(key, CKK_EC, true, params_only, cb_fn,
                                         cb_arg);
}

static const OSSL_PARAM p11prov_ec_key_types[] = {
    OSSL_PARAM_END,
};

static const OSSL_PARAM *p11prov_ec_import_types(int selection)
{
    P11PROV_debug("ec import types");
    if (selection == OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        return p11prov_ec_key_types;
    }
    return NULL;
}

static const OSSL_PARAM *p11prov_ec_export_types(int selection)
{
    P11PROV_debug("ec export types");
    if (selection == OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        return p11prov_ec_key_types;
    }
    return NULL;
}

static const char *p11prov_ec_query_operation_name(int operation_id)
{
    switch (operation_id) {
    case OSSL_OP_SIGNATURE:
        return P11PROV_NAME_ECDSA;
    case OSSL_OP_KEYEXCH:
        return P11PROV_NAME_ECDH;
    }
    return NULL;
}

#define CURVE_521_BITS 521
#define MAX_CURVE_BITS CURVE_521_BITS
#define MAX_CURVE_SIZE ((MAX_CURVE_BITS + 7) / 8)

static int p11prov_ec_secbits(int bits)
{
    /* common values from various NIST documents */
    if (bits < 224) {
        return 0;
    }
    if (bits < 256) {
        return 112;
    }
    if (bits < 384) {
        return 128;
    }
    if (bits < 512) {
        return 192;
    }
    return 256;
}

static int p11prov_ec_get_params(void *keydata, OSSL_PARAM params[])
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    OSSL_PARAM *p;
    CK_ULONG group_size;
    int ret;

    P11PROV_debug("ec get params %p", keydata);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    group_size = p11prov_obj_get_key_bit_size(key);
    if (group_size == CK_UNAVAILABLE_INFORMATION) {
        return RET_OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p) {
        ret = OSSL_PARAM_set_int(p, group_size);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p) {
        /* TODO: as above, plus use log() for intermediate values */
        int secbits = p11prov_ec_secbits(group_size);
        ret = OSSL_PARAM_set_int(p, secbits);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p) {
        /* add room for ECDSA Signature DER overhead */
        CK_ULONG size = p11prov_obj_get_key_size(key);
        if (size > MAX_CURVE_SIZE) {
            /* coverity started looking for silly integer overflows */
            return RET_OSSL_ERR;
        }
        ret = OSSL_PARAM_set_int(p, 3 + (size + 4) * 2);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_GROUP_NAME);
    if (p) {
        const char *curve_name = p11prov_obj_get_ec_group_name(key);
        if (curve_name == NULL) {
            return RET_OSSL_ERR;
        }
        ret = OSSL_PARAM_set_utf8_string(p, curve_name);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_DEFAULT_DIGEST);
    if (p) {
        ret = OSSL_PARAM_set_utf8_string(p, DFLT_DIGEST);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_EC_PUB_X);
    if (p) {
        CK_ATTRIBUTE *pub_x;

        if (p->data_type != OSSL_PARAM_UNSIGNED_INTEGER) {
            return RET_OSSL_ERR;
        }
        ret = p11prov_obj_get_ec_public_x_y(key, &pub_x, NULL);
        if (ret != RET_OSSL_OK) {
            return ret;
        }

        p->return_size = pub_x->ulValueLen;
        if (p->data) {
            if (p->data_size < pub_x->ulValueLen) {
                return RET_OSSL_ERR;
            }
            memcpy(p->data, pub_x->pValue, pub_x->ulValueLen);
            p->data_size = pub_x->ulValueLen;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_EC_PUB_Y);
    if (p) {
        CK_ATTRIBUTE *pub_y;

        if (p->data_type != OSSL_PARAM_UNSIGNED_INTEGER) {
            return RET_OSSL_ERR;
        }
        ret = p11prov_obj_get_ec_public_x_y(key, NULL, &pub_y);
        if (ret != RET_OSSL_OK) {
            return ret;
        }

        p->return_size = pub_y->ulValueLen;
        if (p->data) {
            if (p->data_size < pub_y->ulValueLen) {
                return RET_OSSL_ERR;
            }
            memcpy(p->data, pub_y->pValue, pub_y->ulValueLen);
            p->data_size = pub_y->ulValueLen;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (p) {
        CK_ATTRIBUTE *pub_key;

        if (p->data_type != OSSL_PARAM_OCTET_STRING) {
            return RET_OSSL_ERR;
        }

        pub_key = p11prov_obj_get_ec_public_raw(key);
        if (!pub_key) {
            return RET_OSSL_ERR;
        }

        p->return_size = pub_key->ulValueLen;
        if (p->data) {
            if (p->data_size < pub_key->ulValueLen) {
                return RET_OSSL_ERR;
            }
            memcpy(p->data, pub_key->pValue, pub_key->ulValueLen);
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT);
    if (p) {
        bool compressed = p11prov_obj_get_ec_compressed(key);
        if (compressed) {
            ret = OSSL_PARAM_set_utf8_string(p, "compressed");
        } else {
            ret = OSSL_PARAM_set_utf8_string(p, "uncompressed");
        }
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }

    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_ec_gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_DEFAULT_DIGEST, NULL, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_PUB_X, NULL, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_PUB_Y, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, NULL,
                               0),
        /*
         * OSSL_PKEY_PARAM_EC_DECODED_FROM_EXPLICIT_PARAM
         * OSSL_PKEY_PARAM_EC_ENCODING
         * OSSL_PKEY_PARAM_EC_FIELD_TYPE
         * OSSL_PKEY_PARAM_EC_P
         * OSSL_PKEY_PARAM_EC_A
         * OSSL_PKEY_PARAM_EC_B
         * OSSL_PKEY_PARAM_EC_GENERATOR
         * OSSL_PKEY_PARAM_EC_ORDER
         * OSSL_PKEY_PARAM_EC_COFACTOR
         * OSSL_PKEY_PARAM_EC_SEED
         * OSSL_PKEY_PARAM_PUB_KEY
         * OSSL_PKEY_PARAM_PRIV_KEY
         * OSSL_PKEY_PARAM_USE_COFACTOR_ECDH
         * OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC
         */
        OSSL_PARAM_END,
    };
    return params;
}

static int p11prov_ec_set_params(void *keydata, const OSSL_PARAM params[])
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    const OSSL_PARAM *p;

    P11PROV_debug("ec set params %p", keydata);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (p) {
        if (p->data_type != OSSL_PARAM_OCTET_STRING) {
            return RET_OSSL_ERR;
        }
        if (p11prov_obj_set_ec_encoded_public_key(key, p->data, p->data_size)
            != CKR_OK) {
            return RET_OSSL_ERR;
        }
    }

    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_ec_settable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
        OSSL_PARAM_END,
    };
    return params;
}

const OSSL_DISPATCH p11prov_ec_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(ec, NEW, new),
    DISPATCH_KEYMGMT_ELEM(ec, GEN_INIT, gen_init),
    DISPATCH_KEYMGMT_ELEM(ec, GEN, gen),
    DISPATCH_KEYMGMT_ELEM(common, GEN_CLEANUP, gen_cleanup),
    DISPATCH_KEYMGMT_ELEM(ec, GEN_SET_PARAMS, gen_set_params),
    DISPATCH_KEYMGMT_ELEM(ec, GEN_SETTABLE_PARAMS, gen_settable_params),
    DISPATCH_KEYMGMT_ELEM(ec, LOAD, load),
    DISPATCH_KEYMGMT_ELEM(ec, FREE, free),
    DISPATCH_KEYMGMT_ELEM(ec, HAS, has),
    DISPATCH_KEYMGMT_ELEM(ec, MATCH, match),
    DISPATCH_KEYMGMT_ELEM(ec, IMPORT, import),
    DISPATCH_KEYMGMT_ELEM(ec, IMPORT_TYPES, import_types),
    DISPATCH_KEYMGMT_ELEM(ec, EXPORT, export),
    DISPATCH_KEYMGMT_ELEM(ec, EXPORT_TYPES, export_types),
    DISPATCH_KEYMGMT_ELEM(ec, QUERY_OPERATION_NAME, query_operation_name),
    DISPATCH_KEYMGMT_ELEM(ec, GET_PARAMS, get_params),
    DISPATCH_KEYMGMT_ELEM(ec, GETTABLE_PARAMS, gettable_params),
    DISPATCH_KEYMGMT_ELEM(ec, SET_PARAMS, set_params),
    DISPATCH_KEYMGMT_ELEM(ec, SETTABLE_PARAMS, settable_params),
    { 0, NULL },
};

DISPATCH_KEYMGMT_FN(ed25519, gen_init);
DISPATCH_KEYMGMT_FN(ed448, gen_init);
DISPATCH_KEYMGMT_FN(ed, gen_settable_params);
DISPATCH_KEYMGMT_FN(ed, load);
DISPATCH_KEYMGMT_FN(ed, match);
DISPATCH_KEYMGMT_FN(ed, import_types);
DISPATCH_KEYMGMT_FN(ed, export);
DISPATCH_KEYMGMT_FN(ed, export_types);
DISPATCH_KEYMGMT_FN(ed, get_params);
DISPATCH_KEYMGMT_FN(ed, gettable_params);
DISPATCH_KEYMGMT_FN(ed, set_params);
DISPATCH_KEYMGMT_FN(ed, settable_params);

static void *p11prov_ed25519_gen_init(void *provctx, int selection,
                                      const OSSL_PARAM params[])
{
    struct key_generator *ctx = NULL;
    const OSSL_PARAM curve[] = { OSSL_PARAM_utf8_string("p11prov_edname",
                                                        (void *)ED25519,
                                                        sizeof(ED25519)),
                                 OSSL_PARAM_END };
    int ret;

    P11PROV_debug("ed25519 gen_init %p", provctx);

    ret = p11prov_ctx_status(provctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    /* we need to allow to initialize a generation of just domain parameters,
     * as this is used by OpenSSL for ECDH, to set the expected parameters
     * first and then import the received public peer key */
    if ((selection & OSSL_KEYMGMT_SELECT_ALL) == 0) {
        P11PROV_raise(provctx, CKR_ARGUMENTS_BAD, "Unsupported selection");
        return NULL;
    }

    ctx = OPENSSL_zalloc(sizeof(struct key_generator));
    if (ctx == NULL) {
        P11PROV_raise(provctx, CKR_HOST_MEMORY, "Failed to get key_generator");
        return NULL;
    }
    ctx->provctx = (P11PROV_CTX *)provctx;
    ctx->type = CKK_EC_EDWARDS;

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0) {
        ctx->mechanism.mechanism = CKM_EC_EDWARDS_KEY_PAIR_GEN;
    }

    /* set defaults */
    ret = p11prov_common_gen_set_params(ctx, curve);
    if (ret != RET_OSSL_OK) {
        p11prov_common_gen_cleanup(ctx);
        return NULL;
    }

    ret = p11prov_common_gen_set_params(ctx, params);
    if (ret != RET_OSSL_OK) {
        p11prov_common_gen_cleanup(ctx);
        return NULL;
    }
    return ctx;
}

static void *p11prov_ed448_gen_init(void *provctx, int selection,
                                    const OSSL_PARAM params[])
{
    struct key_generator *ctx = NULL;
    const OSSL_PARAM curve[] = {
        OSSL_PARAM_utf8_string("p11prov_edname", (void *)ED448, sizeof(ED448)),
        OSSL_PARAM_END
    };
    int ret;

    P11PROV_debug("ed448 gen_init %p", provctx);

    ret = p11prov_ctx_status(provctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    /* we need to allow to initialize a generation of just domain parameters,
     * as this is used by OpenSSL for ECDH, to set the expected parameters
     * first and then import the received public peer key */
    if ((selection & OSSL_KEYMGMT_SELECT_ALL) == 0) {
        P11PROV_raise(provctx, CKR_ARGUMENTS_BAD, "Unsupported selection");
        return NULL;
    }

    ctx = OPENSSL_zalloc(sizeof(struct key_generator));
    if (ctx == NULL) {
        P11PROV_raise(provctx, CKR_HOST_MEMORY, "Failed to get key_generator");
        return NULL;
    }
    ctx->provctx = (P11PROV_CTX *)provctx;
    ctx->type = CKK_EC_EDWARDS;

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0) {
        ctx->mechanism.mechanism = CKM_EC_EDWARDS_KEY_PAIR_GEN;
    }

    /* set defaults */
    ret = p11prov_common_gen_set_params(ctx, curve);
    if (ret != RET_OSSL_OK) {
        p11prov_common_gen_cleanup(ctx);
        return NULL;
    }

    ret = p11prov_common_gen_set_params(ctx, params);
    if (ret != RET_OSSL_OK) {
        p11prov_common_gen_cleanup(ctx);
        return NULL;
    }
    return ctx;
}

static const OSSL_PARAM *p11prov_ed_gen_settable_params(void *genctx,
                                                        void *provctx)
{
    static OSSL_PARAM p11prov_ed_params[] = {
        OSSL_PARAM_utf8_string(P11PROV_PARAM_URI, NULL, 0),
        OSSL_PARAM_END,
    };
    return p11prov_ed_params;
}

static void *p11prov_ed_load(const void *reference, size_t reference_sz)
{
    P11PROV_debug("ed load %p, %ld", reference, reference_sz);
    return p11prov_obj_from_typed_reference(reference, reference_sz,
                                            CKK_EC_EDWARDS);
}

static int p11prov_ed_match(const void *keydata1, const void *keydata2,
                            int selection)
{
    P11PROV_debug("ed match %p %p %d", keydata1, keydata2, selection);

    return p11prov_common_match(keydata1, keydata2, CKK_EC_EDWARDS, selection);
}

static int p11prov_ed_export(void *keydata, int selection, OSSL_CALLBACK *cb_fn,
                             void *cb_arg)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    P11PROV_CTX *ctx = p11prov_obj_get_prov_ctx(key);
    bool params_only = true;

    P11PROV_debug("ed export %p", keydata);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        /* can't export private keys */
        return RET_OSSL_ERR;
    }

    if (p11prov_ctx_allow_export(ctx) & DISALLOW_EXPORT_PUBLIC) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        params_only = false;
    }

    return p11prov_obj_export_public_key(key, CKK_EC_EDWARDS, true, params_only,
                                         cb_fn, cb_arg);
}

static int p11prov_ed_import(void *keydata, int selection,
                             const OSSL_PARAM params[])
{
    return p11prov_ec_import_genr(CKK_EC_EDWARDS, keydata, selection, params);
}

static const OSSL_PARAM *p11prov_ed_import_types(int selection)
{
    static const OSSL_PARAM p11prov_ed_imp_key_types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END,
    };
    P11PROV_debug("ed import types");
    if (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) {
        return p11prov_ed_imp_key_types;
    }
    return NULL;
}

static const OSSL_PARAM *p11prov_ed_export_types(int selection)
{
    static const OSSL_PARAM p11prov_ed_exp_key_types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END,
    };
    P11PROV_debug("ed export types");
    if (selection == OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        return p11prov_ed_exp_key_types;
    }
    return NULL;
}

static const char *p11prov_ed25519_query_operation_name(int operation_id)
{
    if (operation_id == OSSL_OP_SIGNATURE) {
        return P11PROV_NAME_ED25519;
    }
    return NULL;
}

static const char *p11prov_ed448_query_operation_name(int operation_id)
{
    if (operation_id == OSSL_OP_SIGNATURE) {
        return P11PROV_NAME_ED448;
    }
    return NULL;
}

static int p11prov_ed_get_params(void *keydata, OSSL_PARAM params[])
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    OSSL_PARAM *p;
    CK_ULONG group_size;
    int ret;

    P11PROV_debug("ed get params %p", keydata);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    group_size = p11prov_obj_get_key_bit_size(key);
    if (group_size == CK_UNAVAILABLE_INFORMATION) {
        return RET_OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p) {
        ret = OSSL_PARAM_set_int(p, group_size);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p) {
        int secbits;
        if (group_size == ED448_BIT_SIZE) {
            secbits = ED448_SEC_BITS;
        } else if (group_size == ED25519_BIT_SIZE) {
            secbits = ED25519_SEC_BITS;
        } else {
            return RET_OSSL_ERR;
        }
        ret = OSSL_PARAM_set_int(p, secbits);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p) {
        int sigsize;
        if (group_size == ED448_BIT_SIZE) {
            sigsize = ED448_SIG_SIZE;
        } else if (group_size == ED25519_BIT_SIZE) {
            sigsize = ED25519_SIG_SIZE;
        } else {
            return RET_OSSL_ERR;
        }
        ret = OSSL_PARAM_set_int(p, sigsize);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST);
    if (p) {
        ret = OSSL_PARAM_set_utf8_string(p, "");
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY);
    if (p) {
        CK_ATTRIBUTE *pub;

        if (p->data_type != OSSL_PARAM_OCTET_STRING) {
            return RET_OSSL_ERR;
        }
        ret = p11prov_obj_get_ed_pub_key(key, &pub);
        if (ret != RET_OSSL_OK) {
            return ret;
        }

        p->return_size = pub->ulValueLen;
        if (p->data) {
            if (p->data_size < pub->ulValueLen) {
                return RET_OSSL_ERR;
            }
            memcpy(p->data, pub->pValue, pub->ulValueLen);
            p->data_size = pub->ulValueLen;
        }
    }

    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_ed_gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
        OSSL_PARAM_END,
    };
    return params;
}

static int p11prov_ed_set_params(void *keydata, const OSSL_PARAM params[])
{
    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_ed_settable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_END,
    };
    return params;
}

const OSSL_DISPATCH p11prov_ed25519_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(ec, NEW, new),
    DISPATCH_KEYMGMT_ELEM(ed25519, GEN_INIT, gen_init),
    DISPATCH_KEYMGMT_ELEM(ec, GEN, gen),
    DISPATCH_KEYMGMT_ELEM(common, GEN_CLEANUP, gen_cleanup),
    DISPATCH_KEYMGMT_ELEM(common, GEN_SET_PARAMS, gen_set_params),
    DISPATCH_KEYMGMT_ELEM(ed, GEN_SETTABLE_PARAMS, gen_settable_params),
    DISPATCH_KEYMGMT_ELEM(ed, LOAD, load),
    DISPATCH_KEYMGMT_ELEM(ec, FREE, free),
    DISPATCH_KEYMGMT_ELEM(ec, HAS, has),
    DISPATCH_KEYMGMT_ELEM(ed, MATCH, match),
    DISPATCH_KEYMGMT_ELEM(ed, IMPORT, import),
    DISPATCH_KEYMGMT_ELEM(ed, IMPORT_TYPES, import_types),
    DISPATCH_KEYMGMT_ELEM(ed, EXPORT, export),
    DISPATCH_KEYMGMT_ELEM(ed, EXPORT_TYPES, export_types),
    DISPATCH_KEYMGMT_ELEM(ed25519, QUERY_OPERATION_NAME, query_operation_name),
    DISPATCH_KEYMGMT_ELEM(ed, GET_PARAMS, get_params),
    DISPATCH_KEYMGMT_ELEM(ed, GETTABLE_PARAMS, gettable_params),
    DISPATCH_KEYMGMT_ELEM(ed, SET_PARAMS, set_params),
    DISPATCH_KEYMGMT_ELEM(ed, SETTABLE_PARAMS, settable_params),
    /* TODO: validate, dup? */
    { 0, NULL },
};

const OSSL_DISPATCH p11prov_ed448_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(ec, NEW, new),
    DISPATCH_KEYMGMT_ELEM(ed448, GEN_INIT, gen_init),
    DISPATCH_KEYMGMT_ELEM(ec, GEN, gen),
    DISPATCH_KEYMGMT_ELEM(common, GEN_CLEANUP, gen_cleanup),
    DISPATCH_KEYMGMT_ELEM(common, GEN_SET_PARAMS, gen_set_params),
    DISPATCH_KEYMGMT_ELEM(ed, GEN_SETTABLE_PARAMS, gen_settable_params),
    DISPATCH_KEYMGMT_ELEM(ed, LOAD, load),
    DISPATCH_KEYMGMT_ELEM(ec, FREE, free),
    DISPATCH_KEYMGMT_ELEM(ec, HAS, has),
    DISPATCH_KEYMGMT_ELEM(ed, MATCH, match),
    DISPATCH_KEYMGMT_ELEM(ed, IMPORT, import),
    DISPATCH_KEYMGMT_ELEM(ed, IMPORT_TYPES, import_types),
    DISPATCH_KEYMGMT_ELEM(ed, EXPORT, export),
    DISPATCH_KEYMGMT_ELEM(ed, EXPORT_TYPES, export_types),
    DISPATCH_KEYMGMT_ELEM(ed448, QUERY_OPERATION_NAME, query_operation_name),
    DISPATCH_KEYMGMT_ELEM(ed, GET_PARAMS, get_params),
    DISPATCH_KEYMGMT_ELEM(ed, GETTABLE_PARAMS, gettable_params),
    DISPATCH_KEYMGMT_ELEM(ed, SET_PARAMS, set_params),
    DISPATCH_KEYMGMT_ELEM(ed, SETTABLE_PARAMS, settable_params),
    /* TODO: validate, dup? */
    { 0, NULL },
};

/* X25519/X448 key exchange (remediation R4, gap ALG-5). Modeled directly on
 * the ed25519/ed448 block above: NEW/GEN/FREE/HAS are already fully generic
 * in p11prov_ec_* (reused as-is, same as Ed does); everything else needs a
 * montgomery-specific function because the ed_* ones hardcode CKK_EC_EDWARDS
 * (confirmed by reading them, not assumed by analogy). No SET_PARAMS/
 * SETTABLE_PARAMS — ML-DSA's keymgmt tables omit them too and Ed's own
 * versions are no-op stubs, so there is nothing worth reusing or stubbing. */
static void *p11prov_montgomery_gen_init_int(void *provctx, int selection,
                                             const OSSL_PARAM params[],
                                             CK_KEY_TYPE keytype,
                                             const char *edname,
                                             size_t edname_size)
{
    struct key_generator *ctx = NULL;
    const OSSL_PARAM curve[] = { OSSL_PARAM_utf8_string("p11prov_edname",
                                                        (void *)edname,
                                                        edname_size),
                                 OSSL_PARAM_END };
    int ret;

    P11PROV_debug("montgomery gen_init %p", provctx);

    ret = p11prov_ctx_status(provctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    /* same rationale as ed25519_gen_init: allow domain-params-only init,
     * used by OpenSSL for ECDH to set expected params before importing a
     * received peer public key */
    if ((selection & OSSL_KEYMGMT_SELECT_ALL) == 0) {
        P11PROV_raise(provctx, CKR_ARGUMENTS_BAD, "Unsupported selection");
        return NULL;
    }

    ctx = OPENSSL_zalloc(sizeof(struct key_generator));
    if (ctx == NULL) {
        P11PROV_raise(provctx, CKR_HOST_MEMORY, "Failed to get key_generator");
        return NULL;
    }
    ctx->provctx = (P11PROV_CTX *)provctx;
    ctx->type = CKK_EC_MONTGOMERY;

    /* R18 — server role: a domain/other-parameters-only selection (TLS's
     * server-side ECDHE placeholder object, confirmed live —
     * selection=0x84) must leave the mechanism at the CK_UNAVAILABLE_
     * INFORMATION sentinel so p11prov_ec_gen's mock-object branch fires,
     * same as p11prov_ec_gen_init's own else branch already does for
     * plain EC. This function had no else branch at all: the struct's
     * zero-initialized default (mechanism 0) leaked through instead,
     * and p11prov_ec_gen's `if (mechanism == CK_UNAVAILABLE_INFORMATION)`
     * check — comparing against the real sentinel, not 0 — never matched,
     * so it fell into the REAL keygen path with mechanism 0 and the
     * montgomery-shaped template, which the engine correctly rejected as
     * "conflicting attributes". Live-traced: selection=0x84,
     * mechanism ended up 0x0 instead of 0xffffffffffffffff. */
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0) {
        ctx->mechanism.mechanism = CKM_EC_MONTGOMERY_KEY_PAIR_GEN;
    } else {
        ctx->mechanism.mechanism = CK_UNAVAILABLE_INFORMATION;
    }

    ret = p11prov_common_gen_set_params(ctx, curve);
    if (ret != RET_OSSL_OK) {
        p11prov_common_gen_cleanup(ctx);
        return NULL;
    }
    ret = p11prov_common_gen_set_params(ctx, params);
    if (ret != RET_OSSL_OK) {
        p11prov_common_gen_cleanup(ctx);
        return NULL;
    }
    return ctx;
}

static void *p11prov_x25519_gen_init(void *provctx, int selection,
                                     const OSSL_PARAM params[])
{
    return p11prov_montgomery_gen_init_int(provctx, selection, params,
                                           CKK_EC_MONTGOMERY, X25519_NAME,
                                           sizeof(X25519_NAME));
}

static void *p11prov_x448_gen_init(void *provctx, int selection,
                                   const OSSL_PARAM params[])
{
    return p11prov_montgomery_gen_init_int(provctx, selection, params,
                                           CKK_EC_MONTGOMERY, X448_NAME,
                                           sizeof(X448_NAME));
}

static const OSSL_PARAM *p11prov_montgomery_gen_settable_params(void *genctx,
                                                                 void *provctx)
{
    static OSSL_PARAM p11prov_montgomery_params[] = {
        OSSL_PARAM_utf8_string(P11PROV_PARAM_URI, NULL, 0),
        OSSL_PARAM_END,
    };
    return p11prov_montgomery_params;
}

static void *p11prov_montgomery_load(const void *reference,
                                     size_t reference_sz)
{
    P11PROV_debug("montgomery load %p, %ld", reference, reference_sz);
    return p11prov_obj_from_typed_reference(reference, reference_sz,
                                            CKK_EC_MONTGOMERY);
}

static int p11prov_montgomery_match(const void *keydata1, const void *keydata2,
                                    int selection)
{
    P11PROV_debug("montgomery match %p %p %d", keydata1, keydata2, selection);
    return p11prov_common_match(keydata1, keydata2, CKK_EC_MONTGOMERY,
                                selection);
}

static int p11prov_montgomery_export(void *keydata, int selection,
                                     OSSL_CALLBACK *cb_fn, void *cb_arg)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    P11PROV_CTX *ctx = p11prov_obj_get_prov_ctx(key);
    bool params_only = true;

    P11PROV_debug("montgomery export %p", keydata);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        /* can't export private keys */
        return RET_OSSL_ERR;
    }
    if (p11prov_ctx_allow_export(ctx) & DISALLOW_EXPORT_PUBLIC) {
        return RET_OSSL_ERR;
    }
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        params_only = false;
    }
    return p11prov_obj_export_public_key(key, CKK_EC_MONTGOMERY, true,
                                         params_only, cb_fn, cb_arg);
}

static int p11prov_montgomery_import(void *keydata, int selection,
                                     const OSSL_PARAM params[])
{
    return p11prov_ec_import_genr(CKK_EC_MONTGOMERY, keydata, selection,
                                  params);
}

static const OSSL_PARAM *p11prov_montgomery_import_types(int selection)
{
    static const OSSL_PARAM p11prov_montgomery_imp_key_types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END,
    };
    if (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) {
        return p11prov_montgomery_imp_key_types;
    }
    return NULL;
}

static const OSSL_PARAM *p11prov_montgomery_export_types(int selection)
{
    static const OSSL_PARAM p11prov_montgomery_exp_key_types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END,
    };
    if (selection == OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        return p11prov_montgomery_exp_key_types;
    }
    return NULL;
}

static const char *p11prov_x25519_query_operation_name(int operation_id)
{
    if (operation_id == OSSL_OP_KEYEXCH) {
        return P11PROV_NAME_X25519;
    }
    return NULL;
}

static const char *p11prov_x448_query_operation_name(int operation_id)
{
    if (operation_id == OSSL_OP_KEYEXCH) {
        return P11PROV_NAME_X448;
    }
    return NULL;
}

static int p11prov_montgomery_get_params(void *keydata, OSSL_PARAM params[])
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    OSSL_PARAM *p;
    CK_ULONG group_size;
    int ret;

    P11PROV_debug("montgomery get params %p", keydata);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    group_size = p11prov_obj_get_key_bit_size(key);
    if (group_size == CK_UNAVAILABLE_INFORMATION) {
        return RET_OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p) {
        ret = OSSL_PARAM_set_int(p, group_size);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p) {
        int secbits;
        if (group_size == X448_BIT_SIZE) {
            secbits = X448_SEC_BITS;
        } else if (group_size == X25519_BIT_SIZE) {
            secbits = X25519_SEC_BITS;
        } else {
            return RET_OSSL_ERR;
        }
        ret = OSSL_PARAM_set_int(p, secbits);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p) {
        /* the shared secret is exactly the raw key size for X25519/X448,
         * unlike Ed's MAX_SIZE (a signature size) -- there is no signing
         * here. */
        ret = OSSL_PARAM_set_int(p, group_size / 8);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY);
    if (p) {
        CK_ATTRIBUTE *pub;

        if (p->data_type != OSSL_PARAM_OCTET_STRING) {
            return RET_OSSL_ERR;
        }
        ret = p11prov_obj_get_ed_pub_key(key, &pub);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
        p->return_size = pub->ulValueLen;
        if (p->data) {
            if (p->data_size < pub->ulValueLen) {
                return RET_OSSL_ERR;
            }
            memcpy(p->data, pub->pValue, pub->ulValueLen);
        }
    }
    /* R18 — server role: TLS reads a key's own share via
     * EVP_PKEY_get1_encoded_public_key (this param), the same gap R5
     * already found and fixed for ML-KEM (kem/mlkem.c) — "only EC
     * keymgmt had it before" per that fix's own comment; montgomery
     * apparently never got the same treatment. For X25519/X448 the
     * encoded form IS the raw public key, byte for byte (no point-
     * compression step, unlike Weierstrass EC) — same accessor as the
     * PUB_KEY branch just above, which already walks private->
     * associated-public via p11prov_obj_get_ed_pub_key. Live-traced:
     * without this, tls_construct_stoc_key_share fails trying to parse
     * whatever garbage was in the uninitialized OSSL_PARAM buffer as
     * ASN.1 DER ("header too long"/"bad object header") — the server
     * generated a real keypair (R18's first fix) but had no way to hand
     * its own public half back to TLS. */
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (p) {
        CK_ATTRIBUTE *pub;

        if (p->data_type != OSSL_PARAM_OCTET_STRING) {
            return RET_OSSL_ERR;
        }
        ret = p11prov_obj_get_ed_pub_key(key, &pub);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
        p->return_size = pub->ulValueLen;
        if (p->data) {
            if (p->data_size < pub->ulValueLen) {
                return RET_OSSL_ERR;
            }
            memcpy(p->data, pub->pValue, pub->ulValueLen);
        }
    }
    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_montgomery_gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
        OSSL_PARAM_END,
    };
    return params;
}

/* R18 — client role: unlike EC (which never reaches
 * p11prov_obj_set_ec_encoded_public_key in this bare-object shape — see
 * that function's own comment), montgomery's peer key arrives as a bare
 * keymgmt NEW() object with no type/class established at all. Reusing
 * p11prov_ec_set_params directly (as first tried) fails for exactly that
 * reason: it delegates straight to the type-dispatch switch, which sees
 * an unset object and rejects it. This wrapper establishes the object's
 * type first — via p11prov_obj_ensure_ec_type, which each per-curve
 * function passes its own known-at-compile-time CKK_EC_MONTGOMERY —
 * before falling through to the exact same install logic EC's own
 * function uses. */
static int p11prov_montgomery_set_params(void *keydata,
                                         const OSSL_PARAM params[])
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    const OSSL_PARAM *p;

    P11PROV_debug("montgomery set params %p", keydata);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (p) {
        if (p->data_type != OSSL_PARAM_OCTET_STRING) {
            return RET_OSSL_ERR;
        }
        if (p11prov_obj_ensure_ec_type(key, CKK_EC_MONTGOMERY) != CKR_OK) {
            return RET_OSSL_ERR;
        }
        if (p11prov_obj_set_ec_encoded_public_key(key, p->data, p->data_size)
            != CKR_OK) {
            return RET_OSSL_ERR;
        }
    }

    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_montgomery_settable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
        OSSL_PARAM_END,
    };
    return params;
}

const OSSL_DISPATCH p11prov_x25519_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(ec, NEW, new),
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))p11prov_x25519_gen_init },
    DISPATCH_KEYMGMT_ELEM(ec, GEN, gen),
    DISPATCH_KEYMGMT_ELEM(common, GEN_CLEANUP, gen_cleanup),
    DISPATCH_KEYMGMT_ELEM(common, GEN_SET_PARAMS, gen_set_params),
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,
      (void (*)(void))p11prov_montgomery_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))p11prov_montgomery_load },
    DISPATCH_KEYMGMT_ELEM(ec, FREE, free),
    DISPATCH_KEYMGMT_ELEM(ec, HAS, has),
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))p11prov_montgomery_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))p11prov_montgomery_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES,
      (void (*)(void))p11prov_montgomery_import_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))p11prov_montgomery_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES,
      (void (*)(void))p11prov_montgomery_export_types },
    { OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME,
      (void (*)(void))p11prov_x25519_query_operation_name },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS,
      (void (*)(void))p11prov_montgomery_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,
      (void (*)(void))p11prov_montgomery_gettable_params },
    /* R18 — server + client role: montgomery's own set_params/
     * settable_params (not EC's directly reused — see
     * p11prov_montgomery_set_params's own comment for why a thin
     * wrapper is needed instead of the straight reuse first tried).
     * This is the piece the "No SET_PARAMS/SETTABLE_PARAMS" comment on
     * p11prov_montgomery_gen_init_int said wasn't worth reusing/
     * stubbing — that reasoning covered ML-DSA and Ed's own no-op
     * stubs, but missed that EC's underlying install logic
     * (p11prov_obj_set_ec_encoded_public_key) is real, working code
     * directly reusable here, once the object's type is established. */
    { OSSL_FUNC_KEYMGMT_SET_PARAMS,
      (void (*)(void))p11prov_montgomery_set_params },
    { OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,
      (void (*)(void))p11prov_montgomery_settable_params },
    { 0, NULL },
};

const OSSL_DISPATCH p11prov_x448_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(ec, NEW, new),
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))p11prov_x448_gen_init },
    DISPATCH_KEYMGMT_ELEM(ec, GEN, gen),
    DISPATCH_KEYMGMT_ELEM(common, GEN_CLEANUP, gen_cleanup),
    DISPATCH_KEYMGMT_ELEM(common, GEN_SET_PARAMS, gen_set_params),
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,
      (void (*)(void))p11prov_montgomery_gen_settable_params },
    { OSSL_FUNC_KEYMGMT_LOAD, (void (*)(void))p11prov_montgomery_load },
    DISPATCH_KEYMGMT_ELEM(ec, FREE, free),
    DISPATCH_KEYMGMT_ELEM(ec, HAS, has),
    { OSSL_FUNC_KEYMGMT_MATCH, (void (*)(void))p11prov_montgomery_match },
    { OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))p11prov_montgomery_import },
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES,
      (void (*)(void))p11prov_montgomery_import_types },
    { OSSL_FUNC_KEYMGMT_EXPORT, (void (*)(void))p11prov_montgomery_export },
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES,
      (void (*)(void))p11prov_montgomery_export_types },
    { OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME,
      (void (*)(void))p11prov_x448_query_operation_name },
    { OSSL_FUNC_KEYMGMT_GET_PARAMS,
      (void (*)(void))p11prov_montgomery_get_params },
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,
      (void (*)(void))p11prov_montgomery_gettable_params },
    /* R18 — server + client role: montgomery's own set_params/
     * settable_params (not EC's directly reused — see
     * p11prov_montgomery_set_params's own comment for why a thin
     * wrapper is needed instead of the straight reuse first tried).
     * This is the piece the "No SET_PARAMS/SETTABLE_PARAMS" comment on
     * p11prov_montgomery_gen_init_int said wasn't worth reusing/
     * stubbing — that reasoning covered ML-DSA and Ed's own no-op
     * stubs, but missed that EC's underlying install logic
     * (p11prov_obj_set_ec_encoded_public_key) is real, working code
     * directly reusable here, once the object's type is established. */
    { OSSL_FUNC_KEYMGMT_SET_PARAMS,
      (void (*)(void))p11prov_montgomery_set_params },
    { OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,
      (void (*)(void))p11prov_montgomery_settable_params },
    { 0, NULL },
};

DISPATCH_KEYMGMT_FN(mldsa, new);
DISPATCH_KEYMGMT_FN(mldsa, free);
DISPATCH_KEYMGMT_FN(mldsa, has);
DISPATCH_KEYMGMT_FN(mldsa, match);
DISPATCH_KEYMGMT_FN(mldsa, import_types);
DISPATCH_KEYMGMT_FN(mldsa, export);
DISPATCH_KEYMGMT_FN(mldsa, export_types);
DISPATCH_KEYMGMT_FN(mldsa, get_params);
DISPATCH_KEYMGMT_FN(mldsa, gettable_params);
DISPATCH_KEYMGMT_FN(mldsa_44, gen_init);
DISPATCH_KEYMGMT_FN(mldsa_65, gen_init);
DISPATCH_KEYMGMT_FN(mldsa_87, gen_init);
DISPATCH_KEYMGMT_FN(mldsa, gen);
DISPATCH_KEYMGMT_FN(mldsa, gen_settable_params);

static void *p11prov_mldsa_new(void *provctx)
{
    P11PROV_CTX *ctx = (P11PROV_CTX *)provctx;
    CK_RV ret;

    P11PROV_debug("mldsa new");

    ret = p11prov_ctx_status(ctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    return p11prov_obj_new(provctx, CK_UNAVAILABLE_INFORMATION,
                           CK_P11PROV_IMPORTED_HANDLE,
                           CK_UNAVAILABLE_INFORMATION);
}

static void p11prov_mldsa_free(void *key)
{
    P11PROV_debug("mldsa free %p", key);
    p11prov_obj_free((P11PROV_OBJ *)key);
}

static void *p11prov_mldsa_load(const void *reference, size_t reference_sz)
{
    P11PROV_debug("mldsa load %p, %ld", reference, reference_sz);
    return p11prov_obj_from_typed_reference(reference, reference_sz,
                                            CKK_ML_DSA);
}

static int p11prov_mldsa_has(const void *keydata, int selection)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;

    P11PROV_debug("mldsa has %p %d", key, selection);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        if (p11prov_obj_get_class(key) != CKO_PRIVATE_KEY) {
            return RET_OSSL_ERR;
        }
    }

    /* We always return OK when asked for a PUBLIC KEY, even if we only have a
     * private key, as we can try to fetch the associated public key as needed
     * if asked for an export (main reason to do this), or other operations */

    return RET_OSSL_OK;
}

static int p11prov_mldsa_match(const void *keydata1, const void *keydata2,
                               int selection)
{
    P11PROV_debug("mldsa match %p %p %d", keydata1, keydata2, selection);

    return p11prov_common_match(keydata1, keydata2, CKK_ML_DSA, selection);
}

static void *p11prov_mldsa_gen_init_int(void *provctx, int selection,
                                        const OSSL_PARAM params[],
                                        CK_ML_DSA_PARAMETER_SET_TYPE param_set)
{
    struct key_generator *ctx = NULL;
    int ret;

    P11PROV_debug("mldsa gen_init %p", provctx);

    ret = p11prov_ctx_status(provctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
        P11PROV_raise(provctx, CKR_ARGUMENTS_BAD, "Unsupported selection");
        return NULL;
    }

    ctx = OPENSSL_zalloc(sizeof(struct key_generator));
    if (ctx == NULL) {
        P11PROV_raise(provctx, CKR_HOST_MEMORY,
                      "Failed to allocate key_generator structure");
        return NULL;
    }
    ctx->provctx = (P11PROV_CTX *)provctx;
    ctx->type = CKK_ML_DSA;
    ctx->data.mldsa.param_set = param_set;

    ctx->mechanism.mechanism = CKM_ML_DSA_KEY_PAIR_GEN;

    ret = p11prov_common_gen_set_params(ctx, params);
    if (ret != RET_OSSL_OK) {
        p11prov_common_gen_cleanup(ctx);
        return NULL;
    }
    return ctx;
}

static void *p11prov_mldsa_44_gen_init(void *provctx, int selection,
                                       const OSSL_PARAM params[])
{
    return p11prov_mldsa_gen_init_int(provctx, selection, params,
                                      CKP_ML_DSA_44);
}

static void *p11prov_mldsa_65_gen_init(void *provctx, int selection,
                                       const OSSL_PARAM params[])
{
    return p11prov_mldsa_gen_init_int(provctx, selection, params,
                                      CKP_ML_DSA_65);
}

static void *p11prov_mldsa_87_gen_init(void *provctx, int selection,
                                       const OSSL_PARAM params[])
{
    return p11prov_mldsa_gen_init_int(provctx, selection, params,
                                      CKP_ML_DSA_87);
}

static void *p11prov_mldsa_gen(void *genctx, OSSL_CALLBACK *cb_fn, void *cb_arg)
{
    struct key_generator *ctx = (struct key_generator *)genctx;
    void *key;
    CK_RV ret;

    /* always leave space for CKA_ID and CKA_LABEL */
#define MLDSA_PUBKEY_TMPL_SIZE 3
    CK_ATTRIBUTE pubkey_template[MLDSA_PUBKEY_TMPL_SIZE + COMMON_TMPL_SIZE] = {
        { CKA_TOKEN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_VERIFY, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_PARAMETER_SET, &ctx->data.mldsa.param_set,
          sizeof(ctx->data.mldsa.param_set) },
    };
#define MLDSA_PRIVKEY_TMPL_SIZE 4
    CK_ATTRIBUTE
    privkey_template[MLDSA_PRIVKEY_TMPL_SIZE + COMMON_TMPL_SIZE] = {
        { CKA_TOKEN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_PRIVATE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_SENSITIVE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_SIGN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
    };
    int pubtsize = MLDSA_PUBKEY_TMPL_SIZE;
    int privtsize = MLDSA_PRIVKEY_TMPL_SIZE;

    P11PROV_debug("mldsa gen %p %p %p", ctx, cb_fn, cb_arg);

    ret = p11prov_common_gen(ctx, pubkey_template, privkey_template, pubtsize,
                             privtsize, cb_fn, cb_arg, &key);
    if (ret != CKR_OK) {
        P11PROV_raise(ctx->provctx, ret, "mldsa Key generation failed");
        return NULL;
    }
    return key;
}

static const OSSL_PARAM *p11prov_mldsa_gen_settable_params(void *genctx,
                                                           void *provctx)
{
    static OSSL_PARAM p11prov_mldsa_params[] = {
        OSSL_PARAM_utf8_string(P11PROV_PARAM_URI, NULL, 0),
        OSSL_PARAM_END,
    };
    return p11prov_mldsa_params;
}

static int p11prov_mldsa_import(void *keydata, int selection,
                                const OSSL_PARAM params[],
                                CK_ML_DSA_PARAMETER_SET_TYPE param_set)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    CK_OBJECT_CLASS class = CK_UNAVAILABLE_INFORMATION;
    CK_RV rv;

    P11PROV_debug("mldsa import %p", key);

    if (!key) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        class = CKO_PRIVATE_KEY;
    } else if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        class = CKO_PUBLIC_KEY;
    } else if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) {
        class = CKO_DOMAIN_PARAMETERS;
    }

    /* NOTE: the following is needed because of bug:
     * https://github.com/openssl/openssl/issues/21596
     * it can be removed once we can depend on a recent enough version
     * after it is fixed */
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        const OSSL_PARAM *p;
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
        if (!p) {
            /* not really a private key */
            class = CKO_PUBLIC_KEY;
        }
    }

    rv = p11prov_obj_import_key(key, CKK_ML_DSA, class, param_set, params);
    if (rv != CKR_OK) {
        return RET_OSSL_ERR;
    }
    return RET_OSSL_OK;
}

static int p11prov_mldsa_44_import(void *keydata, int selection,
                                   const OSSL_PARAM params[])
{
    return p11prov_mldsa_import(keydata, selection, params, CKP_ML_DSA_44);
}

static int p11prov_mldsa_65_import(void *keydata, int selection,
                                   const OSSL_PARAM params[])
{
    return p11prov_mldsa_import(keydata, selection, params, CKP_ML_DSA_65);
}

static int p11prov_mldsa_87_import(void *keydata, int selection,
                                   const OSSL_PARAM params[])
{
    return p11prov_mldsa_import(keydata, selection, params, CKP_ML_DSA_87);
}

static int p11prov_mldsa_export(void *keydata, int selection,
                                OSSL_CALLBACK *cb_fn, void *cb_arg)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    P11PROV_CTX *ctx = p11prov_obj_get_prov_ctx(key);
    CK_OBJECT_CLASS class = p11prov_obj_get_class(key);

    P11PROV_debug("mldsa export %p, selection= %d", keydata, selection);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    if (p11prov_ctx_allow_export(ctx) & DISALLOW_EXPORT_PUBLIC) {
        return RET_OSSL_ERR;
    }

    /* if anything else is asked for we can't provide it, so be strict */
    if ((class == CKO_PUBLIC_KEY) || (selection & ~(PUBLIC_PARAMS)) == 0) {
        return p11prov_obj_export_public_key(key, CKK_ML_DSA, true, false,
                                             cb_fn, cb_arg);
    }

    return RET_OSSL_ERR;
}

#ifndef OSSL_PKEY_PARAM_ML_DSA_SEED
#define OSSL_PKEY_PARAM_ML_DSA_SEED "seed"
#endif

static const OSSL_PARAM *p11prov_mldsa_import_types(int selection)
{
    static const OSSL_PARAM p11prov_mldsa_imp_key_types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, NULL, 0),
        OSSL_PARAM_END,
    };
    P11PROV_debug("mldsa import types");
    if (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) {
        return p11prov_mldsa_imp_key_types;
    }
    return NULL;
}

static const OSSL_PARAM *p11prov_mldsa_export_types(int selection)
{
    static const OSSL_PARAM p11prov_mldsa_exp_key_types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END,
    };
    P11PROV_debug("mldsa export types");
    if (selection == OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        return p11prov_mldsa_exp_key_types;
    }
    return NULL;
}

/* See FIPS-204, 4. Parameter Sets */
#define ML_DSA_44_SIG_SIZE 2420
#define ML_DSA_65_SIG_SIZE 3309
#define ML_DSA_87_SIG_SIZE 4627

static int p11prov_mldsa_get_params(void *keydata, OSSL_PARAM params[])
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    CK_ULONG param_set = p11prov_obj_get_key_param_set(key);
    OSSL_PARAM *p;
    int ret;

    P11PROV_debug("mldsa get params %p", keydata);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p) {
        CK_ULONG bits_size = p11prov_obj_get_key_bit_size(key);
        if (bits_size == 0) {
            return RET_OSSL_ERR;
        }
        ret = OSSL_PARAM_set_int(p, bits_size);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p) {
        int secbits = 0;
        switch (param_set) {
        case CKP_ML_DSA_44:
            secbits = 128;
            break;
        case CKP_ML_DSA_65:
            secbits = 192;
            break;
        case CKP_ML_DSA_87:
            secbits = 256;
            break;
        }
        if (secbits == 0) {
            return RET_OSSL_ERR;
        }
        ret = OSSL_PARAM_set_int(p, secbits);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
#ifdef OSSL_PKEY_PARAM_SECURITY_CATEGORY
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_CATEGORY);
    if (p) {
        /* Phase 4 R20 (F36-5): NIST claimed security category, FIPS 204
         * Table 1 (2/3/5 for ML-DSA-44/65/87). */
        int category = 0;
        switch (param_set) {
        case CKP_ML_DSA_44:
            category = 2;
            break;
        case CKP_ML_DSA_65:
            category = 3;
            break;
        case CKP_ML_DSA_87:
            category = 5;
            break;
        }
        if (category == 0) {
            return RET_OSSL_ERR;
        }
        ret = OSSL_PARAM_set_int(p, category);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
#endif /* OSSL_PKEY_PARAM_SECURITY_CATEGORY */
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p) {
        int sigsize = 0;
        switch (param_set) {
        case CKP_ML_DSA_44:
            sigsize = ML_DSA_44_SIG_SIZE;
            break;
        case CKP_ML_DSA_65:
            sigsize = ML_DSA_65_SIG_SIZE;
            break;
        case CKP_ML_DSA_87:
            sigsize = ML_DSA_87_SIG_SIZE;
            break;
        }
        if (sigsize == 0) {
            return RET_OSSL_ERR;
        }
        ret = OSSL_PARAM_set_int(p, sigsize);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST);
    if (p) {
        /* ML-DSA is hash-internal (FIPS 204 §5.2) — no external digest. */
        ret = OSSL_PARAM_set_utf8_string(p, "");
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY);
    if (p) {
        CK_ATTRIBUTE *pub;

        if (p->data_type != OSSL_PARAM_OCTET_STRING) {
            return RET_OSSL_ERR;
        }
        pub = p11prov_obj_get_attr(key, CKA_VALUE);
        if (!pub) {
            return RET_OSSL_ERR;
        }

        p->return_size = pub->ulValueLen;
        if (p->data) {
            if (p->data_size < pub->ulValueLen) {
                return RET_OSSL_ERR;
            }
            memcpy(p->data, pub->pValue, pub->ulValueLen);
            p->data_size = pub->ulValueLen;
        }
    }

    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_mldsa_gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
#ifdef OSSL_PKEY_PARAM_SECURITY_CATEGORY
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_CATEGORY, NULL),
#endif
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
        OSSL_PARAM_END,
    };
    return params;
}

const OSSL_DISPATCH p11prov_mldsa44_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(mldsa, NEW, new),
    DISPATCH_KEYMGMT_ELEM(mldsa_44, GEN_INIT, gen_init),
    DISPATCH_KEYMGMT_ELEM(mldsa, GEN, gen),
    DISPATCH_KEYMGMT_ELEM(common, GEN_CLEANUP, gen_cleanup),
    DISPATCH_KEYMGMT_ELEM(common, GEN_SET_PARAMS, gen_set_params),
    DISPATCH_KEYMGMT_ELEM(mldsa, GEN_SETTABLE_PARAMS, gen_settable_params),
    DISPATCH_KEYMGMT_ELEM(mldsa, LOAD, load),
    DISPATCH_KEYMGMT_ELEM(mldsa, FREE, free),
    DISPATCH_KEYMGMT_ELEM(mldsa, HAS, has),
    DISPATCH_KEYMGMT_ELEM(mldsa, MATCH, match),
    DISPATCH_KEYMGMT_ELEM(mldsa_44, IMPORT, import),
    DISPATCH_KEYMGMT_ELEM(mldsa, IMPORT_TYPES, import_types),
    DISPATCH_KEYMGMT_ELEM(mldsa, EXPORT, export),
    DISPATCH_KEYMGMT_ELEM(mldsa, EXPORT_TYPES, export_types),
    DISPATCH_KEYMGMT_ELEM(mldsa, GET_PARAMS, get_params),
    DISPATCH_KEYMGMT_ELEM(mldsa, GETTABLE_PARAMS, gettable_params),
    { 0, NULL },
};

const OSSL_DISPATCH p11prov_mldsa65_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(mldsa, NEW, new),
    DISPATCH_KEYMGMT_ELEM(mldsa_65, GEN_INIT, gen_init),
    DISPATCH_KEYMGMT_ELEM(mldsa, GEN, gen),
    DISPATCH_KEYMGMT_ELEM(common, GEN_CLEANUP, gen_cleanup),
    DISPATCH_KEYMGMT_ELEM(common, GEN_SET_PARAMS, gen_set_params),
    DISPATCH_KEYMGMT_ELEM(mldsa, GEN_SETTABLE_PARAMS, gen_settable_params),
    DISPATCH_KEYMGMT_ELEM(mldsa, LOAD, load),
    DISPATCH_KEYMGMT_ELEM(mldsa, FREE, free),
    DISPATCH_KEYMGMT_ELEM(mldsa, HAS, has),
    DISPATCH_KEYMGMT_ELEM(mldsa, MATCH, match),
    DISPATCH_KEYMGMT_ELEM(mldsa_65, IMPORT, import),
    DISPATCH_KEYMGMT_ELEM(mldsa, IMPORT_TYPES, import_types),
    DISPATCH_KEYMGMT_ELEM(mldsa, EXPORT, export),
    DISPATCH_KEYMGMT_ELEM(mldsa, EXPORT_TYPES, export_types),
    DISPATCH_KEYMGMT_ELEM(mldsa, GET_PARAMS, get_params),
    DISPATCH_KEYMGMT_ELEM(mldsa, GETTABLE_PARAMS, gettable_params),
    { 0, NULL },
};

const OSSL_DISPATCH p11prov_mldsa87_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(mldsa, NEW, new),
    DISPATCH_KEYMGMT_ELEM(mldsa_87, GEN_INIT, gen_init),
    DISPATCH_KEYMGMT_ELEM(mldsa, GEN, gen),
    DISPATCH_KEYMGMT_ELEM(common, GEN_CLEANUP, gen_cleanup),
    DISPATCH_KEYMGMT_ELEM(common, GEN_SET_PARAMS, gen_set_params),
    DISPATCH_KEYMGMT_ELEM(mldsa, GEN_SETTABLE_PARAMS, gen_settable_params),
    DISPATCH_KEYMGMT_ELEM(mldsa, LOAD, load),
    DISPATCH_KEYMGMT_ELEM(mldsa, FREE, free),
    DISPATCH_KEYMGMT_ELEM(mldsa, HAS, has),
    DISPATCH_KEYMGMT_ELEM(mldsa, MATCH, match),
    DISPATCH_KEYMGMT_ELEM(mldsa_87, IMPORT, import),
    DISPATCH_KEYMGMT_ELEM(mldsa, IMPORT_TYPES, import_types),
    DISPATCH_KEYMGMT_ELEM(mldsa, EXPORT, export),
    DISPATCH_KEYMGMT_ELEM(mldsa, EXPORT_TYPES, export_types),
    DISPATCH_KEYMGMT_ELEM(mldsa, GET_PARAMS, get_params),
    DISPATCH_KEYMGMT_ELEM(mldsa, GETTABLE_PARAMS, gettable_params),
    { 0, NULL },
};

/* ML-KEM (FIPS 203) token keygen — modeled on the ML-DSA block above.
 * The rest of ML-KEM's keymgmt (new/free/load/has/match/get_params/export)
 * lives in kem/mlkem.c, a separate translation unit, because that file also
 * owns the KEM encapsulate/decapsulate operation tables; only these gen
 * functions plus the two shared p11prov_common_gen_* helpers above (now
 * non-static for this reason) are exported via keymgmt.h so mlkem.c's
 * per-variant OSSL_DISPATCH tables can reference them directly. */
static void *p11prov_mlkem_gen_init_int(void *provctx, int selection,
                                        const OSSL_PARAM params[],
                                        CK_ML_KEM_PARAMETER_SET_TYPE param_set)
{
    struct key_generator *ctx = NULL;
    int ret;

    P11PROV_debug("mlkem gen_init %p", provctx);

    ret = p11prov_ctx_status(provctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    /* R15 — server role: accept a domain/other-parameters-only selection
     * too, not just a full keypair request. OpenSSL's TLS server-side KEM
     * group handling does exactly this (same reasoning as
     * p11prov_ec_gen_init's own comment for ECDH): set the expected
     * parameters (which ML-KEM param set / group) first, then import the
     * peer's public share into the resulting object once it arrives. */
    if ((selection & OSSL_KEYMGMT_SELECT_ALL) == 0) {
        P11PROV_raise(provctx, CKR_ARGUMENTS_BAD, "Unsupported selection");
        return NULL;
    }

    ctx = OPENSSL_zalloc(sizeof(struct key_generator));
    if (ctx == NULL) {
        P11PROV_raise(provctx, CKR_HOST_MEMORY,
                      "Failed to allocate key_generator structure");
        return NULL;
    }
    ctx->provctx = (P11PROV_CTX *)provctx;
    ctx->type = CKK_ML_KEM;
    ctx->data.mlkem.param_set = param_set;

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0) {
        ctx->mechanism.mechanism = CKM_ML_KEM_KEY_PAIR_GEN;
    } else {
        ctx->mechanism.mechanism = CK_UNAVAILABLE_INFORMATION;
    }

    ret = p11prov_common_gen_set_params(ctx, params);
    if (ret != RET_OSSL_OK) {
        p11prov_common_gen_cleanup(ctx);
        return NULL;
    }
    return ctx;
}

void *p11prov_mlkem512_gen_init(void *provctx, int selection,
                                const OSSL_PARAM params[])
{
    return p11prov_mlkem_gen_init_int(provctx, selection, params,
                                      CKP_ML_KEM_512);
}

void *p11prov_mlkem768_gen_init(void *provctx, int selection,
                                const OSSL_PARAM params[])
{
    return p11prov_mlkem_gen_init_int(provctx, selection, params,
                                      CKP_ML_KEM_768);
}

void *p11prov_mlkem1024_gen_init(void *provctx, int selection,
                                 const OSSL_PARAM params[])
{
    return p11prov_mlkem_gen_init_int(provctx, selection, params,
                                      CKP_ML_KEM_1024);
}

void *p11prov_mlkem_gen(void *genctx, OSSL_CALLBACK *cb_fn, void *cb_arg)
{
    struct key_generator *ctx = (struct key_generator *)genctx;
    void *key;
    CK_RV ret;

    /* PKCS#11 v3.2 C_GenerateKeyPair sets CKA_ENCAPSULATE=true on the public
     * key and CKA_DECAPSULATE=true on the private key for CKM_ML_KEM_
     * KEY_PAIR_GEN; both engines enforce this server-side regardless of the
     * template (SoftHSM_keygen.cpp:7591/7674, rust/src/ffi.rs:1647/1666) —
     * requesting them explicitly here matches what a spec-correct caller
     * sends, not what either engine strictly requires. CKA_PARAMETER_SET is
     * mandatory on the public-key template (extractParameterSet, no silent
     * default); the private-key copy is intentionally ignored by both
     * engines and re-derived from the generated key pair, so — like
     * ML-DSA's block above — it is left off the private template. */
#define MLKEM_PUBKEY_TMPL_SIZE 3
    CK_ATTRIBUTE pubkey_template[MLKEM_PUBKEY_TMPL_SIZE + COMMON_TMPL_SIZE] = {
        { CKA_TOKEN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_ENCAPSULATE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_PARAMETER_SET, &ctx->data.mlkem.param_set,
          sizeof(ctx->data.mlkem.param_set) },
    };
#define MLKEM_PRIVKEY_TMPL_SIZE 4
    CK_ATTRIBUTE
    privkey_template[MLKEM_PRIVKEY_TMPL_SIZE + COMMON_TMPL_SIZE] = {
        { CKA_TOKEN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_PRIVATE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_SENSITIVE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_DECAPSULATE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
    };
    int pubtsize = MLKEM_PUBKEY_TMPL_SIZE;
    int privtsize = MLKEM_PRIVKEY_TMPL_SIZE;

    P11PROV_debug("mlkem gen %p %p %p", ctx, cb_fn, cb_arg);

    if (ctx->mechanism.mechanism == CK_UNAVAILABLE_INFORMATION) {
        /* R15 — server role: OpenSSL asked for a parameters-only object
         * (see p11prov_mlkem_gen_init_int's comment) that it will fill
         * with the peer's public share later via import. Same pattern as
         * p11prov_ec_gen's own CK_UNAVAILABLE_INFORMATION branch. */
        return mock_pub_mlkem_key(ctx->provctx, ctx->data.mlkem.param_set);
    }

    ret = p11prov_common_gen(ctx, pubkey_template, privkey_template, pubtsize,
                             privtsize, cb_fn, cb_arg, &key);
    if (ret != CKR_OK) {
        P11PROV_raise(ctx->provctx, ret, "mlkem Key generation failed");
        return NULL;
    }
    return key;
}

const OSSL_PARAM *p11prov_mlkem_gen_settable_params(void *genctx,
                                                     void *provctx)
{
    static OSSL_PARAM p11prov_mlkem_params[] = {
        OSSL_PARAM_utf8_string(P11PROV_PARAM_URI, NULL, 0),
        OSSL_PARAM_END,
    };
    return p11prov_mlkem_params;
}

/* SLH-DSA (FIPS 205), all 12 parameter sets sharing CKM_SLH_DSA_KEY_PAIR_GEN,
 * distinguished by CKA_PARAMETER_SET — modeled on the ML-DSA block above. */

static void *p11prov_slhdsa_new(void *provctx)
{
    P11PROV_CTX *ctx = (P11PROV_CTX *)provctx;
    CK_RV ret;

    P11PROV_debug("slhdsa new");

    ret = p11prov_ctx_status(ctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    return p11prov_obj_new(provctx, CK_UNAVAILABLE_INFORMATION,
                           CK_P11PROV_IMPORTED_HANDLE,
                           CK_UNAVAILABLE_INFORMATION);
}

static void p11prov_slhdsa_free(void *key)
{
    P11PROV_debug("slhdsa free %p", key);
    p11prov_obj_free((P11PROV_OBJ *)key);
}

static void *p11prov_slhdsa_load(const void *reference, size_t reference_sz)
{
    P11PROV_debug("slhdsa load %p, %ld", reference, reference_sz);
    return p11prov_obj_from_typed_reference(reference, reference_sz,
                                            CKK_SLH_DSA);
}

static int p11prov_slhdsa_has(const void *keydata, int selection)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;

    P11PROV_debug("slhdsa has %p %d", key, selection);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        if (p11prov_obj_get_class(key) != CKO_PRIVATE_KEY) {
            return RET_OSSL_ERR;
        }
    }

    return RET_OSSL_OK;
}

static int p11prov_slhdsa_match(const void *keydata1, const void *keydata2,
                                int selection)
{
    P11PROV_debug("slhdsa match %p %p %d", keydata1, keydata2, selection);

    return p11prov_common_match(keydata1, keydata2, CKK_SLH_DSA, selection);
}

static void *p11prov_slhdsa_gen_init_int(void *provctx, int selection,
                                         const OSSL_PARAM params[],
                                         CK_SLH_DSA_PARAMETER_SET_TYPE
                                             param_set)
{
    struct key_generator *ctx = NULL;
    int ret;

    P11PROV_debug("slhdsa gen_init %p", provctx);

    ret = p11prov_ctx_status(provctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
        P11PROV_raise(provctx, CKR_ARGUMENTS_BAD, "Unsupported selection");
        return NULL;
    }

    ctx = OPENSSL_zalloc(sizeof(struct key_generator));
    if (ctx == NULL) {
        P11PROV_raise(provctx, CKR_HOST_MEMORY,
                      "Failed to allocate key_generator structure");
        return NULL;
    }
    ctx->provctx = (P11PROV_CTX *)provctx;
    ctx->type = CKK_SLH_DSA;
    ctx->data.slhdsa.param_set = param_set;

    ctx->mechanism.mechanism = CKM_SLH_DSA_KEY_PAIR_GEN;

    ret = p11prov_common_gen_set_params(ctx, params);
    if (ret != RET_OSSL_OK) {
        p11prov_common_gen_cleanup(ctx);
        return NULL;
    }
    return ctx;
}

#define SLHDSA_GEN_INIT(suffix, paramset) \
    static void *p11prov_slhdsa_##suffix##_gen_init(void *provctx, \
                                                     int selection, \
                                                     const OSSL_PARAM \
                                                         params[]) \
    { \
        return p11prov_slhdsa_gen_init_int(provctx, selection, params, \
                                           paramset); \
    }

SLHDSA_GEN_INIT(sha2_128s, CKP_SLH_DSA_SHA2_128S)
SLHDSA_GEN_INIT(shake_128s, CKP_SLH_DSA_SHAKE_128S)
SLHDSA_GEN_INIT(sha2_128f, CKP_SLH_DSA_SHA2_128F)
SLHDSA_GEN_INIT(shake_128f, CKP_SLH_DSA_SHAKE_128F)
SLHDSA_GEN_INIT(sha2_192s, CKP_SLH_DSA_SHA2_192S)
SLHDSA_GEN_INIT(shake_192s, CKP_SLH_DSA_SHAKE_192S)
SLHDSA_GEN_INIT(sha2_192f, CKP_SLH_DSA_SHA2_192F)
SLHDSA_GEN_INIT(shake_192f, CKP_SLH_DSA_SHAKE_192F)
SLHDSA_GEN_INIT(sha2_256s, CKP_SLH_DSA_SHA2_256S)
SLHDSA_GEN_INIT(shake_256s, CKP_SLH_DSA_SHAKE_256S)
SLHDSA_GEN_INIT(sha2_256f, CKP_SLH_DSA_SHA2_256F)
SLHDSA_GEN_INIT(shake_256f, CKP_SLH_DSA_SHAKE_256F)

static void *p11prov_slhdsa_gen(void *genctx, OSSL_CALLBACK *cb_fn,
                                void *cb_arg)
{
    struct key_generator *ctx = (struct key_generator *)genctx;
    void *key;
    CK_RV ret;

    /* always leave space for CKA_ID and CKA_LABEL */
#define SLHDSA_PUBKEY_TMPL_SIZE 3
    CK_ATTRIBUTE pubkey_template[SLHDSA_PUBKEY_TMPL_SIZE + COMMON_TMPL_SIZE] =
        {
            { CKA_TOKEN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
            { CKA_VERIFY, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
            { CKA_PARAMETER_SET, &ctx->data.slhdsa.param_set,
              sizeof(ctx->data.slhdsa.param_set) },
        };
#define SLHDSA_PRIVKEY_TMPL_SIZE 4
    CK_ATTRIBUTE
    privkey_template[SLHDSA_PRIVKEY_TMPL_SIZE + COMMON_TMPL_SIZE] = {
        { CKA_TOKEN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_PRIVATE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_SENSITIVE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_SIGN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
    };
    int pubtsize = SLHDSA_PUBKEY_TMPL_SIZE;
    int privtsize = SLHDSA_PRIVKEY_TMPL_SIZE;

    P11PROV_debug("slhdsa gen %p %p %p", ctx, cb_fn, cb_arg);

    ret = p11prov_common_gen(ctx, pubkey_template, privkey_template,
                             pubtsize, privtsize, cb_fn, cb_arg, &key);
    if (ret != CKR_OK) {
        P11PROV_raise(ctx->provctx, ret, "slhdsa Key generation failed");
        return NULL;
    }
    return key;
}

static const OSSL_PARAM *p11prov_slhdsa_gen_settable_params(void *genctx,
                                                             void *provctx)
{
    static OSSL_PARAM p11prov_slhdsa_params[] = {
        OSSL_PARAM_utf8_string(P11PROV_PARAM_URI, NULL, 0),
        OSSL_PARAM_END,
    };
    return p11prov_slhdsa_params;
}

static int p11prov_slhdsa_import(void *keydata, int selection,
                                 const OSSL_PARAM params[],
                                 CK_SLH_DSA_PARAMETER_SET_TYPE param_set)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    CK_OBJECT_CLASS class = CK_UNAVAILABLE_INFORMATION;
    CK_RV rv;

    P11PROV_debug("slhdsa import %p", key);

    if (!key) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        class = CKO_PRIVATE_KEY;
    } else if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        class = CKO_PUBLIC_KEY;
    } else if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) {
        class = CKO_DOMAIN_PARAMETERS;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        const OSSL_PARAM *p;
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
        if (!p) {
            /* not really a private key */
            class = CKO_PUBLIC_KEY;
        }
    }

    rv = p11prov_obj_import_key(key, CKK_SLH_DSA, class, param_set, params);
    if (rv != CKR_OK) {
        return RET_OSSL_ERR;
    }
    return RET_OSSL_OK;
}

#define SLHDSA_IMPORT(suffix, paramset) \
    static int p11prov_slhdsa_##suffix##_import(void *keydata, \
                                                int selection, \
                                                const OSSL_PARAM params[]) \
    { \
        return p11prov_slhdsa_import(keydata, selection, params, paramset); \
    }

SLHDSA_IMPORT(sha2_128s, CKP_SLH_DSA_SHA2_128S)
SLHDSA_IMPORT(shake_128s, CKP_SLH_DSA_SHAKE_128S)
SLHDSA_IMPORT(sha2_128f, CKP_SLH_DSA_SHA2_128F)
SLHDSA_IMPORT(shake_128f, CKP_SLH_DSA_SHAKE_128F)
SLHDSA_IMPORT(sha2_192s, CKP_SLH_DSA_SHA2_192S)
SLHDSA_IMPORT(shake_192s, CKP_SLH_DSA_SHAKE_192S)
SLHDSA_IMPORT(sha2_192f, CKP_SLH_DSA_SHA2_192F)
SLHDSA_IMPORT(shake_192f, CKP_SLH_DSA_SHAKE_192F)
SLHDSA_IMPORT(sha2_256s, CKP_SLH_DSA_SHA2_256S)
SLHDSA_IMPORT(shake_256s, CKP_SLH_DSA_SHAKE_256S)
SLHDSA_IMPORT(sha2_256f, CKP_SLH_DSA_SHA2_256F)
SLHDSA_IMPORT(shake_256f, CKP_SLH_DSA_SHAKE_256F)

static int p11prov_slhdsa_export(void *keydata, int selection,
                                 OSSL_CALLBACK *cb_fn, void *cb_arg)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    P11PROV_CTX *ctx = p11prov_obj_get_prov_ctx(key);
    CK_OBJECT_CLASS class = p11prov_obj_get_class(key);

    P11PROV_debug("slhdsa export %p, selection= %d", keydata, selection);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    if (p11prov_ctx_allow_export(ctx) & DISALLOW_EXPORT_PUBLIC) {
        return RET_OSSL_ERR;
    }

    if ((class == CKO_PUBLIC_KEY) || (selection & ~(PUBLIC_PARAMS)) == 0) {
        return p11prov_obj_export_public_key(key, CKK_SLH_DSA, true, false,
                                             cb_fn, cb_arg);
    }

    return RET_OSSL_ERR;
}

static const OSSL_PARAM *p11prov_slhdsa_import_types(int selection)
{
    static const OSSL_PARAM p11prov_slhdsa_imp_key_types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END,
    };
    P11PROV_debug("slhdsa import types");
    if (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) {
        return p11prov_slhdsa_imp_key_types;
    }
    return NULL;
}

static const OSSL_PARAM *p11prov_slhdsa_export_types(int selection)
{
    static const OSSL_PARAM p11prov_slhdsa_exp_key_types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END,
    };
    P11PROV_debug("slhdsa export types");
    if (selection == OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        return p11prov_slhdsa_exp_key_types;
    }
    return NULL;
}

/* See FIPS-205, Table 2 — cross-checked live against native OpenSSL 3.6.3
 * (genpkey + pkeyutl -sign for all 12 algorithms), not transcribed from
 * the spec alone. */
#define P11PROV_SLH_DSA_128_SIG_SIZE 7856
#define P11PROV_SLH_DSA_128F_SIG_SIZE 17088
#define P11PROV_SLH_DSA_192S_SIG_SIZE 16224
#define P11PROV_SLH_DSA_192F_SIG_SIZE 35664
#define P11PROV_SLH_DSA_256S_SIG_SIZE 29792
#define P11PROV_SLH_DSA_256F_SIG_SIZE 49856

static int p11prov_slhdsa_get_params(void *keydata, OSSL_PARAM params[])
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    CK_ULONG param_set = p11prov_obj_get_key_param_set(key);
    OSSL_PARAM *p;
    int ret;

    P11PROV_debug("slhdsa get params %p", keydata);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p) {
        CK_ULONG bits_size = p11prov_obj_get_key_bit_size(key);
        if (bits_size == 0) {
            return RET_OSSL_ERR;
        }
        ret = OSSL_PARAM_set_int(p, bits_size);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p) {
        int secbits = 0;
        switch (param_set) {
        case CKP_SLH_DSA_SHA2_128S:
        case CKP_SLH_DSA_SHAKE_128S:
        case CKP_SLH_DSA_SHA2_128F:
        case CKP_SLH_DSA_SHAKE_128F:
            secbits = 128;
            break;
        case CKP_SLH_DSA_SHA2_192S:
        case CKP_SLH_DSA_SHAKE_192S:
        case CKP_SLH_DSA_SHA2_192F:
        case CKP_SLH_DSA_SHAKE_192F:
            secbits = 192;
            break;
        case CKP_SLH_DSA_SHA2_256S:
        case CKP_SLH_DSA_SHAKE_256S:
        case CKP_SLH_DSA_SHA2_256F:
        case CKP_SLH_DSA_SHAKE_256F:
            secbits = 256;
            break;
        }
        if (secbits == 0) {
            return RET_OSSL_ERR;
        }
        ret = OSSL_PARAM_set_int(p, secbits);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
#ifdef OSSL_PKEY_PARAM_SECURITY_CATEGORY
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_CATEGORY);
    if (p) {
        /* Phase 4 R20 (F36-5): NIST claimed security category, FIPS 205
         * Table 2 (1/3/5 for the 128/192/256-bit parameter sets, uniform
         * across SHA2/SHAKE and s/f — the category tracks the hash output
         * size, not the speed/size tradeoff). */
        int category = 0;
        switch (param_set) {
        case CKP_SLH_DSA_SHA2_128S:
        case CKP_SLH_DSA_SHAKE_128S:
        case CKP_SLH_DSA_SHA2_128F:
        case CKP_SLH_DSA_SHAKE_128F:
            category = 1;
            break;
        case CKP_SLH_DSA_SHA2_192S:
        case CKP_SLH_DSA_SHAKE_192S:
        case CKP_SLH_DSA_SHA2_192F:
        case CKP_SLH_DSA_SHAKE_192F:
            category = 3;
            break;
        case CKP_SLH_DSA_SHA2_256S:
        case CKP_SLH_DSA_SHAKE_256S:
        case CKP_SLH_DSA_SHA2_256F:
        case CKP_SLH_DSA_SHAKE_256F:
            category = 5;
            break;
        }
        if (category == 0) {
            return RET_OSSL_ERR;
        }
        ret = OSSL_PARAM_set_int(p, category);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
#endif /* OSSL_PKEY_PARAM_SECURITY_CATEGORY */
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p) {
        int sigsize = 0;
        switch (param_set) {
        case CKP_SLH_DSA_SHA2_128S:
        case CKP_SLH_DSA_SHAKE_128S:
            sigsize = P11PROV_SLH_DSA_128_SIG_SIZE;
            break;
        case CKP_SLH_DSA_SHA2_128F:
        case CKP_SLH_DSA_SHAKE_128F:
            sigsize = P11PROV_SLH_DSA_128F_SIG_SIZE;
            break;
        case CKP_SLH_DSA_SHA2_192S:
        case CKP_SLH_DSA_SHAKE_192S:
            sigsize = P11PROV_SLH_DSA_192S_SIG_SIZE;
            break;
        case CKP_SLH_DSA_SHA2_192F:
        case CKP_SLH_DSA_SHAKE_192F:
            sigsize = P11PROV_SLH_DSA_192F_SIG_SIZE;
            break;
        case CKP_SLH_DSA_SHA2_256S:
        case CKP_SLH_DSA_SHAKE_256S:
            sigsize = P11PROV_SLH_DSA_256S_SIG_SIZE;
            break;
        case CKP_SLH_DSA_SHA2_256F:
        case CKP_SLH_DSA_SHAKE_256F:
            sigsize = P11PROV_SLH_DSA_256F_SIG_SIZE;
            break;
        }
        if (sigsize == 0) {
            return RET_OSSL_ERR;
        }
        ret = OSSL_PARAM_set_int(p, sigsize);
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST);
    if (p) {
        /* SLH-DSA is hash-internal (FIPS 205 §10.1) — no external digest. */
        ret = OSSL_PARAM_set_utf8_string(p, "");
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY);
    if (p) {
        CK_ATTRIBUTE *pub;

        if (p->data_type != OSSL_PARAM_OCTET_STRING) {
            return RET_OSSL_ERR;
        }
        pub = p11prov_obj_get_attr(key, CKA_VALUE);
        if (!pub) {
            return RET_OSSL_ERR;
        }

        p->return_size = pub->ulValueLen;
        if (p->data) {
            if (p->data_size < pub->ulValueLen) {
                return RET_OSSL_ERR;
            }
            memcpy(p->data, pub->pValue, pub->ulValueLen);
            p->data_size = pub->ulValueLen;
        }
    }

    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_slhdsa_gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
#ifdef OSSL_PKEY_PARAM_SECURITY_CATEGORY
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_CATEGORY, NULL),
#endif
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
        OSSL_PARAM_END,
    };
    return params;
}

#define SLHDSA_KEYMGMT_FUNCTIONS(suffix) \
    const OSSL_DISPATCH p11prov_slhdsa_##suffix##_keymgmt_functions[] = { \
        DISPATCH_KEYMGMT_ELEM(slhdsa, NEW, new), \
        DISPATCH_KEYMGMT_ELEM(slhdsa_##suffix, GEN_INIT, gen_init), \
        DISPATCH_KEYMGMT_ELEM(slhdsa, GEN, gen), \
        DISPATCH_KEYMGMT_ELEM(common, GEN_CLEANUP, gen_cleanup), \
        DISPATCH_KEYMGMT_ELEM(common, GEN_SET_PARAMS, gen_set_params), \
        DISPATCH_KEYMGMT_ELEM(slhdsa, GEN_SETTABLE_PARAMS, \
                              gen_settable_params), \
        DISPATCH_KEYMGMT_ELEM(slhdsa, LOAD, load), \
        DISPATCH_KEYMGMT_ELEM(slhdsa, FREE, free), \
        DISPATCH_KEYMGMT_ELEM(slhdsa, HAS, has), \
        DISPATCH_KEYMGMT_ELEM(slhdsa, MATCH, match), \
        DISPATCH_KEYMGMT_ELEM(slhdsa_##suffix, IMPORT, import), \
        DISPATCH_KEYMGMT_ELEM(slhdsa, IMPORT_TYPES, import_types), \
        DISPATCH_KEYMGMT_ELEM(slhdsa, EXPORT, export), \
        DISPATCH_KEYMGMT_ELEM(slhdsa, EXPORT_TYPES, export_types), \
        DISPATCH_KEYMGMT_ELEM(slhdsa, GET_PARAMS, get_params), \
        DISPATCH_KEYMGMT_ELEM(slhdsa, GETTABLE_PARAMS, gettable_params), \
        { 0, NULL }, \
    };

SLHDSA_KEYMGMT_FUNCTIONS(sha2_128s)
SLHDSA_KEYMGMT_FUNCTIONS(shake_128s)
SLHDSA_KEYMGMT_FUNCTIONS(sha2_128f)
SLHDSA_KEYMGMT_FUNCTIONS(shake_128f)
SLHDSA_KEYMGMT_FUNCTIONS(sha2_192s)
SLHDSA_KEYMGMT_FUNCTIONS(shake_192s)
SLHDSA_KEYMGMT_FUNCTIONS(sha2_192f)
SLHDSA_KEYMGMT_FUNCTIONS(shake_192f)
SLHDSA_KEYMGMT_FUNCTIONS(sha2_256s)
SLHDSA_KEYMGMT_FUNCTIONS(shake_256s)
SLHDSA_KEYMGMT_FUNCTIONS(sha2_256f)
SLHDSA_KEYMGMT_FUNCTIONS(shake_256f)

/* ===========================================================================
 *  HSS/LMS (phase 4 R9) — CKK_HSS, single-level (L=1) only for now.
 *
 * Unlike ML-DSA/SLH-DSA/ML-KEM, HSS has no CKA_PARAMETER_SET enum — its
 * shape (number of levels, per-level LMS/LM-OTS type) travels in the
 * CKM_HSS_KEY_PAIR_GEN mechanism's own CK_HSS_KEY_PAIR_GEN_PARAMS
 * (src/lib/vendor_mechanisms.h), which the engine treats as fully
 * optional: omitting it (pParameter=NULL) gives a documented default of
 * L=1, LMS_SHA256_N32_H5, LMOTS_SHA256_N32_W8 (SoftHSM_keygen.cpp, the
 * CKM_HSS_KEY_PAIR_GEN branch) — exactly what this keymgmt generates.
 * Sizes (pubkey/signature) are read from the actual CKA_VALUE length at
 * runtime rather than hardcoded, since they vary with level count/params
 * this keymgmt does not yet expose control over — avoids transcribing
 * RFC 8554's LM-OTS "p" parameter table by hand for a size this project
 * doesn't need compile-time-fixed. */
DISPATCH_KEYMGMT_FN(hss, new);
DISPATCH_KEYMGMT_FN(hss, free);
DISPATCH_KEYMGMT_FN(hss, load);
DISPATCH_KEYMGMT_FN(hss, has);
DISPATCH_KEYMGMT_FN(hss, match);
DISPATCH_KEYMGMT_FN(hss, gen_init);
DISPATCH_KEYMGMT_FN(hss, gen);
DISPATCH_KEYMGMT_FN(hss, gen_settable_params);
DISPATCH_KEYMGMT_FN(hss, import);
DISPATCH_KEYMGMT_FN(hss, import_types);
DISPATCH_KEYMGMT_FN(hss, export);
DISPATCH_KEYMGMT_FN(hss, export_types);
DISPATCH_KEYMGMT_FN(hss, get_params);
DISPATCH_KEYMGMT_FN(hss, gettable_params);

static void *p11prov_hss_new(void *provctx)
{
    P11PROV_CTX *ctx = (P11PROV_CTX *)provctx;
    CK_RV ret;

    P11PROV_debug("hss new");

    ret = p11prov_ctx_status(ctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    return p11prov_obj_new(provctx, CK_UNAVAILABLE_INFORMATION,
                           CK_P11PROV_IMPORTED_HANDLE,
                           CK_UNAVAILABLE_INFORMATION);
}

static void p11prov_hss_free(void *key)
{
    P11PROV_debug("hss free %p", key);
    p11prov_obj_free((P11PROV_OBJ *)key);
}

static void *p11prov_hss_load(const void *reference, size_t reference_sz)
{
    P11PROV_debug("hss load %p, %ld", reference, reference_sz);
    return p11prov_obj_from_typed_reference(reference, reference_sz, CKK_HSS);
}

static int p11prov_hss_has(const void *keydata, int selection)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;

    P11PROV_debug("hss has %p %d", key, selection);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        if (p11prov_obj_get_class(key) != CKO_PRIVATE_KEY) {
            return RET_OSSL_ERR;
        }
    }

    return RET_OSSL_OK;
}

static int p11prov_hss_match(const void *keydata1, const void *keydata2,
                             int selection)
{
    P11PROV_debug("hss match %p %p %d", keydata1, keydata2, selection);

    return p11prov_common_match(keydata1, keydata2, CKK_HSS, selection);
}

static void *p11prov_hss_gen_init(void *provctx, int selection,
                                  const OSSL_PARAM params[])
{
    struct key_generator *ctx = NULL;
    int ret;

    P11PROV_debug("hss gen_init %p", provctx);

    ret = p11prov_ctx_status(provctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
        P11PROV_raise(provctx, CKR_ARGUMENTS_BAD, "Unsupported selection");
        return NULL;
    }

    ctx = OPENSSL_zalloc(sizeof(struct key_generator));
    if (ctx == NULL) {
        P11PROV_raise(provctx, CKR_HOST_MEMORY,
                      "Failed to allocate key_generator structure");
        return NULL;
    }
    ctx->provctx = (P11PROV_CTX *)provctx;
    ctx->type = CKK_HSS;
    /* No mechanism params: the engine's own documented default (L=1,
     * LMS_SHA256_N32_H5, LMOTS_SHA256_N32_W8) is exactly what this
     * keymgmt supports for now. */
    ctx->mechanism.mechanism = CKM_HSS_KEY_PAIR_GEN;

    ret = p11prov_common_gen_set_params(ctx, params);
    if (ret != RET_OSSL_OK) {
        p11prov_common_gen_cleanup(ctx);
        return NULL;
    }
    return ctx;
}

static void *p11prov_hss_gen(void *genctx, OSSL_CALLBACK *cb_fn, void *cb_arg)
{
    struct key_generator *ctx = (struct key_generator *)genctx;
    void *key;
    CK_RV ret;

#define HSS_PUBKEY_TMPL_SIZE 2
    CK_ATTRIBUTE pubkey_template[HSS_PUBKEY_TMPL_SIZE + COMMON_TMPL_SIZE] = {
        { CKA_TOKEN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_VERIFY, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
    };
#define HSS_PRIVKEY_TMPL_SIZE 4
    CK_ATTRIBUTE privkey_template[HSS_PRIVKEY_TMPL_SIZE + COMMON_TMPL_SIZE] = {
        { CKA_TOKEN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_PRIVATE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_SENSITIVE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_SIGN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
    };
    int pubtsize = HSS_PUBKEY_TMPL_SIZE;
    int privtsize = HSS_PRIVKEY_TMPL_SIZE;

    P11PROV_debug("hss gen %p %p %p", ctx, cb_fn, cb_arg);

    ret = p11prov_common_gen(ctx, pubkey_template, privkey_template, pubtsize,
                             privtsize, cb_fn, cb_arg, &key);
    if (ret != CKR_OK) {
        P11PROV_raise(ctx->provctx, ret, "hss Key generation failed");
        return NULL;
    }
    return key;
}

static const OSSL_PARAM *p11prov_hss_gen_settable_params(void *genctx,
                                                          void *provctx)
{
    static OSSL_PARAM p11prov_hss_params[] = {
        OSSL_PARAM_utf8_string(P11PROV_PARAM_URI, NULL, 0),
        OSSL_PARAM_END,
    };
    return p11prov_hss_params;
}

static int p11prov_hss_import(void *keydata, int selection,
                              const OSSL_PARAM params[])
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    CK_OBJECT_CLASS class = CK_UNAVAILABLE_INFORMATION;
    CK_RV rv;

    P11PROV_debug("hss import %p", key);

    if (!key) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        class = CKO_PRIVATE_KEY;
    } else if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        class = CKO_PUBLIC_KEY;
    } else if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) {
        class = CKO_DOMAIN_PARAMETERS;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        const OSSL_PARAM *p;
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
        if (!p) {
            /* not really a private key */
            class = CKO_PUBLIC_KEY;
        }
    }

    /* param_set unused for HSS (no CKA_PARAMETER_SET) */
    rv = p11prov_obj_import_key(key, CKK_HSS, class, 0, params);
    if (rv != CKR_OK) {
        return RET_OSSL_ERR;
    }
    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_hss_import_types(int selection)
{
    static const OSSL_PARAM p11prov_hss_imp_key_types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END,
    };
    P11PROV_debug("hss import types");
    if (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) {
        return p11prov_hss_imp_key_types;
    }
    return NULL;
}

static int p11prov_hss_export(void *keydata, int selection,
                              OSSL_CALLBACK *cb_fn, void *cb_arg)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    P11PROV_CTX *ctx = p11prov_obj_get_prov_ctx(key);
    CK_OBJECT_CLASS class = p11prov_obj_get_class(key);

    P11PROV_debug("hss export %p, selection= %d", keydata, selection);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    if (p11prov_ctx_allow_export(ctx) & DISALLOW_EXPORT_PUBLIC) {
        return RET_OSSL_ERR;
    }

    if ((class == CKO_PUBLIC_KEY) || (selection & ~(PUBLIC_PARAMS)) == 0) {
        return p11prov_obj_export_public_key(key, CKK_HSS, true, false, cb_fn,
                                             cb_arg);
    }

    return RET_OSSL_ERR;
}

static const OSSL_PARAM *p11prov_hss_export_types(int selection)
{
    static const OSSL_PARAM p11prov_hss_exp_key_types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END,
    };
    P11PROV_debug("hss export types");
    if (selection == OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        return p11prov_hss_exp_key_types;
    }
    return NULL;
}

static int p11prov_hss_get_params(void *keydata, OSSL_PARAM params[])
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    OSSL_PARAM *p;
    int ret;

    P11PROV_debug("hss get params %p", keydata);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    /* Sizes read from the actual object, not a per-parameter-set table —
     * this keymgmt only ever generates the engine's single default
     * variant, so there is exactly one real size, and reading it live
     * avoids transcribing RFC 8554's LM-OTS "p" formula by hand. */
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p) {
        /* CKA_VALUE lives only on the public half — a private-class HSS
         * object (this is the path EVP_PKEY_get_size() takes before
         * signing, since it always holds the private key) has none of
         * its own. Walk to the associated public object first, same
         * fallback ML-KEM's own ENCODED_PUBLIC_KEY handling uses — and
         * treat "still not found" as "not available" (skip, not error):
         * a get_params call requesting BITS *and* MAX_SIZE must not let
         * BITS's absence abort MAX_SIZE, which EVP_PKEY_get_size() (and
         * therefore every sign/verify path) actually needs. */
        P11PROV_OBJ *pub_obj = key;
        CK_ATTRIBUTE *pub = p11prov_obj_get_attr(key, CKA_VALUE);
        if (!pub && p11prov_obj_get_class(key) == CKO_PRIVATE_KEY) {
            P11PROV_OBJ *assoc = p11prov_obj_get_associated(key);
            if (assoc) {
                pub_obj = assoc;
                pub = p11prov_obj_get_attr(pub_obj, CKA_VALUE);
            }
        }
        if (pub) {
            ret = OSSL_PARAM_set_int(p, (int)(pub->ulValueLen * 8));
            if (ret != RET_OSSL_OK) {
                return ret;
            }
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p) {
        /* Phase 5 R25: was a hardcoded 1536 ("headroom" over the L=1/W8
         * default's 1296) -- wrong for the Rust engine's own W4 default,
         * whose real size (2352) exceeds that "headroom". Now shares
         * sig/hss.c's real RFC 8554 formula via the key's own
         * CKA_HSS_LEVELS/LMS_TYPE/LMOTS_TYPE (or its documented
         * CKA_VALUE-parsing fallback), so it can never again undersize a
         * parameter set this hardcode never accounted for. */
        ret = OSSL_PARAM_set_int(p, (int)hss_sig_size_for_key(key));
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST);
    if (p) {
        /* HSS/LMS is hash-internal (RFC 8554) — no external digest. */
        ret = OSSL_PARAM_set_utf8_string(p, "");
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY);
    if (p) {
        CK_ATTRIBUTE *pub;

        if (p->data_type != OSSL_PARAM_OCTET_STRING) {
            return RET_OSSL_ERR;
        }
        pub = p11prov_obj_get_attr(key, CKA_VALUE);
        if (!pub) {
            return RET_OSSL_ERR;
        }

        p->return_size = pub->ulValueLen;
        if (p->data) {
            if (p->data_size < pub->ulValueLen) {
                return RET_OSSL_ERR;
            }
            memcpy(p->data, pub->pValue, pub->ulValueLen);
            p->data_size = pub->ulValueLen;
        }
    }

    return RET_OSSL_OK;
}

static const OSSL_PARAM *p11prov_hss_gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
        OSSL_PARAM_END,
    };
    return params;
}

const OSSL_DISPATCH p11prov_hss_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(hss, NEW, new),
    DISPATCH_KEYMGMT_ELEM(hss, GEN_INIT, gen_init),
    DISPATCH_KEYMGMT_ELEM(hss, GEN, gen),
    DISPATCH_KEYMGMT_ELEM(common, GEN_CLEANUP, gen_cleanup),
    DISPATCH_KEYMGMT_ELEM(common, GEN_SET_PARAMS, gen_set_params),
    DISPATCH_KEYMGMT_ELEM(hss, GEN_SETTABLE_PARAMS, gen_settable_params),
    DISPATCH_KEYMGMT_ELEM(hss, LOAD, load),
    DISPATCH_KEYMGMT_ELEM(hss, FREE, free),
    DISPATCH_KEYMGMT_ELEM(hss, HAS, has),
    DISPATCH_KEYMGMT_ELEM(hss, MATCH, match),
    DISPATCH_KEYMGMT_ELEM(hss, IMPORT, import),
    DISPATCH_KEYMGMT_ELEM(hss, IMPORT_TYPES, import_types),
    DISPATCH_KEYMGMT_ELEM(hss, EXPORT, export),
    DISPATCH_KEYMGMT_ELEM(hss, EXPORT_TYPES, export_types),
    DISPATCH_KEYMGMT_ELEM(hss, GET_PARAMS, get_params),
    DISPATCH_KEYMGMT_ELEM(hss, GETTABLE_PARAMS, gettable_params),
    { 0, NULL },
};

/* ─── XMSS / XMSS^MT (remediation R41, phase 8) ─────────────────────────── */
/* Mirrors sig/hss.c's own file-header rationale and the HSS keymgmt block
 * directly above it: ONE algorithm name each for XMSS/XMSS^MT (not a
 * per-variant split the way ML-DSA/SLH-DSA/ML-KEM use — XMSS + XMSS^MT
 * between them have 33 RFC 8391 combinations, too many for that pattern),
 * ONE hardcoded default parameter set each (PKCS#11 v3.2 SS6.66.6 makes
 * CKA_PARAMETER_SET mandatory on the public template regardless of which
 * oid is used — this keymgmt always sets it explicitly, on both halves).
 * A non-default oid is reachable via direct C_GenerateKeyPair with an
 * explicit template (hss-w4-keygen.c's own established precedent for the
 * identical "this keymgmt has no dynamic param surface" situation). */

DISPATCH_KEYMGMT_FN(xmss, new);
DISPATCH_KEYMGMT_FN(xmss, free);
DISPATCH_KEYMGMT_FN(xmss, load);
DISPATCH_KEYMGMT_FN(xmss, has);
DISPATCH_KEYMGMT_FN(xmss, match);
DISPATCH_KEYMGMT_FN(xmss, gen_init);
DISPATCH_KEYMGMT_FN(xmssmt, gen_init);
DISPATCH_KEYMGMT_FN(xmss, gen);
DISPATCH_KEYMGMT_FN(xmss, gen_settable_params);
DISPATCH_KEYMGMT_FN(xmss, import);
DISPATCH_KEYMGMT_FN(xmss, import_types);
DISPATCH_KEYMGMT_FN(xmss, export);
DISPATCH_KEYMGMT_FN(xmss, export_types);
DISPATCH_KEYMGMT_FN(xmss, get_params);
DISPATCH_KEYMGMT_FN(xmss, gettable_params);

DISPATCH_KEYMGMT_FN(xmssmt, new);
DISPATCH_KEYMGMT_FN(xmssmt, free);
DISPATCH_KEYMGMT_FN(xmssmt, load);
DISPATCH_KEYMGMT_FN(xmssmt, has);
DISPATCH_KEYMGMT_FN(xmssmt, match);
DISPATCH_KEYMGMT_FN(xmssmt, import);
DISPATCH_KEYMGMT_FN(xmssmt, import_types);
DISPATCH_KEYMGMT_FN(xmssmt, export);
DISPATCH_KEYMGMT_FN(xmssmt, export_types);
DISPATCH_KEYMGMT_FN(xmssmt, get_params);

static void *p11prov_xmss_new_int(void *provctx, CK_KEY_TYPE type)
{
    P11PROV_CTX *ctx = (P11PROV_CTX *)provctx;
    CK_RV ret;

    P11PROV_debug("xmss new (type=%lu)", type);

    ret = p11prov_ctx_status(ctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    return p11prov_obj_new(provctx, CK_UNAVAILABLE_INFORMATION,
                           CK_P11PROV_IMPORTED_HANDLE,
                           CK_UNAVAILABLE_INFORMATION);
}

static void *p11prov_xmss_new(void *provctx)
{
    return p11prov_xmss_new_int(provctx, CKK_XMSS);
}

static void *p11prov_xmssmt_new(void *provctx)
{
    return p11prov_xmss_new_int(provctx, CKK_XMSSMT);
}

static void p11prov_xmss_free(void *key)
{
    P11PROV_debug("xmss free %p", key);
    p11prov_obj_free((P11PROV_OBJ *)key);
}

static void p11prov_xmssmt_free(void *key)
{
    p11prov_xmss_free(key);
}

static void *p11prov_xmss_load(const void *reference, size_t reference_sz)
{
    P11PROV_debug("xmss load %p, %ld", reference, reference_sz);
    return p11prov_obj_from_typed_reference(reference, reference_sz,
                                            CKK_XMSS);
}

static void *p11prov_xmssmt_load(const void *reference, size_t reference_sz)
{
    P11PROV_debug("xmssmt load %p, %ld", reference, reference_sz);
    return p11prov_obj_from_typed_reference(reference, reference_sz,
                                            CKK_XMSSMT);
}

static int p11prov_xmss_has(const void *keydata, int selection)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;

    P11PROV_debug("xmss has %p %d", key, selection);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        if (p11prov_obj_get_class(key) != CKO_PRIVATE_KEY) {
            return RET_OSSL_ERR;
        }
    }

    return RET_OSSL_OK;
}

static int p11prov_xmssmt_has(const void *keydata, int selection)
{
    return p11prov_xmss_has(keydata, selection);
}

static int p11prov_xmss_match(const void *keydata1, const void *keydata2,
                              int selection)
{
    P11PROV_debug("xmss match %p %p %d", keydata1, keydata2, selection);

    return p11prov_common_match(keydata1, keydata2, CKK_XMSS, selection);
}

static int p11prov_xmssmt_match(const void *keydata1, const void *keydata2,
                                int selection)
{
    P11PROV_debug("xmssmt match %p %p %d", keydata1, keydata2, selection);

    return p11prov_common_match(keydata1, keydata2, CKK_XMSSMT, selection);
}

static void *xmss_gen_init_int(void *provctx, int selection,
                               const OSSL_PARAM params[], CK_KEY_TYPE type,
                               CK_MECHANISM_TYPE mechanism,
                               CK_ULONG default_param_set)
{
    struct key_generator *ctx = NULL;
    int ret;

    P11PROV_debug("xmss gen_init %p (type=%lu)", provctx, type);

    ret = p11prov_ctx_status(provctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0) {
        P11PROV_raise(provctx, CKR_ARGUMENTS_BAD, "Unsupported selection");
        return NULL;
    }

    ctx = OPENSSL_zalloc(sizeof(struct key_generator));
    if (ctx == NULL) {
        P11PROV_raise(provctx, CKR_HOST_MEMORY,
                      "Failed to allocate key_generator structure");
        return NULL;
    }
    ctx->provctx = (P11PROV_CTX *)provctx;
    ctx->type = type;
    ctx->data.xmss.param_set = default_param_set;
    ctx->mechanism.mechanism = mechanism;

    ret = p11prov_common_gen_set_params(ctx, params);
    if (ret != RET_OSSL_OK) {
        p11prov_common_gen_cleanup(ctx);
        return NULL;
    }
    return ctx;
}

static void *p11prov_xmss_gen_init(void *provctx, int selection,
                                   const OSSL_PARAM params[])
{
    /* Default oid 0x01 = XMSS-SHA2_10_256 (RFC 8391 IANA registry / SP
     * 800-208 SS4) — the smallest, fastest-to-test tree, and both engines'
     * own xmss-reference vendoring default to it when nothing else is
     * specified. */
    return xmss_gen_init_int(provctx, selection, params, CKK_XMSS,
                             CKM_XMSS_KEY_PAIR_GEN, 0x01UL);
}

static void *p11prov_xmssmt_gen_init(void *provctx, int selection,
                                     const OSSL_PARAM params[])
{
    /* Default oid 0x01 = XMSSMT-SHA2_20/2_256 — the smallest XMSS^MT tree
     * (2 layers, height 20), matching Rust's own get_sig_len() fallback
     * default exactly (handlers.rs). */
    return xmss_gen_init_int(provctx, selection, params, CKK_XMSSMT,
                             CKM_XMSSMT_KEY_PAIR_GEN, 0x01UL);
}

static void *p11prov_xmss_gen(void *genctx, OSSL_CALLBACK *cb_fn,
                              void *cb_arg)
{
    struct key_generator *ctx = (struct key_generator *)genctx;
    void *key;
    CK_RV ret;
    CK_ULONG param_set;

#define XMSS_PUBKEY_TMPL_SIZE 3
    CK_ATTRIBUTE pubkey_template[XMSS_PUBKEY_TMPL_SIZE + COMMON_TMPL_SIZE] = {
        { CKA_TOKEN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_VERIFY, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_PARAMETER_SET, NULL, sizeof(CK_ULONG) },
    };
#define XMSS_PRIVKEY_TMPL_SIZE 4
    CK_ATTRIBUTE privkey_template[XMSS_PRIVKEY_TMPL_SIZE + COMMON_TMPL_SIZE] = {
        { CKA_TOKEN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_PRIVATE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_SENSITIVE, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
        { CKA_SIGN, DISCARD_CONST(&val_true), sizeof(CK_BBOOL) },
    };
    int pubtsize = XMSS_PUBKEY_TMPL_SIZE;
    int privtsize = XMSS_PRIVKEY_TMPL_SIZE;

    P11PROV_debug("xmss gen %p %p %p", ctx, cb_fn, cb_arg);

    param_set = ctx->data.xmss.param_set;
    pubkey_template[2].pValue = &param_set;

    ret = p11prov_common_gen(ctx, pubkey_template, privkey_template, pubtsize,
                             privtsize, cb_fn, cb_arg, &key);
    if (ret != CKR_OK) {
        P11PROV_raise(ctx->provctx, ret, "xmss Key generation failed");
        return NULL;
    }
    return key;
}

static const OSSL_PARAM *p11prov_xmss_gen_settable_params(void *genctx,
                                                            void *provctx)
{
    static OSSL_PARAM p11prov_xmss_params[] = {
        OSSL_PARAM_utf8_string(P11PROV_PARAM_URI, NULL, 0),
        OSSL_PARAM_END,
    };
    return p11prov_xmss_params;
}

static int xmss_import_int(void *keydata, int selection,
                           const OSSL_PARAM params[], CK_KEY_TYPE type)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    CK_OBJECT_CLASS class = CK_UNAVAILABLE_INFORMATION;
    CK_RV rv;

    P11PROV_debug("xmss import %p (type=%lu)", key, type);

    if (!key) {
        return RET_OSSL_ERR;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        class = CKO_PRIVATE_KEY;
    } else if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        class = CKO_PUBLIC_KEY;
    } else if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) {
        class = CKO_DOMAIN_PARAMETERS;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        const OSSL_PARAM *p;
        p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
        if (!p) {
            /* not really a private key */
            class = CKO_PUBLIC_KEY;
        }
    }

    /* param_set not threaded through import here (mirrors sig/hss.c's own
     * keymgmt) -- the key's own wire format is self-describing (RFC 8391:
     * a 4-byte oid prefix precedes the core key material), so the actual
     * parameter set is recoverable from CKA_VALUE itself if ever needed,
     * same reasoning hss_parse_pubkey_top_level() already established for
     * HSS's own self-describing wire format. */
    rv = p11prov_obj_import_key(key, type, class, 0, params);
    if (rv != CKR_OK) {
        return RET_OSSL_ERR;
    }
    return RET_OSSL_OK;
}

static int p11prov_xmss_import(void *keydata, int selection,
                               const OSSL_PARAM params[])
{
    return xmss_import_int(keydata, selection, params, CKK_XMSS);
}

static int p11prov_xmssmt_import(void *keydata, int selection,
                                 const OSSL_PARAM params[])
{
    return xmss_import_int(keydata, selection, params, CKK_XMSSMT);
}

static const OSSL_PARAM *p11prov_xmss_import_types(int selection)
{
    static const OSSL_PARAM p11prov_xmss_imp_key_types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END,
    };
    P11PROV_debug("xmss import types");
    if (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) {
        return p11prov_xmss_imp_key_types;
    }
    return NULL;
}

static const OSSL_PARAM *p11prov_xmssmt_import_types(int selection)
{
    return p11prov_xmss_import_types(selection);
}

static int xmss_export_int(void *keydata, int selection, OSSL_CALLBACK *cb_fn,
                           void *cb_arg, CK_KEY_TYPE type)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    P11PROV_CTX *ctx = p11prov_obj_get_prov_ctx(key);
    CK_OBJECT_CLASS class = p11prov_obj_get_class(key);

    P11PROV_debug("xmss export %p, selection=%d (type=%lu)", keydata,
                  selection, type);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    if (p11prov_ctx_allow_export(ctx) & DISALLOW_EXPORT_PUBLIC) {
        return RET_OSSL_ERR;
    }

    if ((class == CKO_PUBLIC_KEY) || (selection & ~(PUBLIC_PARAMS)) == 0) {
        return p11prov_obj_export_public_key(key, type, true, false, cb_fn,
                                             cb_arg);
    }

    return RET_OSSL_ERR;
}

static int p11prov_xmss_export(void *keydata, int selection,
                               OSSL_CALLBACK *cb_fn, void *cb_arg)
{
    return xmss_export_int(keydata, selection, cb_fn, cb_arg, CKK_XMSS);
}

static int p11prov_xmssmt_export(void *keydata, int selection,
                                 OSSL_CALLBACK *cb_fn, void *cb_arg)
{
    return xmss_export_int(keydata, selection, cb_fn, cb_arg, CKK_XMSSMT);
}

static const OSSL_PARAM *p11prov_xmss_export_types(int selection)
{
    static const OSSL_PARAM p11prov_xmss_exp_key_types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_END,
    };
    P11PROV_debug("xmss export types");
    if (selection == OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        return p11prov_xmss_exp_key_types;
    }
    return NULL;
}

static const OSSL_PARAM *p11prov_xmssmt_export_types(int selection)
{
    return p11prov_xmss_export_types(selection);
}

static int xmss_get_params_int(void *keydata, OSSL_PARAM params[],
                                bool is_mt)
{
    P11PROV_OBJ *key = (P11PROV_OBJ *)keydata;
    OSSL_PARAM *p;
    int ret;

    P11PROV_debug("xmss get params %p (is_mt=%d)", keydata, is_mt);

    if (key == NULL) {
        return RET_OSSL_ERR;
    }

    /* Same CKA_VALUE-on-public-half / walk-to-associated-public-object
     * fallback as sig/hss.c's own keymgmt -- see that file's identical
     * comment. */
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p) {
        P11PROV_OBJ *pub_obj = key;
        CK_ATTRIBUTE *pub = p11prov_obj_get_attr(key, CKA_VALUE);
        if (!pub && p11prov_obj_get_class(key) == CKO_PRIVATE_KEY) {
            P11PROV_OBJ *assoc = p11prov_obj_get_associated(key);
            if (assoc) {
                pub_obj = assoc;
                pub = p11prov_obj_get_attr(pub_obj, CKA_VALUE);
            }
        }
        if (pub) {
            ret = OSSL_PARAM_set_int(p, (int)(pub->ulValueLen * 8));
            if (ret != RET_OSSL_OK) {
                return ret;
            }
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p) {
        ret = OSSL_PARAM_set_int(p, (int)xmss_sig_size_for_key(key, is_mt));
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST);
    if (p) {
        /* XMSS/XMSS^MT is hash-internal (RFC 8391) — no external digest. */
        ret = OSSL_PARAM_set_utf8_string(p, "");
        if (ret != RET_OSSL_OK) {
            return ret;
        }
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY);
    if (p) {
        CK_ATTRIBUTE *pub;

        if (p->data_type != OSSL_PARAM_OCTET_STRING) {
            return RET_OSSL_ERR;
        }
        pub = p11prov_obj_get_attr(key, CKA_VALUE);
        if (!pub) {
            return RET_OSSL_ERR;
        }

        p->return_size = pub->ulValueLen;
        if (p->data) {
            if (p->data_size < pub->ulValueLen) {
                return RET_OSSL_ERR;
            }
            memcpy(p->data, pub->pValue, pub->ulValueLen);
            p->data_size = pub->ulValueLen;
        }
    }

    return RET_OSSL_OK;
}

static int p11prov_xmss_get_params(void *keydata, OSSL_PARAM params[])
{
    return xmss_get_params_int(keydata, params, false);
}

static int p11prov_xmssmt_get_params(void *keydata, OSSL_PARAM params[])
{
    return xmss_get_params_int(keydata, params, true);
}

static const OSSL_PARAM *p11prov_xmss_gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
        OSSL_PARAM_END,
    };
    return params;
}

const OSSL_DISPATCH p11prov_xmss_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(xmss, NEW, new),
    DISPATCH_KEYMGMT_ELEM(xmss, GEN_INIT, gen_init),
    DISPATCH_KEYMGMT_ELEM(xmss, GEN, gen),
    DISPATCH_KEYMGMT_ELEM(common, GEN_CLEANUP, gen_cleanup),
    DISPATCH_KEYMGMT_ELEM(common, GEN_SET_PARAMS, gen_set_params),
    DISPATCH_KEYMGMT_ELEM(xmss, GEN_SETTABLE_PARAMS, gen_settable_params),
    DISPATCH_KEYMGMT_ELEM(xmss, LOAD, load),
    DISPATCH_KEYMGMT_ELEM(xmss, FREE, free),
    DISPATCH_KEYMGMT_ELEM(xmss, HAS, has),
    DISPATCH_KEYMGMT_ELEM(xmss, MATCH, match),
    DISPATCH_KEYMGMT_ELEM(xmss, IMPORT, import),
    DISPATCH_KEYMGMT_ELEM(xmss, IMPORT_TYPES, import_types),
    DISPATCH_KEYMGMT_ELEM(xmss, EXPORT, export),
    DISPATCH_KEYMGMT_ELEM(xmss, EXPORT_TYPES, export_types),
    DISPATCH_KEYMGMT_ELEM(xmss, GET_PARAMS, get_params),
    DISPATCH_KEYMGMT_ELEM(xmss, GETTABLE_PARAMS, gettable_params),
    { 0, NULL },
};

const OSSL_DISPATCH p11prov_xmssmt_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(xmssmt, NEW, new),
    DISPATCH_KEYMGMT_ELEM(xmssmt, GEN_INIT, gen_init),
    DISPATCH_KEYMGMT_ELEM(xmss, GEN, gen),
    DISPATCH_KEYMGMT_ELEM(common, GEN_CLEANUP, gen_cleanup),
    DISPATCH_KEYMGMT_ELEM(common, GEN_SET_PARAMS, gen_set_params),
    DISPATCH_KEYMGMT_ELEM(xmss, GEN_SETTABLE_PARAMS, gen_settable_params),
    DISPATCH_KEYMGMT_ELEM(xmssmt, LOAD, load),
    DISPATCH_KEYMGMT_ELEM(xmssmt, FREE, free),
    DISPATCH_KEYMGMT_ELEM(xmssmt, HAS, has),
    DISPATCH_KEYMGMT_ELEM(xmssmt, MATCH, match),
    DISPATCH_KEYMGMT_ELEM(xmssmt, IMPORT, import),
    DISPATCH_KEYMGMT_ELEM(xmssmt, IMPORT_TYPES, import_types),
    DISPATCH_KEYMGMT_ELEM(xmssmt, EXPORT, export),
    DISPATCH_KEYMGMT_ELEM(xmssmt, EXPORT_TYPES, export_types),
    DISPATCH_KEYMGMT_ELEM(xmssmt, GET_PARAMS, get_params),
    DISPATCH_KEYMGMT_ELEM(xmss, GETTABLE_PARAMS, gettable_params),
    { 0, NULL },
};

DISPATCH_KEYMGMT_FN(hkdf, new);
DISPATCH_KEYMGMT_FN(hkdf, free);
DISPATCH_KEYMGMT_FN(hkdf, query_operation_name);
DISPATCH_KEYMGMT_FN(hkdf, has);

const void *p11prov_hkdf_static_ctx = NULL;

static void *p11prov_hkdf_new(void *provctx)
{
    P11PROV_CTX *ctx = (P11PROV_CTX *)provctx;
    CK_RV ret;

    P11PROV_debug("hkdf keymgmt new");

    ret = p11prov_ctx_status(ctx);
    if (ret != CKR_OK) {
        return NULL;
    }

    return (void *)&p11prov_hkdf_static_ctx;
}

static void p11prov_hkdf_free(void *kdfdata)
{
    P11PROV_debug("hkdf keymgmt free %p", kdfdata);

    if (kdfdata != &p11prov_hkdf_static_ctx) {
        P11PROV_debug("Invalid HKDF Keymgmt context: %p != %p", kdfdata,
                      &p11prov_hkdf_static_ctx);
    }
}

static const char *p11prov_hkdf_query_operation_name(int operation_id)
{
    P11PROV_debug("hkdf keymgmt query op name %d", operation_id);

    return P11PROV_NAME_HKDF;
}

static int p11prov_hkdf_has(const void *kdfdata, int selection)
{
    P11PROV_debug("hkdf keymgmt has");
    if (kdfdata != &p11prov_hkdf_static_ctx) {
        P11PROV_debug("Invalid HKDF Keymgmt context: %p != %p", kdfdata,
                      &p11prov_hkdf_static_ctx);
        return RET_OSSL_ERR;
    }
    return RET_OSSL_OK;
}

const OSSL_DISPATCH p11prov_hkdf_keymgmt_functions[] = {
    DISPATCH_KEYMGMT_ELEM(hkdf, NEW, new),
    DISPATCH_KEYMGMT_ELEM(hkdf, FREE, free),
    DISPATCH_KEYMGMT_ELEM(hkdf, QUERY_OPERATION_NAME, query_operation_name),
    DISPATCH_KEYMGMT_ELEM(hkdf, HAS, has),
    { 0, NULL },
};
