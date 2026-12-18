/*
 * sshd_wasm_main.c — Privsep-free sshd entry point for WASM build.
 *
 * OpenSSH's real sshd_main() calls fork(), useradd, PAM, PTY allocation,
 * and setuid — none of which exist in WASM.  This replacement:
 *
 *   1. Initialises softhsmv3 PKCS#11 via the static C_GetFunctionList path.
 *   2. Loads the host key object handle from token (CKA_ID = "sshd-host-key").
 *   3. Runs a single SSH transport handshake over the SAB socket shim:
 *        SSH_MSG_KEXINIT  →  ML-KEM-768 + X25519 hybrid KEX  →  SSH_MSG_NEWKEYS
 *        →  SSH_MSG_USERAUTH_REQUEST (publickey, ssh-mldsa-65)
 *        →  SSH_MSG_USERAUTH_SUCCESS
 *   4. Posts "WASM demo: authentication successful — shell unavailable" to the
 *      client, then sends SSH_MSG_DISCONNECT.
 *   5. Exits; the JS worker receives the "done" message and updates the UI.
 *
 * Guarded by -DWASM_SSHD_MAIN; the native sshd build is unaffected.
 *
 * NOTE: This file replaces the linker-level sshd_main() symbol via:
 *   -Wl,--wrap,sshd_main (Emscripten LDFLAGS in build-wasm.sh)
 * The original sshd_main is still compiled but never called.
 */

#ifdef WASM_OPENSSH
#ifdef WASM_SSHD_MAIN

#include "includes.h"
#include <emscripten.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <pwd.h>

/* softhsmv3 PKCS#11 — statically linked */
#include "pkcs11.h"
extern CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR);

/* SM2: OpenSSH KEX driver headers. These pull <sys/queue.h>; resolved because this
 * shim is now compiled via the Makefile's .c.o rule (same CFLAGS as packet.o), not a
 * standalone emcc. ssh_api.c is the privsep-free single-process embedding of the KEX
 * state machine (mirrors regress/unittests/kex/test_kex.c). */
#include "ssh_api.h"
#include "sshkey.h"
#include "ssherr.h"
#include "kex.h"
#include "myproposal.h"
#include "ssh-pkcs11.h"   /* pkcs11_add_provider — SM3 host key from the token */
#include "packet.h"       /* sshpkt_* — SM4 userauth exchange */
#include "sshbuf.h"
#include "ssh2.h"         /* SSH2_MSG_USERAUTH_REQUEST / _SUCCESS */

/* WASM: the PKCS#11 provider is STATICALLY linked (no .so to nlist/mmap-scan), so
 * route OpenSSH's lib_contains_symbol() pre-check (misc.c) to an always-OK stub via
 * -Wl,--wrap,lib_contains_symbol. dlopen()/dlsym() are handled by pkcs11_static.c. */
int __wrap_lib_contains_symbol(const char *path, const char *s) { (void)path; (void)s; return 0; }

/* NOTE: getpwnam/getpwuid stubs removed — emscripten musl already provides them
 * (they collided: wasm-ld "duplicate symbol"). SM1 never calls them; if SM2's auth
 * path needs a fake pw entry, reintroduce via -Wl,--wrap,getpwnam, not a strong def. */

/* ── JS callback: emit handshake event to UI ─────────────────────────────── */
EM_JS(void, wasm_emit_event, (const char *type, const char *payload), {
    if (typeof Module.onHandshakeEvent === 'function') {
        Module.onHandshakeEvent(UTF8ToString(type), UTF8ToString(payload));
    }
});

/* ── softhsmv3 PKCS#11 (statically linked) ───────────────────────────────── */
static CK_FUNCTION_LIST *g_p11      = NULL;
static CK_SESSION_HANDLE  g_session = CK_INVALID_HANDLE;
static CK_SLOT_ID         g_slot    = 0;
static CK_OBJECT_HANDLE   g_host_key = CK_INVALID_HANDLE;

/* ML-DSA constants — confirmed against src/lib/pkcs11 headers; guards are belt-and-suspenders. */
#ifndef CKM_ML_DSA_KEY_PAIR_GEN
#define CKM_ML_DSA_KEY_PAIR_GEN 0x0000001cUL
#endif
#ifndef CKM_ML_DSA
#define CKM_ML_DSA 0x0000001dUL
#endif
#ifndef CKK_ML_DSA
#define CKK_ML_DSA 0x0000004aUL
#endif

/* SLH-DSA constants — confirmed against src/lib/pkcs11/pkcs11t.h. */
#ifndef CKM_SLH_DSA_KEY_PAIR_GEN
#define CKM_SLH_DSA_KEY_PAIR_GEN 0x0000002dUL
#endif
#ifndef CKM_SLH_DSA
#define CKM_SLH_DSA 0x0000002eUL
#endif
#ifndef CKK_SLH_DSA
#define CKK_SLH_DSA 0x0000004bUL
#endif
#ifndef CKA_PARAMETER_SET
#define CKA_PARAMETER_SET 0x0000061dUL
#endif
#ifndef CKP_ML_DSA_44
#define CKP_ML_DSA_44 0x00000001UL
#endif
#ifndef CKP_ML_DSA_65
#define CKP_ML_DSA_65 0x00000002UL
#endif
#ifndef CKP_ML_DSA_87
#define CKP_ML_DSA_87 0x00000003UL
#endif
#ifndef CKP_SLH_DSA_SHA2_128S
#define CKP_SLH_DSA_SHA2_128S 0x00000001UL
#endif
#ifndef CKP_SLH_DSA_SHAKE_128S
#define CKP_SLH_DSA_SHAKE_128S 0x00000002UL
#endif
#ifndef CKP_SLH_DSA_SHA2_128F
#define CKP_SLH_DSA_SHA2_128F 0x00000003UL
#endif
#ifndef CKP_SLH_DSA_SHAKE_128F
#define CKP_SLH_DSA_SHAKE_128F 0x00000004UL
#endif
#ifndef CKP_SLH_DSA_SHA2_256S
#define CKP_SLH_DSA_SHA2_256S 0x00000009UL
#endif
#ifndef CKP_SLH_DSA_SHAKE_256S
#define CKP_SLH_DSA_SHAKE_256S 0x0000000aUL
#endif
#ifndef CKP_SLH_DSA_SHA2_256F
#define CKP_SLH_DSA_SHA2_256F 0x0000000bUL
#endif
#ifndef CKP_SLH_DSA_SHAKE_256F
#define CKP_SLH_DSA_SHAKE_256F 0x0000000cUL
#endif
#ifndef CKF_TOKEN_INITIALIZED
#define CKF_TOKEN_INITIALIZED 0x00000400UL
#endif
#ifndef CKU_SO
#define CKU_SO 0UL
#endif

#define SM1_SO_PIN   "12345678"
#define SM1_USER_PIN "1234"

/* EC / ECDSA constants (classical host-key profile). Values from PKCS#11 v3.2
 * pkcs11t.h; guards are belt-and-suspenders for header drift. */
#ifndef CKK_EC
#define CKK_EC 0x00000003UL
#endif
#ifndef CKM_EC_KEY_PAIR_GEN
#define CKM_EC_KEY_PAIR_GEN 0x00001040UL
#endif
#ifndef CKM_ECDSA
#define CKM_ECDSA 0x00001041UL
#endif
#ifndef CKK_EC_EDWARDS
#define CKK_EC_EDWARDS 0x00000040UL
#endif
#ifndef CKM_EC_EDWARDS_KEY_PAIR_GEN
#define CKM_EC_EDWARDS_KEY_PAIR_GEN 0x00001055UL
#endif
#ifndef CKM_EDDSA
#define CKM_EDDSA 0x00001057UL
#endif
/* DER OID for Ed25519 (1.3.101.112) -- one of the two CKA_EC_PARAMS forms OpenSSH's
 * own pkcs11_fetch_ed25519_pubkey accepts. */
static const CK_BYTE EC_PARAMS_ED25519[] = { 0x06, 0x03, 0x2b, 0x65, 0x70 };
/* CKA_ID of the Ed25519 half of a composite key: host id || ".ed25519" (must match
 * P11_COMPOSITE_ED25519_ID_SUFFIX in patches/apply_mldsa_patches.py). */
static const CK_BYTE COMPOSITE_ED_ID[] = {
    's','s','h','d','-','h','o','s','t','-','k','e','y','.','e','d','2','5','5','1','9'
};
/* Composite signature domain separation (ssh-mldsa-eddsa.c). */
#define SM_COMPSIG_PREFIX "CompositeAlgorithmSignatures2025"
#define SM_COMPSIG_LABEL  "COMPSIG-MLDSA44-Ed25519-SHA512"
/* DER OID for prime256v1 / NIST P-256 (1.2.840.10045.3.1.7). */
static const CK_BYTE EC_PARAMS_P256[] = {
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
};

/* ── Host-key profile table ──────────────────────────────────────────────────
 * One entry per host-key algorithm this demo can provision + sign with,
 * covering all 3 ML-DSA and all 8 SLH-DSA parameter sets this connector
 * implements (see patches/ssh-mldsa.c / patches/ssh-slhdsa.c for the byte-size
 * citations), plus the classical ECDSA P-256 comparison profile. Selected at
 * runtime via set_handshake_config(); mirrors the table in
 * patches/apply_mldsa_patches.py's PKCS11_CONSTANTS block and
 * native_paramsweep_test.c one-for-one. */
enum { FAMILY_ECDSA = 0, FAMILY_MLDSA = 1, FAMILY_SLHDSA = 2, FAMILY_COMPOSITE = 3 };
struct hostkey_variant {
    const char *hostalg;    /* SSH wire algorithm name */
    int         family;     /* FAMILY_ECDSA / FAMILY_MLDSA / FAMILY_SLHDSA */
    CK_ULONG    keygen_mech;
    CK_ULONG    sign_mech;
    CK_ULONG    paramset;   /* CKP_*, unused for FAMILY_ECDSA */
    int         sshkey_type;/* KEY_MLDSA_44 etc, or KEY_ECDSA */
};

static const struct hostkey_variant HOSTKEY_VARIANTS[] = {
    { "ecdsa-sha2-nistp256",    FAMILY_ECDSA,  CKM_EC_KEY_PAIR_GEN,      CKM_ECDSA,   0,                       KEY_ECDSA },
    { "ssh-mldsa-44",           FAMILY_MLDSA,  CKM_ML_DSA_KEY_PAIR_GEN,  CKM_ML_DSA,  CKP_ML_DSA_44,           KEY_MLDSA_44 },
    { "ssh-mldsa-65",           FAMILY_MLDSA,  CKM_ML_DSA_KEY_PAIR_GEN,  CKM_ML_DSA,  CKP_ML_DSA_65,           KEY_MLDSA_65 },
    { "ssh-mldsa-87",           FAMILY_MLDSA,  CKM_ML_DSA_KEY_PAIR_GEN,  CKM_ML_DSA,  CKP_ML_DSA_87,           KEY_MLDSA_87 },
    { "ssh-slh-dsa-sha2-128s",  FAMILY_SLHDSA, CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKP_SLH_DSA_SHA2_128S,   KEY_SLH_DSA_SHA2_128S },
    { "ssh-slh-dsa-sha2-128f",  FAMILY_SLHDSA, CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKP_SLH_DSA_SHA2_128F,   KEY_SLH_DSA_SHA2_128F },
    { "ssh-slh-dsa-shake-128s", FAMILY_SLHDSA, CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKP_SLH_DSA_SHAKE_128S,  KEY_SLH_DSA_SHAKE_128S },
    { "ssh-slh-dsa-shake-128f", FAMILY_SLHDSA, CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKP_SLH_DSA_SHAKE_128F,  KEY_SLH_DSA_SHAKE_128F },
    { "ssh-slh-dsa-sha2-256s",  FAMILY_SLHDSA, CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKP_SLH_DSA_SHA2_256S,   KEY_SLH_DSA_SHA2_256S },
    { "ssh-slh-dsa-sha2-256f",  FAMILY_SLHDSA, CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKP_SLH_DSA_SHA2_256F,   KEY_SLH_DSA_SHA2_256F },
    { "ssh-slh-dsa-shake-256s", FAMILY_SLHDSA, CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKP_SLH_DSA_SHAKE_256S,  KEY_SLH_DSA_SHAKE_256S },
    { "ssh-slh-dsa-shake-256f", FAMILY_SLHDSA, CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKP_SLH_DSA_SHAKE_256F,  KEY_SLH_DSA_SHAKE_256F },
    /* Stock OpenSSH 10.6 composite (draft-ietf-sshm-composite-sigs). On the token it
     * is TWO key pairs (ML-DSA-44 + Ed25519, paired by this connector's CKA_ID
     * convention -- see patches/apply_mldsa_patches.py); keygen_mech/sign_mech/paramset
     * describe the ML-DSA-44 component. */
    { "ssh-mldsa44-ed25519",    FAMILY_COMPOSITE, CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA, CKP_ML_DSA_44,          KEY_MLDSA44_ED25519 },
};
#define N_HOSTKEY_VARIANTS (sizeof(HOSTKEY_VARIANTS) / sizeof(HOSTKEY_VARIANTS[0]))

static const struct hostkey_variant *
hostkey_variant_by_name(const char *name) {
    size_t i;
    for (i = 0; i < N_HOSTKEY_VARIANTS; i++)
        if (strcmp(HOSTKEY_VARIANTS[i].hostalg, name) == 0)
            return &HOSTKEY_VARIANTS[i];
    return NULL;
}

/* ── Handshake config (set from JS via set_handshake_config before __wrap_main) ──
 * Selects the KEX and the host-key profile. Defaults reproduce the original
 * hardcoded PQC run (mlkem768x25519-sha256 + ssh-mldsa-65). */
static char g_cfg_kex[64]     = "mlkem768x25519-sha256";
static char g_cfg_hostalg[40] = "ssh-mldsa-65";
static const struct hostkey_variant *g_cfg_variant = &HOSTKEY_VARIANTS[2]; /* ssh-mldsa-65 */

EMSCRIPTEN_KEEPALIVE
void set_handshake_config(const char *kex, const char *hostalg) {
    if (kex && *kex)     { strncpy(g_cfg_kex, kex, sizeof g_cfg_kex - 1);
                           g_cfg_kex[sizeof g_cfg_kex - 1] = '\0'; }
    if (hostalg && *hostalg) { strncpy(g_cfg_hostalg, hostalg, sizeof g_cfg_hostalg - 1);
                               g_cfg_hostalg[sizeof g_cfg_hostalg - 1] = '\0'; }
    g_cfg_variant = hostkey_variant_by_name(g_cfg_hostalg);
    if (g_cfg_variant == NULL) {
        wasm_emit_event("error", "unknown hostalg; defaulting to ssh-mldsa-65");
        g_cfg_variant = &HOSTKEY_VARIANTS[2];
        strncpy(g_cfg_hostalg, "ssh-mldsa-65", sizeof g_cfg_hostalg - 1);
        g_cfg_hostalg[sizeof g_cfg_hostalg - 1] = '\0';
    }
}

static void emit_rv(const char *ctx, CK_RV rv) {
    char buf[96];
    snprintf(buf, sizeof buf, "%s rv=0x%lx", ctx, (unsigned long)rv);
    wasm_emit_event("error", buf);
}

/* Bring up softhsm in this WASM instance: init lib + token, set PINs, USER login. */
static int pkcs11_bootstrap(void) {
    CK_RV rv;
    CK_FUNCTION_LIST *p11 = NULL;
    rv = C_GetFunctionList(&p11);
    if (rv != CKR_OK) { emit_rv("C_GetFunctionList", rv); return -1; }
    g_p11 = p11;

    rv = p11->C_Initialize(NULL_PTR);
    if (rv != CKR_OK && rv != CKR_CRYPTOKI_ALREADY_INITIALIZED) { emit_rv("C_Initialize", rv); return -1; }

    CK_SLOT_ID slots[16]; CK_ULONG nslots = 16;
    rv = p11->C_GetSlotList(CK_FALSE, slots, &nslots);
    if (rv != CKR_OK || nslots == 0) { emit_rv("C_GetSlotList", rv); return -1; }
    { char b[48]; snprintf(b, sizeof b, "{\"slots\":%lu}", (unsigned long)nslots); wasm_emit_event("slots", b); }

    CK_UTF8CHAR label[32];
    memset(label, ' ', sizeof label);
    memcpy(label, "pqc-sshd", 8);
    rv = p11->C_InitToken(slots[0], (CK_UTF8CHAR_PTR)SM1_SO_PIN, strlen(SM1_SO_PIN), label);
    if (rv != CKR_OK) { emit_rv("C_InitToken", rv); return -1; }

    /* Re-enumerate; pick the first INITIALIZED token slot (softhsm-wasm may renumber). */
    nslots = 16;
    rv = p11->C_GetSlotList(CK_FALSE, slots, &nslots);
    if (rv != CKR_OK) { emit_rv("C_GetSlotList(2)", rv); return -1; }
    int found = 0;
    for (CK_ULONG i = 0; i < nslots; i++) {
        CK_TOKEN_INFO ti;
        if (p11->C_GetTokenInfo(slots[i], &ti) == CKR_OK && (ti.flags & CKF_TOKEN_INITIALIZED)) {
            g_slot = slots[i]; found = 1; break;
        }
    }
    if (!found) { wasm_emit_event("error", "no initialized slot after C_InitToken"); return -1; }
    { char b[48]; snprintf(b, sizeof b, "{\"slot\":%lu}", (unsigned long)g_slot); wasm_emit_event("slot", b); }

    rv = p11->C_OpenSession(g_slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &g_session);
    if (rv != CKR_OK) { emit_rv("C_OpenSession", rv); return -1; }
    rv = p11->C_Login(g_session, CKU_SO, (CK_UTF8CHAR_PTR)SM1_SO_PIN, strlen(SM1_SO_PIN));
    if (rv != CKR_OK) { emit_rv("C_Login(SO)", rv); return -1; }
    rv = p11->C_InitPIN(g_session, (CK_UTF8CHAR_PTR)SM1_USER_PIN, strlen(SM1_USER_PIN));
    if (rv != CKR_OK) { emit_rv("C_InitPIN", rv); return -1; }
    rv = p11->C_Logout(g_session);
    if (rv != CKR_OK) { emit_rv("C_Logout", rv); return -1; }
    rv = p11->C_Login(g_session, CKU_USER, (CK_UTF8CHAR_PTR)SM1_USER_PIN, strlen(SM1_USER_PIN));
    if (rv != CKR_OK) { emit_rv("C_Login(USER)", rv); return -1; }

    wasm_emit_event("token_ready", "token initialized + USER logged in");
    return 0;
}

/* Provision a host key (CKA_ID="sshd-host-key") into the open token, in the
 * profile selected by g_cfg_variant (any of the 11 PQC parameter sets in
 * HOSTKEY_VARIANTS, or classical ECDSA P-256). */
static int sm1_provision(void) {
    CK_OBJECT_CLASS pub_cls  = CKO_PUBLIC_KEY;
    CK_OBJECT_CLASS priv_cls = CKO_PRIVATE_KEY;
    CK_BBOOL        yes       = CK_TRUE;
    CK_BBOOL        no        = CK_FALSE;
    static const CK_BYTE host_id[] = { 's','s','h','d','-','h','o','s','t','-','k','e','y' };

    /* Key-type-specific bits, taken from the selected variant. */
    CK_KEY_TYPE  kt;
    CK_ULONG     pset = g_cfg_variant->paramset;
    CK_MECHANISM gen;
    const char  *trace_key = g_cfg_variant->hostalg;
    long         trace_mech = (long)g_cfg_variant->keygen_mech;

    /* Pub/priv templates are built per family below (ML-DSA/SLH-DSA use
     * CKA_PARAMETER_SET; ECDSA uses CKA_EC_PARAMS). */
    CK_ATTRIBUTE pub_tmpl[6];
    CK_ATTRIBUTE priv_tmpl[7];
    CK_ULONG npub, npriv;

    gen.mechanism = g_cfg_variant->keygen_mech; gen.pParameter = NULL_PTR; gen.ulParameterLen = 0;

    if (g_cfg_variant->family == FAMILY_ECDSA) {
        kt = CKK_EC;
        CK_ATTRIBUTE p[] = {
            { CKA_CLASS,     &pub_cls, sizeof pub_cls },
            { CKA_KEY_TYPE,  &kt,      sizeof kt      },
            { CKA_TOKEN,     &yes,     sizeof yes     },
            { CKA_VERIFY,    &yes,     sizeof yes     },
            { CKA_EC_PARAMS, (void*)EC_PARAMS_P256, sizeof EC_PARAMS_P256 },
            { CKA_ID,        (void*)host_id, sizeof host_id },
        };
        memcpy(pub_tmpl, p, sizeof p); npub = 6;
    } else {
        /* FAMILY_COMPOSITE provisions its ML-DSA-44 half here; the Ed25519 half follows. */
        kt = (g_cfg_variant->family == FAMILY_SLHDSA) ? CKK_SLH_DSA : CKK_ML_DSA;
        CK_ATTRIBUTE p[] = {
            { CKA_CLASS,         &pub_cls, sizeof pub_cls },
            { CKA_KEY_TYPE,      &kt,      sizeof kt      },
            { CKA_TOKEN,         &yes,     sizeof yes     },
            { CKA_VERIFY,        &yes,     sizeof yes     },
            { CKA_PARAMETER_SET, &pset,    sizeof pset    },
            { CKA_ID,            (void*)host_id, sizeof host_id },
        };
        memcpy(pub_tmpl, p, sizeof p); npub = 6;
    }
    {
        CK_ATTRIBUTE pr[] = {
            { CKA_CLASS,       &priv_cls, sizeof priv_cls },
            { CKA_KEY_TYPE,    &kt,       sizeof kt       },
            { CKA_TOKEN,       &yes,      sizeof yes      },
            { CKA_PRIVATE,     &yes,      sizeof yes      },
            { CKA_SIGN,        &yes,      sizeof yes      },
            { CKA_EXTRACTABLE, &no,       sizeof no       },
            { CKA_ID,          (void*)host_id, sizeof host_id },
        };
        memcpy(priv_tmpl, pr, sizeof pr); npriv = 7;
    }

    CK_OBJECT_HANDLE hPub = CK_INVALID_HANDLE, hPriv = CK_INVALID_HANDLE;
    CK_RV rv = g_p11->C_GenerateKeyPair(g_session, &gen, pub_tmpl, npub, priv_tmpl, npriv,
        &hPub, &hPriv);
    if (rv != CKR_OK) { emit_rv("C_GenerateKeyPair", rv); return -1; }
    /* PKCS#11 trace: the host keypair is generated ON the token (shim-direct call,
     * so it isn't seen by the provider-path tap in pkcs11_static.c — emit it here). */
    { char b[96]; snprintf(b, sizeof b,
        "{\"op\":\"C_GenerateKeyPair\",\"mech\":%ld,\"key\":\"%s\"}", trace_mech, trace_key);
      wasm_emit_event("pkcs11", b); }
    if (g_cfg_variant->family == FAMILY_COMPOSITE) {
        /* Second key pair of the composite: Ed25519, CKA_ID = host id || ".ed25519". */
        CK_KEY_TYPE  ekt = CKK_EC_EDWARDS;
        CK_MECHANISM egen = { CKM_EC_EDWARDS_KEY_PAIR_GEN, NULL_PTR, 0 };
        CK_ATTRIBUTE epub[] = {
            { CKA_CLASS,     &pub_cls, sizeof pub_cls },
            { CKA_KEY_TYPE,  &ekt,     sizeof ekt     },
            { CKA_TOKEN,     &yes,     sizeof yes     },
            { CKA_VERIFY,    &yes,     sizeof yes     },
            { CKA_EC_PARAMS, (void*)EC_PARAMS_ED25519, sizeof EC_PARAMS_ED25519 },
            { CKA_ID,        (void*)COMPOSITE_ED_ID, sizeof COMPOSITE_ED_ID },
        };
        CK_ATTRIBUTE epriv[] = {
            { CKA_CLASS,       &priv_cls, sizeof priv_cls },
            { CKA_KEY_TYPE,    &ekt,      sizeof ekt      },
            { CKA_TOKEN,       &yes,      sizeof yes      },
            { CKA_PRIVATE,     &yes,      sizeof yes      },
            { CKA_SIGN,        &yes,      sizeof yes      },
            { CKA_EXTRACTABLE, &no,       sizeof no       },
            { CKA_ID,          (void*)COMPOSITE_ED_ID, sizeof COMPOSITE_ED_ID },
        };
        CK_OBJECT_HANDLE ePub = CK_INVALID_HANDLE, ePriv = CK_INVALID_HANDLE;
        rv = g_p11->C_GenerateKeyPair(g_session, &egen, epub, 6, epriv, 7, &ePub, &ePriv);
        if (rv != CKR_OK) { emit_rv("C_GenerateKeyPair(ed25519)", rv); return -1; }
        { char b[112]; snprintf(b, sizeof b,
            "{\"op\":\"C_GenerateKeyPair\",\"mech\":%ld,\"key\":\"%s (Ed25519 half)\"}",
            (long)CKM_EC_EDWARDS_KEY_PAIR_GEN, trace_key);
          wasm_emit_event("pkcs11", b); }
        wasm_emit_event("provisioned",
            "{\"key\":\"sshd-host-key\",\"second_key\":\"sshd-host-key.ed25519\",\"token_keys\":2}");
        return 0;
    }
    wasm_emit_event("provisioned", "{\"key\":\"sshd-host-key\"}");
    return 0;
}

/* Find the private host key by CKA_ID -> g_host_key. */
static int pkcs11_find_host_key(void) {
    CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
    static const CK_BYTE host_id[] = { 's','s','h','d','-','h','o','s','t','-','k','e','y' };
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &cls, sizeof cls },
        { CKA_ID,    (void*)host_id, sizeof host_id },
    };
    CK_ULONG count = 0;
    g_p11->C_FindObjectsInit(g_session, tmpl, 2);
    g_p11->C_FindObjects(g_session, &g_host_key, 1, &count);
    g_p11->C_FindObjectsFinal(g_session);
    if (count == 0) { wasm_emit_event("error", "host key not found on token"); return -1; }
    wasm_emit_event("pkcs11_ready", "host key found on token");
    return 0;
}

/* SM1 proof: one single-part C_Sign with the token host key (mechanism per the
 * selected host-key profile). For ECDSA the input is a 32-byte digest; for
 * ML-DSA and SLH-DSA (both pure signature schemes) it is the message itself. */
static int sm1_prove_sign_composite(void);
static int sm1_prove_sign(void) {
    if (g_cfg_variant->family == FAMILY_COMPOSITE) return sm1_prove_sign_composite();
    CK_MECHANISM_TYPE sign_mech = (g_cfg_variant->family == FAMILY_ECDSA) ? CKM_ECDSA
        : (CK_MECHANISM_TYPE)g_cfg_variant->sign_mech;
    CK_MECHANISM mech = { sign_mech, NULL_PTR, 0 };
    CK_BYTE data[32]; memset(data, 0xA5, sizeof data);
    CK_RV rv = g_p11->C_SignInit(g_session, &mech, g_host_key);
    if (rv != CKR_OK) { emit_rv("C_SignInit", rv); return -1; }
    CK_ULONG slen = 0;
    rv = g_p11->C_Sign(g_session, data, sizeof data, NULL_PTR, &slen);
    if (rv != CKR_OK) { emit_rv("C_Sign(size)", rv); return -1; }
    CK_BYTE *sig = (CK_BYTE *)malloc(slen ? slen : 1);
    rv = g_p11->C_Sign(g_session, data, sizeof data, sig, &slen);
    if (rv != CKR_OK) { free(sig); emit_rv("C_Sign", rv); return -1; }
    char buf[64]; snprintf(buf, sizeof buf, "{\"sig_len\":%lu}", (unsigned long)slen);
    wasm_emit_event("host_key_sign", buf);
    free(sig);
    return 0;
}

/* SM1 proof for the composite profile: one C_Sign per token key over the same M'
 * the real signer uses (prefix || label || 0x00 || 64-byte digest stand-in), ML-DSA-44
 * with the composite label as its context, then Ed25519. Reports the two raw lengths
 * and their sum (the composite signature is their concatenation). */
static int sm1_prove_sign_composite(void) {
    CK_BYTE mprime[sizeof(SM_COMPSIG_PREFIX) - 1 + sizeof(SM_COMPSIG_LABEL) - 1 + 1 + 64];
    size_t off = 0;
    memcpy(mprime + off, SM_COMPSIG_PREFIX, sizeof(SM_COMPSIG_PREFIX) - 1); off += sizeof(SM_COMPSIG_PREFIX) - 1;
    memcpy(mprime + off, SM_COMPSIG_LABEL, sizeof(SM_COMPSIG_LABEL) - 1);   off += sizeof(SM_COMPSIG_LABEL) - 1;
    mprime[off++] = 0;
    memset(mprime + off, 0xA5, 64); off += 64;

    /* PKCS#11 v3.2 CK_SIGN_ADDITIONAL_CONTEXT; declared locally because the pkcs11.h
     * this file compiles against is OpenSSH's bundled pre-v3.2 header. Layout from
     * src/lib/pkcs11/pkcs11t.h. */
    struct { CK_ULONG hedgeVariant; CK_BYTE *pContext; CK_ULONG ulContextLen; } ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.hedgeVariant = 0; /* CKH_HEDGE_PREFERRED */
    ctx.pContext = (CK_BYTE *)SM_COMPSIG_LABEL;
    ctx.ulContextLen = sizeof(SM_COMPSIG_LABEL) - 1;
    CK_MECHANISM m1 = { CKM_ML_DSA, &ctx, sizeof ctx };
    CK_BYTE sig1[4096]; CK_ULONG l1 = sizeof sig1;
    CK_RV rv = g_p11->C_SignInit(g_session, &m1, g_host_key);
    if (rv != CKR_OK) { emit_rv("C_SignInit(ML-DSA-44 half)", rv); return -1; }
    rv = g_p11->C_Sign(g_session, mprime, off, sig1, &l1);
    if (rv != CKR_OK) { emit_rv("C_Sign(ML-DSA-44 half)", rv); return -1; }

    CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &cls, sizeof cls },
        { CKA_ID,    (void*)COMPOSITE_ED_ID, sizeof COMPOSITE_ED_ID },
    };
    CK_OBJECT_HANDLE ed = CK_INVALID_HANDLE; CK_ULONG count = 0;
    g_p11->C_FindObjectsInit(g_session, tmpl, 2);
    g_p11->C_FindObjects(g_session, &ed, 1, &count);
    g_p11->C_FindObjectsFinal(g_session);
    if (count == 0) { wasm_emit_event("error", "Ed25519 half of composite host key not found on token"); return -1; }
    CK_MECHANISM m2 = { CKM_EDDSA, NULL_PTR, 0 };
    CK_BYTE sig2[128]; CK_ULONG l2 = sizeof sig2;
    rv = g_p11->C_SignInit(g_session, &m2, ed);
    if (rv != CKR_OK) { emit_rv("C_SignInit(Ed25519 half)", rv); return -1; }
    rv = g_p11->C_Sign(g_session, mprime, off, sig2, &l2);
    if (rv != CKR_OK) { emit_rv("C_Sign(Ed25519 half)", rv); return -1; }

    char buf[128]; snprintf(buf, sizeof buf,
        "{\"sig_len\":%lu,\"mldsa_sig_len\":%lu,\"ed25519_sig_len\":%lu,\"sign_calls\":2}",
        (unsigned long)(l1 + l2), (unsigned long)l1, (unsigned long)l2);
    wasm_emit_event("host_key_sign", buf);
    return 0;
}

/* ── SM2: in-process mlkem768x25519 KEX to NEWKEYS ────────────────────────────
 * Mirrors regress/unittests/kex/test_kex.c (do_send_and_receive / run_kex): drive a
 * real OpenSSH client + server in ONE process via ssh_api.c, pumping framed output
 * from one side into the other's input until both reach NEWKEYS. SM2 uses an IN-MEMORY
 * ML-DSA-65 host key (sshkey_generate); SM3 swaps the server's sign to PKCS#11 C_Sign. */
static int sm2_pump(struct ssh *from, struct ssh *to) {
    u_char type;
    for (;;) {
        int r = ssh_packet_next(from, &type);              /* ssh_api.c:255 */
        if (r != 0) { emit_rv("ssh_packet_next", (CK_RV)r); return -1; }
        if (type != 0) return 0;                            /* delivered a msg; let caller swap sides */
        size_t len; const u_char *buf = ssh_output_ptr(from, &len);   /* ssh_api.c:313 */
        if (len == 0) return 0;
        if ((r = ssh_output_consume(from, len)) != 0 ||
            (r = ssh_input_append(to, buf, len)) != 0) { emit_rv("pump io", (CK_RV)r); return -1; }
    }
}

/* Move all queued output bytes from one side's transport into the other's input. */
static void deliver_all(struct ssh *from, struct ssh *to) {
    size_t len;
    const u_char *buf;
    while ((buf = ssh_output_ptr(from, &len)) != NULL && len > 0) {
        ssh_input_append(to, buf, len);
        ssh_output_consume(from, len);
    }
}

/* SM4 (Option b): real publickey userauth to USERAUTH_SUCCESS.
 * REAL OpenSSH: the RFC 4252 signed-data format, the signature (sshkey_sign ->
 * pkcs11_sign_mldsa -> C_Sign; user key never leaves the token), and the verify
 * (sshkey_verify). DRIVEN here (not auth2.c's loop, which needs PAM/privsep/accounts
 * that don't exist in a browser): the request/success message orchestration and a
 * minimal "is this the authorized key" accept policy. SERVICE_REQUEST is skipped
 * (no crypto value); the same token key is used for the user role as the host role. */
static int do_userauth(struct ssh *client, struct ssh *server, struct sshkey *authkey) {
    struct sshbuf *b = NULL;
    u_char *sig = NULL, *pkblob = NULL, *rsig = NULL, have_sig = 0, type = 0;
    size_t slen = 0, pklen = 0, rsiglen = 0, skip = 0;
    char *user = NULL, *service = NULL, *method = NULL, *alg = NULL;
    struct sshkey *recv_key = NULL;
    int r, g, ret = -1;
    const char *U = "pqcuser", *SVC = "ssh-connection", *M = "publickey", *A = g_cfg_hostalg;

    if ((b = sshbuf_new()) == NULL) { wasm_emit_event("error", "userauth sshbuf_new"); return -1; }

    /* client: assemble the signed data exactly as sshconnect2.c does, sign via C_Sign. */
    if ((r = sshbuf_put_stringb(b, client->kex->session_id)) != 0) { emit_rv("ua put session_id", (CK_RV)r); goto out; }
    skip = sshbuf_len(b);
    if ((r = sshbuf_put_u8(b, SSH2_MSG_USERAUTH_REQUEST)) != 0 ||
        (r = sshbuf_put_cstring(b, U)) != 0 ||
        (r = sshbuf_put_cstring(b, SVC)) != 0 ||
        (r = sshbuf_put_cstring(b, M)) != 0 ||
        (r = sshbuf_put_u8(b, 1)) != 0 ||
        (r = sshbuf_put_cstring(b, A)) != 0 ||
        (r = sshkey_puts(authkey, b)) != 0) { emit_rv("ua assemble", (CK_RV)r); goto out; }
    if ((r = sshkey_sign(authkey, &sig, &slen, sshbuf_ptr(b), sshbuf_len(b),
        A, NULL, NULL, client->compat)) != 0) { emit_rv("ua sshkey_sign", (CK_RV)r); goto out; }
    { char e[64]; snprintf(e, sizeof e, "{\"user_sig_len\":%zu}", slen); wasm_emit_event("user_key_sign", e); }
    if ((r = sshbuf_put_string(b, sig, slen)) != 0) { emit_rv("ua append sig", (CK_RV)r); goto out; }
    if ((r = sshbuf_consume(b, skip + 1)) != 0) { emit_rv("ua consume", (CK_RV)r); goto out; }
    if ((r = sshpkt_start(client, SSH2_MSG_USERAUTH_REQUEST)) != 0 ||
        (r = sshpkt_putb(client, b)) != 0 ||
        (r = sshpkt_send(client)) != 0) { emit_rv("ua send request", (CK_RV)r); goto out; }
    deliver_all(client, server);

    /* server: receive USERAUTH_REQUEST, verify the signature with real sshkey_verify. */
    for (g = 0; g < 8; g++) { if ((r = ssh_packet_next(server, &type)) != 0) { emit_rv("ua srv next", (CK_RV)r); goto out; } if (type != 0) break; }
    if (type != SSH2_MSG_USERAUTH_REQUEST) { char e[48]; snprintf(e, sizeof e, "{\"got_type\":%d}", type); wasm_emit_event("error", e); goto out; }
    if ((r = sshpkt_get_cstring(server, &user, NULL)) != 0 ||
        (r = sshpkt_get_cstring(server, &service, NULL)) != 0 ||
        (r = sshpkt_get_cstring(server, &method, NULL)) != 0 ||
        (r = sshpkt_get_u8(server, &have_sig)) != 0 ||
        (r = sshpkt_get_cstring(server, &alg, NULL)) != 0 ||
        (r = sshpkt_get_string(server, &pkblob, &pklen)) != 0 ||
        (r = sshpkt_get_string(server, &rsig, &rsiglen)) != 0) { emit_rv("ua parse", (CK_RV)r); goto out; }
    if ((r = sshkey_from_blob(pkblob, pklen, &recv_key)) != 0) { emit_rv("ua from_blob", (CK_RV)r); goto out; }
    sshbuf_reset(b);
    if ((r = sshbuf_put_stringb(b, server->kex->session_id)) != 0 ||
        (r = sshbuf_put_u8(b, SSH2_MSG_USERAUTH_REQUEST)) != 0 ||
        (r = sshbuf_put_cstring(b, user)) != 0 ||
        (r = sshbuf_put_cstring(b, service)) != 0 ||
        (r = sshbuf_put_cstring(b, method)) != 0 ||
        (r = sshbuf_put_u8(b, 1)) != 0 ||
        (r = sshbuf_put_cstring(b, alg)) != 0 ||
        (r = sshkey_puts(recv_key, b)) != 0) { emit_rv("ua rebuild", (CK_RV)r); goto out; }
    if ((r = sshkey_verify(recv_key, rsig, rsiglen, sshbuf_ptr(b), sshbuf_len(b),
        alg, server->compat, NULL)) != 0) { emit_rv("ua sshkey_verify", (CK_RV)r); goto out; }
    if (!sshkey_equal_public(recv_key, authkey)) { wasm_emit_event("error", "ua key not authorized"); goto out; }
    { char e[120]; snprintf(e, sizeof e,
        "{\"method\":\"publickey\",\"alg\":\"%s\",\"verify\":\"sshkey_verify\"}", g_cfg_hostalg);
      wasm_emit_event("userauth_verified", e); }
    if ((r = sshpkt_start(server, SSH2_MSG_USERAUTH_SUCCESS)) != 0 ||
        (r = sshpkt_send(server)) != 0) { emit_rv("ua send success", (CK_RV)r); goto out; }
    deliver_all(server, client);

    /* client: receive USERAUTH_SUCCESS. */
    type = 0;
    for (g = 0; g < 8; g++) { if ((r = ssh_packet_next(client, &type)) != 0) { emit_rv("ua cli next", (CK_RV)r); goto out; } if (type != 0) break; }
    if (type != SSH2_MSG_USERAUTH_SUCCESS) { char e[48]; snprintf(e, sizeof e, "{\"got_type\":%d}", type); wasm_emit_event("error", e); goto out; }
    wasm_emit_event("userauth_success", "{\"user\":\"pqcuser\",\"method\":\"publickey\",\"usersign\":\"C_Sign\"}");
    ret = 0;
out:
    sshbuf_free(b); free(sig); free(pkblob); free(rsig);
    free(user); free(service); free(method); free(alg);
    sshkey_free(recv_key);
    return ret;
}

static int drive_kex(void) {
    struct ssh *client = NULL, *server = NULL;
    struct sshkey **keys = NULL, *hostkey = NULL, *pub = NULL;
    char **labels = NULL;
    struct kex_params kp;
    char *base[PROPOSAL_MAX] = { KEX_CLIENT };
    int nkeys, i, r;

    /* SM3 (the crux): fetch the TOKEN's ML-DSA-65 host key as a PKCS#11-backed (EXT)
     * sshkey via OpenSSH's REAL provider path (pkcs11_add_provider -> dlopen-static
     * shim -> softhsm). The server's KEX host-key signature then runs through OpenSSH's
     * own sshkey_sign -> pkcs11_sign -> pkcs11_sign_mldsa -> C_Sign: the private key
     * never leaves the token. Provider id "softhsm" matches the dlopen-static shim. */
    /* MUST run before pkcs11_add_provider: it TAILQ_INIT()s pkcs11_providers/pkcs11_keys.
     * Without it the registry head is zeroed; the record-key INSERT writes through a NULL
     * tqh_last — which segfaults on native but silently corrupts in WASM (address 0 is
     * writable), leaving the list empty so pkcs11_lookup_key fails at sign time. */
    pkcs11_init(0);
    nkeys = pkcs11_add_provider("softhsm", SM1_USER_PIN, &keys, &labels);
    if (nkeys <= 0) { emit_rv("pkcs11_add_provider", (CK_RV)(long)nkeys); return -1; }
    { char b[48]; snprintf(b, sizeof b, "{\"nkeys\":%d}", nkeys); wasm_emit_event("provider", b); }
    /* Pick the host key matching the configured profile. */
    int want_type = g_cfg_variant->sshkey_type;
    for (i = 0; i < nkeys; i++) {
        if (keys[i] != NULL && keys[i]->type == want_type) { hostkey = keys[i]; break; }
    }
    if (hostkey == NULL) { wasm_emit_event("error", "configured host key not returned by token"); return -1; }
    if ((r = sshkey_from_private(hostkey, &pub)) != 0) { emit_rv("sshkey_from_private", (CK_RV)r); return -1; }

    memset(&kp, 0, sizeof kp);
    memcpy(kp.proposal, base, sizeof base);
    kp.proposal[PROPOSAL_KEX_ALGS] = g_cfg_kex;
    kp.proposal[PROPOSAL_SERVER_HOST_KEY_ALGS] = g_cfg_hostalg;

    if ((r = ssh_init(&client, 0, &kp)) != 0) { emit_rv("ssh_init(client)", (CK_RV)r); return -1; }
    if ((r = ssh_init(&server, 1, &kp)) != 0) { emit_rv("ssh_init(server)", (CK_RV)r); return -1; }
    if ((r = ssh_add_hostkey(server, hostkey)) != 0) { emit_rv("ssh_add_hostkey(server)", (CK_RV)r); return -1; }
    if ((r = ssh_add_hostkey(client, pub)) != 0)     { emit_rv("ssh_add_hostkey(client)", (CK_RV)r); return -1; }

    { char b[160]; snprintf(b, sizeof b,
        "{\"kex\":\"%s\",\"hostkey\":\"%s\",\"sign\":\"C_Sign\"}", g_cfg_kex, g_cfg_hostalg);
      wasm_emit_event("kex_start", b); }
    int guard = 0;
    while ((!server->kex->done || !client->kex->done) && guard++ < 64) {
        if (sm2_pump(server, client) != 0) return -1;
        if (sm2_pump(client, server) != 0) return -1;
    }
    if (server->kex->done && client->kex->done) {
        /* Server reached NEWKEYS: its exchange-hash signature was produced by the token's
         * C_Sign and verified by the client under the host public key. */
        /* kex_negotiated / hostkey_negotiated are read back from OpenSSH's own
         * negotiation result (server->kex), not echoed from the config. */
        { char b[256]; snprintf(b, sizeof b,
            "{\"server\":1,\"client\":1,\"hostsign\":\"C_Sign\","
            "\"kex_negotiated\":\"%s\",\"hostkey_negotiated\":\"%s\",\"token_sign_calls\":%d}",
            server->kex->name ? server->kex->name : "",
            server->kex->hostkey_alg ? server->kex->hostkey_alg : "",
            g_cfg_variant->family == FAMILY_COMPOSITE ? 2 : 1);
          wasm_emit_event("newkeys", b); }
        /* SM4: continue into real publickey userauth. Same token key serves the user role
         * (its signature also via C_Sign), proving BOTH host- and user-auth are HSM-backed. */
        return do_userauth(client, server, hostkey);
    }
    wasm_emit_event("error", "kex did not converge");
    return -1;
}

/* ── Privsep-free WASM entry: wraps main() (sshd.c:1287; no `sshd_main` symbol). ──
 * SM1: bring up softhsm in-instance, provision an ML-DSA-65 host key, prove ONE C_Sign.
 * SM2: drive a real in-process mlkem768x25519 handshake to NEWKEYS (in-memory host key).
 * The native main() is reachable as __real_main() but never called (it fork/execv's). */
int __wrap_main(int argc, char **argv) {
    (void)argc; (void)argv;

    wasm_emit_event("start", "sshd WASM starting");
    if (pkcs11_bootstrap() != 0)     return 1;   /* SM1: init token + SO/USER login */
    if (sm1_provision() != 0)        return 1;   /* SM1: ML-DSA-65 host key on the token */
    if (pkcs11_find_host_key() != 0) return 1;
    if (sm1_prove_sign() != 0)       return 1;   /* SM1: prove one direct C_Sign */
    /* Finalize our bootstrap session: OpenSSH's pkcs11_add_provider runs its own
     * C_Initialize and treats CKR_CRYPTOKI_ALREADY_INITIALIZED as fatal. The file-backed
     * token (objectstore.backend=file) persists the provisioned host key across finalize. */
    if (g_p11) g_p11->C_Finalize(NULL_PTR);
    if (drive_kex() != 0)            return 1;   /* SM3 KEX host-sign + SM4 userauth via C_Sign */
    wasm_emit_event("done", "{\"connection_ok\":true,\"note\":\"SM4 ok\"}");
    return 0;
}

#endif /* WASM_SSHD_MAIN */
#endif /* WASM_OPENSSH */
