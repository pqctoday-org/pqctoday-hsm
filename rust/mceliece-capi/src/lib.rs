// SPDX-License-Identifier: AGPL-3.0-only
//! C ABI over `classic-mceliece-multi` for the C++ engine (header:
//! `include/pqc_mceliece.h`). Every function validates every length against
//! the parameter set's sizes before touching memory, never panics across the
//! boundary, and zeroises secret material it handled.
//!
//! Randomness is supplied by the caller through a callback, so the C++ engine
//! keeps drawing from its own OpenSSL DRBG and this crate has no OS-RNG
//! dependency.

use classic_mceliece_multi::{
    mceliece348864, mceliece348864f, mceliece460896, mceliece460896f, mceliece6688128,
    mceliece6688128f, mceliece6960119, mceliece6960119f, mceliece8192128, mceliece8192128f,
    Ciphertext, ParameterSet, PublicKey, SecretKey,
};
use core::ffi::{c_int, c_void};
use rand::{CryptoRng, Error as RandError, RngCore};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use zeroize::Zeroize;

pub const PQC_MCELIECE_OK: c_int = 0;
pub const PQC_MCELIECE_ERR_PARAM_SET: c_int = -1;
pub const PQC_MCELIECE_ERR_ARGUMENT: c_int = -2;
pub const PQC_MCELIECE_ERR_RNG: c_int = -3;
pub const PQC_MCELIECE_ERR_INTERNAL: c_int = -4;

/// Caller-supplied randomness: fill `buf[0..len]`, return 0 on success.
pub type PqcMcelieceRngFn = unsafe extern "C" fn(ctx: *mut c_void, buf: *mut u8, len: usize) -> c_int;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PqcMcelieceSizes {
    pub public_key: usize,
    pub secret_key: usize,
    pub ciphertext: usize,
    pub shared_secret: usize,
}

/// Panic payload used to unwind out of the cipher code when the callback fails
/// (the `RngCore` trait cannot report an error from `fill_bytes`, and returning
/// zeros instead would feed predictable bytes into key generation).
struct RngFailure;

struct CallbackRng {
    f: PqcMcelieceRngFn,
    ctx: *mut c_void,
}

impl RngCore for CallbackRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if dest.is_empty() {
            return;
        }
        // SAFETY: the caller of the C function promised `f`/`ctx` are valid for
        // the duration of the call; `dest` is a valid mutable slice.
        let rc = unsafe { (self.f)(self.ctx, dest.as_mut_ptr(), dest.len()) };
        if rc != 0 {
            std::panic::resume_unwind(Box::new(RngFailure));
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

// The callback is documented as a cryptographically secure source.
impl CryptoRng for CallbackRng {}

fn set_from_id(id: c_int) -> Option<ParameterSet> {
    use ParameterSet::*;
    Some(match id {
        0 => Mceliece348864,
        1 => Mceliece348864f,
        2 => Mceliece460896,
        3 => Mceliece460896f,
        4 => Mceliece6688128,
        5 => Mceliece6688128f,
        6 => Mceliece6960119,
        7 => Mceliece6960119f,
        8 => Mceliece8192128,
        9 => Mceliece8192128f,
        _ => return None,
    })
}

fn sizes_of(set: ParameterSet) -> PqcMcelieceSizes {
    let (pk, sk, ct) = set.sizes();
    PqcMcelieceSizes { public_key: pk, secret_key: sk, ciphertext: ct, shared_secret: 32 }
}

/// Run `f`, mapping an unwind to an error code (RNG failure vs anything else).
fn guarded(f: impl FnOnce() -> c_int) -> c_int {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(rc) => rc,
        Err(payload) => {
            if payload.is::<RngFailure>() {
                PQC_MCELIECE_ERR_RNG
            } else {
                PQC_MCELIECE_ERR_INTERNAL
            }
        }
    }
}

// Per-set dispatch. `$m` is the module, called with the right const sizes.
macro_rules! dispatch {
    ($set:expr, $m:ident => $body:expr) => {
        match $set {
            ParameterSet::Mceliece348864 => { use mceliece348864 as $m; $body }
            ParameterSet::Mceliece348864f => { use mceliece348864f as $m; $body }
            ParameterSet::Mceliece460896 => { use mceliece460896 as $m; $body }
            ParameterSet::Mceliece460896f => { use mceliece460896f as $m; $body }
            ParameterSet::Mceliece6688128 => { use mceliece6688128 as $m; $body }
            ParameterSet::Mceliece6688128f => { use mceliece6688128f as $m; $body }
            ParameterSet::Mceliece6960119 => { use mceliece6960119 as $m; $body }
            ParameterSet::Mceliece6960119f => { use mceliece6960119f as $m; $body }
            ParameterSet::Mceliece8192128 => { use mceliece8192128 as $m; $body }
            ParameterSet::Mceliece8192128f => { use mceliece8192128f as $m; $body }
        }
    };
}

/// Fill `out` with the sizes of parameter set `set` (0..=9, see the header).
///
/// # Safety
/// `out` must be null or point to a writable `PqcMcelieceSizes`.
#[no_mangle]
pub unsafe extern "C" fn pqc_mceliece_sizes(set: c_int, out: *mut PqcMcelieceSizes) -> c_int {
    let Some(ps) = set_from_id(set) else { return PQC_MCELIECE_ERR_PARAM_SET };
    if out.is_null() {
        return PQC_MCELIECE_ERR_ARGUMENT;
    }
    *out = sizes_of(ps);
    PQC_MCELIECE_OK
}

/// Generate a key pair into caller buffers whose lengths must equal the set's
/// public/secret key sizes exactly.
///
/// # Safety
/// `pk`/`sk` must be writable for `pk_len`/`sk_len` bytes; `rng` must be valid
/// for the call; `rng_ctx` is passed to it unchanged.
#[no_mangle]
pub unsafe extern "C" fn pqc_mceliece_keypair(
    set: c_int,
    pk: *mut u8,
    pk_len: usize,
    sk: *mut u8,
    sk_len: usize,
    rng: Option<PqcMcelieceRngFn>,
    rng_ctx: *mut c_void,
) -> c_int {
    let Some(ps) = set_from_id(set) else { return PQC_MCELIECE_ERR_PARAM_SET };
    let sz = sizes_of(ps);
    let Some(rng) = rng else { return PQC_MCELIECE_ERR_ARGUMENT };
    if pk.is_null() || sk.is_null() || pk_len != sz.public_key || sk_len != sz.secret_key {
        return PQC_MCELIECE_ERR_ARGUMENT;
    }
    let pk_out = core::slice::from_raw_parts_mut(pk, pk_len);
    let sk_out = core::slice::from_raw_parts_mut(sk, sk_len);
    let rc = guarded(|| {
        let mut r = CallbackRng { f: rng, ctx: rng_ctx };
        dispatch!(ps, m => {
            let (p, s) = m::keypair_boxed(&mut r);
            pk_out.copy_from_slice(p.as_ref());
            sk_out.copy_from_slice(s.as_ref());
            // `s` zeroises itself on drop.
        });
        PQC_MCELIECE_OK
    });
    if rc != PQC_MCELIECE_OK {
        pk_out.zeroize();
        sk_out.zeroize();
    }
    rc
}

/// Encapsulate to `pk`; writes the ciphertext and the 32-byte shared secret.
///
/// # Safety
/// As for `pqc_mceliece_keypair`; `pk` readable for `pk_len`.
#[no_mangle]
pub unsafe extern "C" fn pqc_mceliece_encaps(
    set: c_int,
    ct: *mut u8,
    ct_len: usize,
    ss: *mut u8,
    ss_len: usize,
    pk: *const u8,
    pk_len: usize,
    rng: Option<PqcMcelieceRngFn>,
    rng_ctx: *mut c_void,
) -> c_int {
    let Some(ps) = set_from_id(set) else { return PQC_MCELIECE_ERR_PARAM_SET };
    let sz = sizes_of(ps);
    let Some(rng) = rng else { return PQC_MCELIECE_ERR_ARGUMENT };
    if ct.is_null() || ss.is_null() || pk.is_null()
        || ct_len != sz.ciphertext || ss_len != sz.shared_secret || pk_len != sz.public_key
    {
        return PQC_MCELIECE_ERR_ARGUMENT;
    }
    let ct_out = core::slice::from_raw_parts_mut(ct, ct_len);
    let ss_out = core::slice::from_raw_parts_mut(ss, ss_len);
    let pk_in = core::slice::from_raw_parts(pk, pk_len);
    let rc = guarded(|| {
        let mut r = CallbackRng { f: rng, ctx: rng_ctx };
        dispatch!(ps, m => {
            let mut arr: Box<[u8; m::CRYPTO_PUBLICKEYBYTES]> = vec![0u8; m::CRYPTO_PUBLICKEYBYTES]
                .into_boxed_slice().try_into().map_err(|_| ()).unwrap();
            arr.copy_from_slice(pk_in);
            let pub_key: PublicKey<{ m::CRYPTO_PUBLICKEYBYTES }> = PublicKey::from(arr);
            let (c, s) = m::encapsulate_boxed(&pub_key, &mut r);
            ct_out.copy_from_slice(c.as_ref());
            ss_out.copy_from_slice(s.as_ref());
        });
        PQC_MCELIECE_OK
    });
    if rc != PQC_MCELIECE_OK {
        ct_out.zeroize();
        ss_out.zeroize();
    }
    rc
}

/// Decapsulate `ct` with `sk`. Classic McEliece rejects implicitly: a corrupted
/// but well-sized ciphertext yields a wrong secret and return code 0, exactly
/// like the reference implementation; only malformed arguments return an error.
///
/// # Safety
/// `ss` writable for `ss_len`; `ct`/`sk` readable for their lengths.
#[no_mangle]
pub unsafe extern "C" fn pqc_mceliece_decaps(
    set: c_int,
    ss: *mut u8,
    ss_len: usize,
    ct: *const u8,
    ct_len: usize,
    sk: *const u8,
    sk_len: usize,
) -> c_int {
    let Some(ps) = set_from_id(set) else { return PQC_MCELIECE_ERR_PARAM_SET };
    let sz = sizes_of(ps);
    if ss.is_null() || ct.is_null() || sk.is_null()
        || ss_len != sz.shared_secret || ct_len != sz.ciphertext || sk_len != sz.secret_key
    {
        return PQC_MCELIECE_ERR_ARGUMENT;
    }
    let ss_out = core::slice::from_raw_parts_mut(ss, ss_len);
    let ct_in = core::slice::from_raw_parts(ct, ct_len);
    let sk_in = core::slice::from_raw_parts(sk, sk_len);
    let rc = guarded(|| {
        dispatch!(ps, m => {
            let mut sk_arr: Box<[u8; m::CRYPTO_SECRETKEYBYTES]> = vec![0u8; m::CRYPTO_SECRETKEYBYTES]
                .into_boxed_slice().try_into().map_err(|_| ()).unwrap();
            sk_arr.copy_from_slice(sk_in);
            let secret: SecretKey<{ m::CRYPTO_SECRETKEYBYTES }> = SecretKey::from(sk_arr); // zeroises on drop
            let mut c_arr = [0u8; m::CRYPTO_CIPHERTEXTBYTES];
            c_arr.copy_from_slice(ct_in);
            let cipher: Ciphertext<{ m::CRYPTO_CIPHERTEXTBYTES }> = Ciphertext::from(c_arr);
            let s = m::decapsulate_boxed(&cipher, &secret);
            ss_out.copy_from_slice(s.as_ref());
        });
        PQC_MCELIECE_OK
    });
    if rc != PQC_MCELIECE_OK {
        ss_out.zeroize();
    }
    rc
}

#[allow(dead_code)]
fn _unused(p: Box<dyn std::any::Any + Send>) -> ! {
    resume_unwind(p)
}
