/*
 * Copyright (c) 2010 SURFnet bv
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
 * GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER
 * IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR
 * OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
 * IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*****************************************************************************
 OSSLClassicMcEliece.cpp

 Classic McEliece (BSI TR-02102-1 §2.4.2) KEM implementation, backed by the
 pure-Rust classic-mceliece-multi crate through a four-function C ABI
 (rust/mceliece-capi, pqc_mceliece.h) — see OSSLClassicMcEliece.h for why (no
 OpenSSL-EVP route exists). Replaced liboqs on 2026-12-18.
 *****************************************************************************/

#include "config.h"
#include "log.h"
#include "OSSLClassicMcEliece.h"
#include "ClassicMcElieceParameters.h"
#include "ClassicMcEliecePublicKey.h"
#include "OSSLClassicMcElieceKeyPair.h"
#include "OSSLClassicMcEliecePublicKey.h"
#include "OSSLClassicMcEliecePrivateKey.h"
#include "../vendor_mechanisms.h"
// ─── Sign / Verify / Encrypt / Decrypt / deriveKey (not applicable) ─────────
// Classic McEliece is a KEM; none of these operations are meaningful for it.
// Unconditional (not guarded by WITH_MCELIECE_RUST): these bodies never call the
// Rust code, so a build without it (Emscripten, D-4, or -DWITH_MCELIECE_RUST=OFF)
// still links OSSLClassicMcEliece, which OSSLCryptoFactory instantiates
// unconditionally.
bool OSSLClassicMcEliece::sign(PrivateKey* /*pk*/, const ByteString& /*data*/,
                     ByteString& /*sig*/, const AsymMech::Type /*mech*/,
                     const void* /*param*/, const size_t /*paramLen*/)
{
	ERROR_MSG("Classic McEliece does not support signing");
	return false;
}

bool OSSLClassicMcEliece::signInit(PrivateKey* /*pk*/, const AsymMech::Type /*mech*/,
                          const void* /*param*/, const size_t /*paramLen*/)
{
	ERROR_MSG("Classic McEliece does not support signing");
	return false;
}

bool OSSLClassicMcEliece::signUpdate(const ByteString& /*data*/)
{
	ERROR_MSG("Classic McEliece does not support signing");
	return false;
}

bool OSSLClassicMcEliece::signFinal(ByteString& /*sig*/)
{
	ERROR_MSG("Classic McEliece does not support signing");
	return false;
}

bool OSSLClassicMcEliece::verify(PublicKey* /*pk*/, const ByteString& /*data*/,
                       const ByteString& /*sig*/, const AsymMech::Type /*mech*/,
                       const void* /*param*/, const size_t /*paramLen*/)
{
	ERROR_MSG("Classic McEliece does not support verification");
	return false;
}

bool OSSLClassicMcEliece::verifyInit(PublicKey* /*pk*/, const AsymMech::Type /*mech*/,
                            const void* /*param*/, const size_t /*paramLen*/)
{
	ERROR_MSG("Classic McEliece does not support verification");
	return false;
}

bool OSSLClassicMcEliece::verifyUpdate(const ByteString& /*data*/)
{
	ERROR_MSG("Classic McEliece does not support verification");
	return false;
}

bool OSSLClassicMcEliece::verifyFinal(const ByteString& /*sig*/)
{
	ERROR_MSG("Classic McEliece does not support verification");
	return false;
}

bool OSSLClassicMcEliece::encrypt(PublicKey* /*pk*/, const ByteString& /*data*/,
                         ByteString& /*enc*/, const AsymMech::Type /*pad*/)
{
	ERROR_MSG("Classic McEliece does not support encryption");
	return false;
}

bool OSSLClassicMcEliece::decrypt(PrivateKey* /*pk*/, const ByteString& /*enc*/,
                         ByteString& /*data*/, const AsymMech::Type /*pad*/)
{
	ERROR_MSG("Classic McEliece does not support decryption");
	return false;
}

bool OSSLClassicMcEliece::deriveKey(SymmetricKey** /*ppKey*/, PublicKey* /*pub*/, PrivateKey* /*priv*/)
{
	ERROR_MSG("Classic McEliece does not support key derivation (use encapsulate/decapsulate)");
	return false;
}


#ifdef WITH_MCELIECE_RUST
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include "pqc_mceliece.h"
#endif

// ─── parameter-set mapping ──────────────────────────────────────────────────

// Map a CKP_CLASSIC_MCELIECE_* value to the id the Rust C ABI
// (rust/mceliece-capi/include/pqc_mceliece.h) uses, or -1.
/*static*/ int OSSLClassicMcEliece::paramSetToCapiId(CK_ULONG ps)
{
	switch (ps)
	{
		case CKP_CLASSIC_MCELIECE_348864:   return 0;
		case CKP_CLASSIC_MCELIECE_348864F:  return 1;
		case CKP_CLASSIC_MCELIECE_460896:   return 2;
		case CKP_CLASSIC_MCELIECE_460896F:  return 3;
		case CKP_CLASSIC_MCELIECE_6688128:  return 4;
		case CKP_CLASSIC_MCELIECE_6688128F: return 5;
		case CKP_CLASSIC_MCELIECE_6960119:  return 6;
		case CKP_CLASSIC_MCELIECE_6960119F: return 7;
		case CKP_CLASSIC_MCELIECE_8192128:  return 8;
		case CKP_CLASSIC_MCELIECE_8192128F: return 9;
		default:                            return -1;
	}
}

#ifdef WITH_MCELIECE_RUST
namespace {

// Randomness for the Rust implementation: the same OpenSSL DRBG (RAND_bytes)
// every other C++ engine KEM draws from (the ML-KEM EVP paths use it
// internally, and OSSLRNG::generateRandom calls it directly, including its
// ACVP override). Returns 0 on success, as pqc_mceliece_rng_fn requires.
int drbgFill(void* /*ctx*/, uint8_t* buf, size_t len)
{
	while (len > 0)
	{
		const int chunk = len > 0x40000000 ? 0x40000000 : (int)len;
		if (RAND_bytes(buf, chunk) != 1) return 1;
		buf += chunk;
		len -= (size_t)chunk;
	}
	return 0;
}

} // anonymous namespace

// ─── KEM operations ───────────────────────────────────────────────────────────

bool OSSLClassicMcEliece::encapsulate(PublicKey* publicKey,
                                       ByteString& ciphertext,
                                       ByteString& sharedSecret)
{
	if (!publicKey->isOfType(OSSLClassicMcEliecePublicKey::type))
	{
		ERROR_MSG("Invalid key type supplied for Classic McEliece encapsulate");
		return false;
	}

	ClassicMcEliecePublicKey* pk = (ClassicMcEliecePublicKey*)publicKey;
	const int set = paramSetToCapiId(pk->getParameterSet());
	pqc_mceliece_sizes_t sz;
	if (set < 0 || pqc_mceliece_sizes(set, &sz) != PQC_MCELIECE_OK)
	{
		ERROR_MSG("Unknown Classic McEliece parameter set %lu", pk->getParameterSet());
		return false;
	}

	const ByteString& pkBytes = pk->getValue();
	if (pkBytes.size() != sz.public_key)
	{
		ERROR_MSG("Classic McEliece public key length mismatch: have %lu, expected %zu",
		          (unsigned long)pkBytes.size(), sz.public_key);
		return false;
	}

	ciphertext.resize(sz.ciphertext);
	sharedSecret.resize(sz.shared_secret);

	int rv = pqc_mceliece_encaps(set, &ciphertext[0], ciphertext.size(),
	                             &sharedSecret[0], sharedSecret.size(),
	                             pkBytes.const_byte_str(), pkBytes.size(),
	                             drbgFill, NULL);
	if (rv != PQC_MCELIECE_OK)
	{
		ERROR_MSG("pqc_mceliece_encaps failed for parameter set %d (code %d)", set, rv);
		ciphertext.wipe();
		sharedSecret.wipe();
		return false;
	}

	return true;
}

bool OSSLClassicMcEliece::decapsulate(PrivateKey* privateKey,
                                       const ByteString& ciphertext,
                                       ByteString& sharedSecret)
{
	if (!privateKey->isOfType(OSSLClassicMcEliecePrivateKey::type))
	{
		ERROR_MSG("Invalid key type supplied for Classic McEliece decapsulate");
		return false;
	}

	ClassicMcEliecePrivateKey* sk = (ClassicMcEliecePrivateKey*)privateKey;
	const int set = paramSetToCapiId(sk->getParameterSet());
	pqc_mceliece_sizes_t sz;
	if (set < 0 || pqc_mceliece_sizes(set, &sz) != PQC_MCELIECE_OK)
	{
		ERROR_MSG("Unknown Classic McEliece parameter set %lu", sk->getParameterSet());
		return false;
	}

	const ByteString& skBytes = sk->getValue();
	if (skBytes.size() != sz.secret_key)
	{
		ERROR_MSG("Classic McEliece secret key length mismatch: have %lu, expected %zu",
		          (unsigned long)skBytes.size(), sz.secret_key);
		return false;
	}
	if (ciphertext.size() != sz.ciphertext)
	{
		ERROR_MSG("Classic McEliece ciphertext length mismatch: have %lu, expected %zu",
		          (unsigned long)ciphertext.size(), sz.ciphertext);
		return false;
	}

	sharedSecret.resize(sz.shared_secret);

	// Implicit rejection is Classic McEliece's own design: a bit-flipped but
	// well-sized ciphertext returns success with a wrong-looking secret, not an
	// error. A non-success return here is a genuine failure (bad lengths that
	// slipped the checks above, or an internal error) and never yields a secret.
	int rv = pqc_mceliece_decaps(set, &sharedSecret[0], sharedSecret.size(),
	                             ciphertext.const_byte_str(), ciphertext.size(),
	                             skBytes.const_byte_str(), skBytes.size());
	if (rv != PQC_MCELIECE_OK)
	{
		ERROR_MSG("pqc_mceliece_decaps failed for parameter set %d (code %d)", set, rv);
		sharedSecret.wipe();
		return false;
	}

	return true;
}

// ─── Key factory ─────────────────────────────────────────────────────────────

bool OSSLClassicMcEliece::generateKeyPair(AsymmetricKeyPair** ppKeyPair,
                                           AsymmetricParameters* parameters, RNG* /*rng*/)
{
	if (ppKeyPair == NULL || parameters == NULL) return false;

	if (!parameters->areOfType(ClassicMcElieceParameters::type))
	{
		ERROR_MSG("Invalid parameters supplied for Classic McEliece key generation");
		return false;
	}

	ClassicMcElieceParameters* params = (ClassicMcElieceParameters*)parameters;
	CK_ULONG ps = params->getParameterSet();
	const int set = paramSetToCapiId(ps);
	pqc_mceliece_sizes_t sz;
	if (set < 0 || pqc_mceliece_sizes(set, &sz) != PQC_MCELIECE_OK)
	{
		ERROR_MSG("Unknown Classic McEliece parameter set %lu", ps);
		return false;
	}

	ByteString pkBytes, skBytes;
	pkBytes.resize(sz.public_key);
	skBytes.resize(sz.secret_key);

	int rv = pqc_mceliece_keypair(set, &pkBytes[0], pkBytes.size(),
	                              &skBytes[0], skBytes.size(), drbgFill, NULL);
	if (rv != PQC_MCELIECE_OK)
	{
		ERROR_MSG("pqc_mceliece_keypair failed for parameter set %d (code %d)", set, rv);
		pkBytes.wipe();
		skBytes.wipe();
		return false;
	}

	OSSLClassicMcElieceKeyPair* kp = new OSSLClassicMcElieceKeyPair();
	((ClassicMcEliecePublicKey*)kp->getPublicKey())->setParameterSet(ps);
	((ClassicMcEliecePublicKey*)kp->getPublicKey())->setValue(pkBytes);
	((ClassicMcEliecePrivateKey*)kp->getPrivateKey())->setParameterSet(ps);
	((ClassicMcEliecePrivateKey*)kp->getPrivateKey())->setValue(skBytes);
	skBytes.wipe();

	*ppKeyPair = kp;
	return true;
}

#else // !WITH_MCELIECE_RUST

// Built without WITH_MCELIECE_RUST (-DWITH_MCELIECE_RUST=OFF, and always under
// Emscripten, D-4): the engine does not advertise Classic McEliece
// (SoftHSM_slots.cpp leaves the two mechanisms out of its table), so these
// three bodies are never reached through PKCS#11; they exist so the class stays
// well-formed (AsymAlgo::CLASSICMCELIECE is still a valid enum value and
// OSSLCryptoFactory::getAsymmetricAlgorithm still instantiates the class).

bool OSSLClassicMcEliece::encapsulate(PublicKey* /*publicKey*/,
                                       ByteString& /*ciphertext*/,
                                       ByteString& /*sharedSecret*/)
{
	ERROR_MSG("Classic McEliece unavailable: built without WITH_MCELIECE_RUST");
	return false;
}

bool OSSLClassicMcEliece::decapsulate(PrivateKey* /*privateKey*/,
                                       const ByteString& /*ciphertext*/,
                                       ByteString& /*sharedSecret*/)
{
	ERROR_MSG("Classic McEliece unavailable: built without WITH_MCELIECE_RUST");
	return false;
}

bool OSSLClassicMcEliece::generateKeyPair(AsymmetricKeyPair** /*ppKeyPair*/,
                                           AsymmetricParameters* /*parameters*/, RNG* /*rng*/)
{
	ERROR_MSG("Classic McEliece unavailable: built without WITH_MCELIECE_RUST");
	return false;
}

#endif // WITH_MCELIECE_RUST

// ─── The rest of the key factory needs no Rust code at all — always compiled ─

unsigned long OSSLClassicMcEliece::getMinKeySize()
{
	// Public-key BYTES (not bits — matches C_GetMechanismInfo's convention
	// for this mechanism family, see SoftHSM_slots.cpp; unlike OSSLMLKEM's
	// getMinKeySize/getMaxKeySize, which report security-strength bits
	// on this same pair of virtuals — a pre-existing inconsistency in this
	// engine this class deliberately does not repeat).
	return 261120;  // mceliece348864
}

unsigned long OSSLClassicMcEliece::getMaxKeySize()
{
	return 1357824;  // mceliece8192128 / mceliece8192128f
}

bool OSSLClassicMcEliece::reconstructKeyPair(AsymmetricKeyPair** ppKeyPair, ByteString& serialisedData)
{
	if (ppKeyPair == NULL || serialisedData.size() == 0) return false;

	ByteString dPub  = ByteString::chainDeserialise(serialisedData);
	ByteString dPriv = ByteString::chainDeserialise(serialisedData);

	OSSLClassicMcElieceKeyPair* kp = new OSSLClassicMcElieceKeyPair();
	bool rv = true;
	if (!((ClassicMcEliecePublicKey*)kp->getPublicKey())->deserialise(dPub))    rv = false;
	if (!((ClassicMcEliecePrivateKey*)kp->getPrivateKey())->deserialise(dPriv)) rv = false;
	if (!rv) { delete kp; return false; }
	*ppKeyPair = kp;
	return true;
}

bool OSSLClassicMcEliece::reconstructPublicKey(PublicKey** ppPublicKey, ByteString& serialisedData)
{
	if (ppPublicKey == NULL || serialisedData.size() == 0) return false;
	OSSLClassicMcEliecePublicKey* pub = new OSSLClassicMcEliecePublicKey();
	if (!pub->deserialise(serialisedData)) { delete pub; return false; }
	*ppPublicKey = pub;
	return true;
}

bool OSSLClassicMcEliece::reconstructPrivateKey(PrivateKey** ppPrivateKey, ByteString& serialisedData)
{
	if (ppPrivateKey == NULL || serialisedData.size() == 0) return false;
	OSSLClassicMcEliecePrivateKey* priv = new OSSLClassicMcEliecePrivateKey();
	if (!priv->deserialise(serialisedData)) { delete priv; return false; }
	*ppPrivateKey = priv;
	return true;
}

bool OSSLClassicMcEliece::reconstructParameters(AsymmetricParameters** ppParams, ByteString& serialisedData)
{
	if (ppParams == NULL || serialisedData.size() == 0) return false;
	ClassicMcElieceParameters* params = new ClassicMcElieceParameters();
	if (!params->deserialise(serialisedData)) { delete params; return false; }
	*ppParams = params;
	return true;
}

PublicKey* OSSLClassicMcEliece::newPublicKey()
{
	return (PublicKey*) new OSSLClassicMcEliecePublicKey();
}

PrivateKey* OSSLClassicMcEliece::newPrivateKey()
{
	return (PrivateKey*) new OSSLClassicMcEliecePrivateKey();
}

AsymmetricParameters* OSSLClassicMcEliece::newParameters()
{
	return (AsymmetricParameters*) new ClassicMcElieceParameters();
}
