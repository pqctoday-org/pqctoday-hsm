// SM7 smoke test (added 2026-12-18 with the OpenSSH 10.6p2 rebase): the two
// selections the rebase adds to the WASM handshake.
//
//  1. Host/user key `ssh-mldsa44-ed25519` (draft-ietf-sshm-composite-sigs,
//     stock in OpenSSH 10.6). Stock OpenSSH signs it in software; this
//     connector signs it on the token as TWO C_Sign calls (CKM_ML_DSA 0x1d
//     with the composite label as context, then CKM_EDDSA 0x1057) over two
//     token keys paired by the connector's CKA_ID convention. The signature is
//     then verified by OpenSSH's own unmodified software verifier
//     (ssh-mldsa-eddsa.c), which is what proves the token output is the real
//     wire format.
//  2. KEX `sntrup761x25519-sha512` (RFC 9941).
//
// The KEX and host-key names asserted below are read from OpenSSH's own
// negotiation result (newkeys.kex_negotiated / hostkey_negotiated), not from
// the requested config.
const path = require('path')
const assert = require('assert')
const DIST = path.join(__dirname, 'dist')

let factory = require(path.join(DIST, 'openssh-server.js'))
if (typeof factory !== 'function' && factory && typeof factory.default === 'function') {
  factory = factory.default
}

const CKM_ML_DSA = 0x1d
const CKM_EDDSA = 0x1057
// hostalg -> raw signature length
const SIG = {
  'ssh-mldsa44-ed25519': 2420 + 64,
  'ssh-mldsa-65': 3309,
  'ecdsa-sha2-nistp256': null, // DER/raw ECDSA length varies; not asserted
}

const CASES = [
  { kex: 'mlkem768x25519-sha256', hostalg: 'ssh-mldsa44-ed25519' },
  { kex: 'sntrup761x25519-sha512', hostalg: 'ssh-mldsa-65' },
  { kex: 'sntrup761x25519-sha512', hostalg: 'ssh-mldsa44-ed25519' },
  { kex: 'sntrup761x25519-sha512', hostalg: 'ecdsa-sha2-nistp256' },
  { kex: 'curve25519-sha256', hostalg: 'ssh-mldsa44-ed25519' },
]

async function runOne({ kex, hostalg }) {
  const tag = `${kex} + ${hostalg}`
  const events = []
  const Module = await factory({
    noInitialRun: true,
    locateFile: (p) => (p.endsWith('.wasm') ? path.join(DIST, 'openssh-server.wasm') : path.join(DIST, p)),
    onHandshakeEvent: (type, payload) => events.push({ type, payload }),
  })
  Module.ccall('set_handshake_config', null, ['string', 'string'], [kex, hostalg])
  let r = Module.ccall('__wrap_main', 'number', [], [], { async: true })
  if (r && typeof r.then === 'function') r = await r

  const errs = events.filter((e) => e.type === 'error').map((e) => e.payload)
  assert.strictEqual(r, 0, `${tag}: __wrap_main returned ${r}; errors: ${errs.join(' | ')}`)
  assert.strictEqual(errs.length, 0, `${tag}: error events: ${errs.join(' | ')}`)
  const one = (t) => {
    const e = events.find((x) => x.type === t)
    assert(e, `${tag}: ${t} event missing`)
    return JSON.parse(e.payload)
  }

  const nk = one('newkeys')
  assert.strictEqual(nk.kex_negotiated, kex, `${tag}: negotiated KEX was ${nk.kex_negotiated}`)
  assert.strictEqual(nk.hostkey_negotiated, hostalg, `${tag}: negotiated host key was ${nk.hostkey_negotiated}`)
  assert.strictEqual(nk.hostsign, 'C_Sign', `${tag}: host signature not via C_Sign`)
  one('userauth_verified')
  assert.strictEqual(one('userauth_success').usersign, 'C_Sign', `${tag}: user signature not via C_Sign`)

  const want = SIG[hostalg]
  if (want != null) {
    assert.strictEqual(one('host_key_sign').sig_len, want, `${tag}: wrong raw host signature length`)
    assert.strictEqual(one('user_key_sign').user_sig_len, 4 + hostalg.length + 4 + want,
      `${tag}: wrong user signature wire length`)
  }

  if (hostalg === 'ssh-mldsa44-ed25519') {
    const prov = one('provisioned')
    assert.strictEqual(prov.token_keys, 2, `${tag}: expected two token key pairs`)
    const hs = one('host_key_sign')
    assert.strictEqual(hs.mldsa_sig_len, 2420, `${tag}: ML-DSA-44 half length`)
    assert.strictEqual(hs.ed25519_sig_len, 64, `${tag}: Ed25519 half length`)
    assert.strictEqual(nk.token_sign_calls, 2, `${tag}: token_sign_calls`)
    // Provider-path PKCS#11 trace (tap in pkcs11_static.c) after kex_start:
    // the KEX host signature and the userauth signature are each one
    // CKM_ML_DSA C_Sign (2420 bytes) plus one CKM_EDDSA C_Sign (64 bytes).
    const from = events.findIndex((e) => e.type === 'kex_start')
    const trace = events.slice(from).filter((e) => e.type === 'pkcs11').map((e) => JSON.parse(e.payload))
    const inits = trace.filter((t) => t.op === 'C_SignInit').map((t) => t.mech)
    assert.deepStrictEqual(inits, [CKM_ML_DSA, CKM_EDDSA, CKM_ML_DSA, CKM_EDDSA],
      `${tag}: C_SignInit mechanisms were ${JSON.stringify(inits)}`)
    const signs = trace.filter((t) => t.op === 'C_Sign' && t.query === 0)
    assert.deepStrictEqual(signs.map((t) => t.sigLen), [2420, 64, 2420, 64],
      `${tag}: C_Sign lengths were ${JSON.stringify(signs.map((t) => t.sigLen))}`)
    assert(signs.every((t) => t.rv === 0), `${tag}: a C_Sign failed`)
    // Both halves sign the same M' (32 + 30 + 1 + 64 = 127 bytes).
    assert(signs.every((t) => t.dataLen === 127), `${tag}: M' length was ${signs.map((t) => t.dataLen)}`)
  }
  console.log(`SM7 PASS — ${tag}: NEWKEYS + USERAUTH_SUCCESS, negotiated as requested, signatures via C_Sign`)
}

;(async () => {
  for (const c of CASES) await runOne(c)

  // Negative control: an unknown KEX name must NOT silently fall back.
  const events = []
  const Module = await factory({
    noInitialRun: true,
    locateFile: (p) => (p.endsWith('.wasm') ? path.join(DIST, 'openssh-server.wasm') : path.join(DIST, p)),
    onHandshakeEvent: (type, payload) => events.push({ type, payload }),
    printErr: () => {},
  })
  Module.ccall('set_handshake_config', null, ['string', 'string'], ['no-such-kex-sha256', 'ssh-mldsa-65'])
  let r
  try {
    r = Module.ccall('__wrap_main', 'number', [], [], { async: true })
    if (r && typeof r.then === 'function') r = await r
  } catch (e) {
    r = 'threw'
  }
  assert.notStrictEqual(r, 0, 'unknown KEX name unexpectedly succeeded')
  assert(!events.some((e) => e.type === 'newkeys'), 'unknown KEX name reached NEWKEYS')
  console.log('SM7 PASS — unknown KEX name is refused (no silent fallback)')
  console.log(`SM7 OK — ${CASES.length} selections + 1 negative control`)
})().catch((e) => {
  console.error('SM7 FAIL:', e && e.message ? e.message : e)
  process.exit(1)
})
