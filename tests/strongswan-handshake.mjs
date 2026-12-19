// SPDX-License-Identifier: AGPL-3.0-only
// Headless two-peer IKEv2 handshake test for the strongSwan WASM engine.
//
//   node tests/strongswan-handshake.mjs --charon-dir <dir with charon + charon.wasm>
//        [--log-dir <dir>] [--scenarios <substring[,substring…]>] [--timeout <sec>] [--list]
//
// It BUILDS NOTHING: it takes the output of scripts/build-strongswan-wasm.sh (the JS glue `charon`
// and `charon.wasm`) and runs an initiator (192.168.0.1) and a responder (192.168.0.2) in two node
// worker_threads, each with its own softhsmv3 token, exchanging UDP packets through SharedArrayBuffers
// exactly as src/wasm/strongswan/bridge.ts does for the browser workshop. Exit code is non-zero if
// ANY scenario fails; negative scenarios (wrong PSK, absent key, PPK mismatch) PASS only if the
// handshake is refused.
//
// A scenario passes only if ALL of these hold (see check()):
//   * both peers log "IKE_SA <name>[n] established between"  and  "CHILD_SA <name>{n} established with"
//   * both peers log the IKE proposal selected (exact string per scenario)
//   * every "selected proposal: ESP:…" line on both peers is the expected one (AES-256-GCM unless the
//     scenario sets WASM_ESP_PROPOSAL), also after a rekey, and the CHILD_SA is installed with that cipher
//   * both peers log "authentication of '<OTHER peer's identity>' with <expected method> successful"
//     (charon's own "(myself)" signing lines are never accepted as verification)
//   * scenario extras: PPK used on both peers, IKE_SA / CHILD_SA rekeyed, …
import { Worker } from 'node:worker_threads'
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const arg = (n, d) => { const i = process.argv.indexOf(n); return i > 0 ? process.argv[i + 1] : d }
const charonDir = arg('--charon-dir', process.env.STRONGSWAN_CHARON_DIR)
const logDir = arg('--log-dir', path.join(process.env.TMPDIR || '/tmp', 'strongswan-handshake-logs'))
const filter = (arg('--scenarios', '') || '').split(',').filter(Boolean)
const defTimeout = parseInt(arg('--timeout', '120'), 10)
const FIXTURES = path.join(HERE, 'fixtures', 'strongswan-composite')

// ───────────────────────── scenario table ─────────────────────────
const KEM = (mode, size) => ({ mode, size })
const ml = (variant) => ({ kind: 'mldsa', variant })
const rsa = (bits) => ({ kind: 'rsa', bits })
const slh = (n) => ({ kind: 'slhdsa', n }) // SLH-DSA-SHA2-<n>s (key type values 27-29 added by strongswan-6.2.0-pqc.patch)
const comp = (fixture, label) => ({ kind: 'composite', fixture, label })
// composite key + cert generated INSIDE the daemon's WASM (wasm_gen_composite, strongSwan's own builders), no fixture
const cg = (type, label) => ({ kind: 'compgen', type, label })
const isComp = (k) => k.kind === 'composite' || k.kind === 'compgen'
const S = []
const add = (s) => S.push(s)
const KE_STR = {
  classical: () => 'aes256-sha256-ecp256',
  pure: (n) => `aes256-sha256-mlkem${n}`,
  hybrid: (n) => `aes256-sha256-ecp256-ke1_mlkem${n}`,
  cnsa2: () => 'aes256gcm16-prfsha384-ecp384-ke1_mlkem1024',
}
const KE_SEL = { // proposal string charon logs as "selected proposal: IKE:…"
  classical: () => 'IKE:AES_CBC_256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/ECP_256',
  pure: (n) => `IKE:AES_CBC_256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/ML_KEM_${n}`,
  hybrid: (n) => `IKE:AES_CBC_256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/ECP_256/KE1_ML_KEM_${n}`,
  cnsa2: () => 'IKE:AES_GCM_16_256/PRF_HMAC_SHA2_384/ECP_384/KE1_ML_KEM_1024',
}
// ESP: what charon logs as "selected proposal: ESP:…" and as "using <cipher> for encryption" when it installs the CHILD_SA
const ESP_GCM = { sel: 'ESP:AES_GCM_16_256/NO_EXT_SEQ', cipher: 'AES_GCM_16' } // engine default (proposal_esp in wasm_backend.c)
const ESP_CBC = { sel: 'ESP:AES_CBC_256/HMAC_SHA2_256_128/NO_EXT_SEQ', cipher: 'AES_CBC' }
const kes = [['classical', 768], ['hybrid', 768], ['pure', 768]]
for (const [m, n] of kes) add({ name: `psk-${m}`, ke: KEM(m, n), auth: 'psk' })
for (const [m, n] of kes) add({ name: `mldsa65-${m}`, ke: KEM(m, n), auth: 'cert', init: ml(65), resp: ml(65) })
// (a) ML-DSA-44 / 87 / mixed
add({ name: 'mldsa44-classical', ke: KEM('classical', 768), auth: 'cert', init: ml(44), resp: ml(44) })
add({ name: 'mldsa87-classical', ke: KEM('classical', 768), auth: 'cert', init: ml(87), resp: ml(87) })
add({ name: 'mldsa44-vs-87-hybrid', ke: KEM('hybrid', 768), auth: 'cert', init: ml(44), resp: ml(87) })
// (b) ML-KEM-512 / 1024, pure and hybrid
for (const n of [512, 1024]) for (const m of ['pure', 'hybrid']) add({ name: `psk-${m}-mlkem${n}`, ke: KEM(m, n), auth: 'psk' })
// (g) SLH-DSA key types 27-29, key + signature held in softhsmv3
for (const n of [128, 192, 256]) add({ name: `slhdsa${n}s-classical`, ke: KEM('classical', 768), auth: 'cert', init: slh(n), resp: slh(n), timeout: 300 })
// (c) RSA-3072, RSA vs ML-DSA-65
add({ name: 'rsa3072-classical', ke: KEM('classical', 768), auth: 'cert', init: rsa(3072), resp: rsa(3072), timeout: 300 })
add({ name: 'rsa3072-vs-mldsa65-hybrid', ke: KEM('hybrid', 768), auth: 'cert', init: rsa(3072), resp: ml(65), timeout: 300 })
// (d) composite ML-DSA (compsigs), keys held in process memory (see compsigs_private_key.c)
add({ name: 'composite-mldsa65-ecdsa-p256-classical', ke: KEM('classical', 768), auth: 'cert', init: comp('mldsa65-ecdsa-p256', 'MLDSA65_ECDSA_P256'), resp: comp('mldsa65-ecdsa-p256', 'MLDSA65_ECDSA_P256'), fixtures: true })
add({ name: 'composite-mldsa65-ecdsa-p256-hybrid', ke: KEM('hybrid', 768), auth: 'cert', init: comp('mldsa65-ecdsa-p256', 'MLDSA65_ECDSA_P256'), resp: comp('mldsa65-ecdsa-p256', 'MLDSA65_ECDSA_P256'), fixtures: true })
// (e) RFC 8784 PPK
add({ name: 'ppk-classical', ke: KEM('classical', 768), auth: 'psk', ppk: { id: 'ppk-test-1', init: 'pq-secret-0123456789abcdef', resp: 'pq-secret-0123456789abcdef', required: true } })
add({ name: 'ppk-hybrid', ke: KEM('hybrid', 768), auth: 'psk', ppk: { id: 'ppk-test-1', init: 'pq-secret-0123456789abcdef', resp: 'pq-secret-0123456789abcdef', required: true } })
// (f) rekey
add({ name: 'rekey-ike-and-child', ke: KEM('hybrid', 768), auth: 'psk', rekey: { ike: 8, child: 5 }, timeout: 180 })
// (h) ESP: CNSA 2.0 IKE algorithms with the default AES-256-GCM ESP, and the WASM_ESP_PROPOSAL override
add({ name: 'cnsa2-psk', ke: KEM('cnsa2', 1024), auth: 'psk' })
add({ name: 'esp-override-cbc', ke: KEM('hybrid', 768), auth: 'psk', esp: { init: 'aes256-sha256', resp: 'aes256-sha256', expect: ESP_CBC } })
// (d2) composite key + certificate generated in the WASM daemon itself (no fixture), several variants
const CGV = [['mldsa65-ecdsa-p256', 'mldsa65+ecdsa256', 'MLDSA65_ECDSA_P256'], ['mldsa65-rsa3072-pss', 'mldsa65+rsa3072pss', 'MLDSA65_RSA3072_PSS'], ['mldsa65-ed25519', 'mldsa65+ed25519', 'MLDSA65_ED25519']]
for (const [n, t, l] of CGV) for (const m of ['classical', 'hybrid']) add({ name: `compgen-${n}-${m}`, ke: KEM(m, 768), auth: 'cert', init: cg(t, l), resp: cg(t, l), timeout: 200 })
// largest composite (ML-DSA-87 + RSA-4096): checks max_packet headroom
add({ name: 'compgen-mldsa87-rsa4096-pss-classical', ke: KEM('classical', 768), auth: 'cert', init: cg('mldsa87+rsa4096pss', 'MLDSA87_RSA4096_PSS'), resp: cg('mldsa87+rsa4096pss', 'MLDSA87_RSA4096_PSS'), timeout: 300 })
// negative scenarios: must NOT establish
add({ name: 'NEG-wrong-psk', ke: KEM('classical', 768), auth: 'psk', psk: { init: 'right-key', resp: 'WRONG-key' }, negative: true, timeout: 40 })
add({ name: 'NEG-compgen-peer-cert-not-trusted', ke: KEM('classical', 768), auth: 'cert', init: cg('mldsa65+ecdsa256', 'MLDSA65_ECDSA_P256'), resp: cg('mldsa65+ecdsa256', 'MLDSA65_ECDSA_P256'), untrustedPeer: true, negative: true, timeout: 60 })
add({ name: 'NEG-cert-key-absent', ke: KEM('classical', 768), auth: 'cert', init: ml(65), resp: ml(65), absentKey: 'initiator', negative: true, timeout: 40 })
// no common ESP proposal / unparsable ESP proposal: the IKE_SA may come up, the CHILD_SA must not
add({ name: 'NEG-esp-mismatch', ke: KEM('classical', 768), auth: 'psk', esp: { init: 'aes256-sha256', resp: null }, negative: 'child', timeout: 40 })
add({ name: 'NEG-esp-invalid', ke: KEM('classical', 768), auth: 'psk', esp: { init: null, resp: 'not-a-cipher' }, negative: 'child', timeout: 40 })
add({ name: 'NEG-ppk-mismatch', ke: KEM('classical', 768), auth: 'psk', ppk: { id: 'ppk-test-1', init: 'pq-secret-AAAAAAAAAAAAAAAAAA', resp: 'pq-secret-BBBBBBBBBBBBBBBBBB', required: true }, negative: true, timeout: 40 })
add({ name: 'NEG-ppk-required-missing', ke: KEM('classical', 768), auth: 'psk', ppk: { id: 'ppk-test-1', init: null, resp: 'pq-secret-BBBBBBBBBBBBBBBBBB', required: true }, negative: true, timeout: 40 })

if (process.argv.includes('--list')) { for (const s of S) console.log(s.name); process.exit(0) }
if (!charonDir || !fs.existsSync(path.join(charonDir, 'charon.wasm')) || !fs.existsSync(path.join(charonDir, 'charon'))) {
  console.error('usage: node tests/strongswan-handshake.mjs --charon-dir <dir containing charon and charon.wasm> (or STRONGSWAN_CHARON_DIR)')
  process.exit(2)
}
fs.mkdirSync(logDir, { recursive: true })

// ───────────────────────── DER helpers ─────────────────────────
const dlen = (n) => n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : n < 65536 ? Buffer.from([0x82, n >> 8, n & 255]) : Buffer.from([0x83, n >> 16, (n >> 8) & 255, n & 255])
const tlv = (t, ...c) => { const b = Buffer.concat(c); return Buffer.concat([Buffer.from([t]), dlen(b.length), b]) }
const oid = (s) => { const a = s.split('.').map(Number); const b = [a[0] * 40 + a[1]]; for (const x of a.slice(2)) { const t = []; let v = x; t.unshift(v & 127); v >>= 7; while (v) { t.unshift((v & 127) | 128); v >>= 7 } b.push(...t) } return tlv(6, Buffer.from(b)) }
const derInt = (buf) => { let b = Buffer.from(buf); while (b.length > 1 && b[0] === 0 && !(b[1] & 0x80)) b = b.subarray(1); if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]); return tlv(2, b) }
const name = (cn) => { const u = (s) => tlv(0x0c, Buffer.from(s)); return tlv(0x30, tlv(0x31, tlv(0x30, oid('2.5.4.3'), u(cn))), tlv(0x31, tlv(0x30, oid('2.5.4.10'), u('PQC-Simulation')))) }
const utc = (d) => tlv(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'))
const bits = (b) => tlv(3, Buffer.from([0]), b)
const SLH = { 128: { oid: '2.16.840.1.101.3.4.3.20', ps: 1 }, 192: { oid: '2.16.840.1.101.3.4.3.22', ps: 5 }, 256: { oid: '2.16.840.1.101.3.4.3.24', ps: 9 } }
const ML_OID = { 44: '2.16.840.1.101.3.4.3.17', 65: '2.16.840.1.101.3.4.3.18', 87: '2.16.840.1.101.3.4.3.19' }
const pem = (der) => `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`
const tbsCert = (cn, sigAlg, spki, kid) => {
  const serial = crypto.randomBytes(8); serial[0] = (serial[0] & 0x7f) || 1
  const now = new Date(), exp = new Date(now.getTime() + 10 * 365.25 * 864e5)
  const ski = tlv(0x30, oid('2.5.29.14'), tlv(4, tlv(4, kid)))
  return tlv(0x30, tlv(0xa0, tlv(2, Buffer.from([2]))), tlv(2, serial), sigAlg, name(cn), tlv(0x30, utc(now), utc(exp)), name(cn), spki, tlv(0xa3, tlv(0x30, ski)))
}
const colon = (b) => Buffer.from(b).toString('hex').match(/../g).join(':')

// ───────────────────────── one scenario ─────────────────────────
const RESP_U32 = 0x0200a8c0
const PLUGINS = 'pem pkcs1 pkcs8 x509 pubkey pkcs11 nonce aes sha1 sha2 hmac kdf openssl random constraints revocation compsigs'
const confData = (rekey) => `charon {
  threads = 4
  fragment_size = 1500
  # max_packet deliberately NOT set: the engine default (wasm_setup_config) must carry the largest scenarios
  integrity_test = no
  load_modular = no
  load = ${PLUGINS}
  plugins {
    pkcs11 {
      use_hasher = no
      use_rng = yes
      use_dh = yes
      use_ecc = yes
      modules {
        softhsm {
          path = libsofthsmv3.so
          pin = 1234
          load_certs = no
        }
      }
    }
  }
  filelog {
    stderr {
      time_format = %H:%M:%S
      default = 1
      mgr = 1
      ike = 2
      net = 1
      enc = 1
      cfg = 2
      chd = 2
      lib = 2
    }
  }
}`

function runScenario(sc) {
  return new Promise((resolve) => {
    const timeoutMs = (sc.timeout || defTimeout) * 1000
    const out = fs.createWriteStream(path.join(logDir, `${sc.name}.log`))
    const L = (s) => out.write(s + '\n')
    const roles = ['initiator', 'responder']
    const lines = { initiator: [], responder: [] }
    const workers = {}, ready = {}, keysReady = {}, pending = new Map()
    const sabs = Object.fromEntries(roles.map((r) => [r, new SharedArrayBuffer(65536)]))
    const queue = { initiator: [], responder: [] }
    const peerId = {} // role -> identity string charon uses for that peer
    const cert = sc.auth === 'cert'
    const kid = { initiator: crypto.randomBytes(20), responder: crypto.randomBytes(20) }
    const spec = { initiator: sc.init, responder: sc.resp }
    const psk = { initiator: sc.psk?.init ?? 'pqc-wasm-demo-key-2026', responder: sc.psk?.resp ?? 'pqc-wasm-demo-key-2026' }
    let reqId = 1, pkts = 0, finished = false, result = null
    const t0 = Date.now()
    const finish = (r) => {
      if (finished) return; finished = true
      clearInterval(pumpTimer); clearInterval(pollTimer)
      L('=== ' + r.status + ' ' + (r.detail || '')); out.end()
      for (const w of Object.values(workers)) w.terminate()
      resolve({ name: sc.name, ...r, pkts })
    }
    const pump = () => {
      for (const t of roles) {
        const hdr = new Int32Array(sabs[t], 0, 6)
        if (queue[t].length && Atomics.load(hdr, 0) === 0) {
          const p = queue[t].shift()
          new Uint8Array(sabs[t], 24).set(p.pkt)
          Atomics.store(hdr, 1, p.pkt.length); Atomics.store(hdr, 2, p.srcIp | 0); Atomics.store(hdr, 3, p.srcPort)
          Atomics.store(hdr, 4, p.destIp | 0); Atomics.store(hdr, 5, p.destPort)
          Atomics.store(hdr, 0, 1); Atomics.notify(hdr, 0, 1)
        }
      }
    }
    const pumpTimer = setInterval(pump, 2)
    const p11 = (role, op, args) => new Promise((res) => { const id = reqId++; pending.set(id, res); workers[role].postMessage({ type: 'PANEL_PKCS11', payload: { reqId: id, op, args } }) })

    const ikeStr = KE_STR[sc.ke.mode](sc.ke.size)
    const proposalMode = sc.ke.mode === 'hybrid' || sc.ke.mode === 'cnsa2' ? 2 : sc.ke.mode === 'pure' ? 1 : 0
    const baseEnv = (role) => {
      const e = { STRONGSWAN_CONF_DATA: confData(), WASM_ROLE: role, WASM_FRAGMENTATION: 'yes', WASM_CHILDSA: '1', WASM_IKE_PROPOSAL: ikeStr }
      if (!cert) e.WASM_PSK = psk[role]
      if (cert && !isComp(spec[role])) {
        // ID_KEY_ID identities = the CKA_IDs of the token keys (wasm_backend.c WASM_LOCAL_KEYID / WASM_REMOTE_KEYID)
        const other = role === 'initiator' ? 'responder' : 'initiator'
        e.WASM_LOCAL_KEYID = kid[role].toString('hex')
        if (!isComp(spec[other])) e.WASM_REMOTE_KEYID = kid[other].toString('hex')
      }
      if (sc.ppk) {
        const secret = role === 'initiator' ? sc.ppk.init : sc.ppk.resp
        if (secret) { e.WASM_PPK_ID = sc.ppk.id; e.WASM_PPK = secret; if (sc.ppk.required) e.WASM_PPK_REQUIRED = '1' }
      }
      const esp = role === 'initiator' ? sc.esp?.init : sc.esp?.resp
      if (esp) e.WASM_ESP_PROPOSAL = esp
      if (sc.rekey) { e.WASM_IKE_REKEY_SECS = String(sc.rekey.ike); e.WASM_CHILD_REKEY_SECS = String(sc.rekey.child) }
      return e
    }
    // PPK-required-but-absent negative: initiator side simply has no PPK at all.
    const spawn = (role) => {
      const w = new Worker(path.join(HERE, 'strongswan-handshake-worker.cjs'), { workerData: { charonDir } })
      workers[role] = w
      w.on('error', (e) => L(`[${role}] WORKER ERROR ${e.stack}`))
      w.on('message', (m) => {
        const { type, payload } = m
        if (type === 'LOG') { L(`[${role}] ${payload.text}`); lines[role].push(payload.text) }
        else if (type === 'ERROR') { L(`[${role}] ERROR ${payload}`); finish({ status: 'FAIL', detail: `worker error ${role}: ${String(payload).slice(0, 300)}` }) }
        else if (type === 'READY') { ready[role] = true; if (ready.initiator && ready.responder) for (const r of roles) workers[r].postMessage({ type: 'GEN_KEYS', payload: { algType: 2, slot0Size: 0, slot1Size: 0 } }) }
        else if (type === 'KEYS_READY') { keysReady[role] = true; if (keysReady.initiator && keysReady.responder) provision().catch((e) => finish({ status: 'FAIL', detail: 'provision: ' + e.message })) }
        else if (type === 'PANEL_PKCS11_RESULT') { const f = pending.get(payload.reqId); if (f) { pending.delete(payload.reqId); f({ rv: payload.rv, data: payload.data || {} }) } }
        else if (type === 'PACKET_OUT') {
          const t = (payload.destIp >>> 0) === RESP_U32 ? 'responder' : 'initiator'
          queue[t].push({ pkt: new Uint8Array(payload.data), srcIp: payload.srcIp, srcPort: payload.srcPort, destIp: payload.destIp, destPort: payload.destPort || 500 })
          pkts++; L(`[ROUTE] pkt #${pkts} -> ${t} len=${payload.data.byteLength}`)
        }
      })
      const files = {}
      const env = baseEnv(role)
      if (cert && spec[role].kind === 'composite') {
        const f = spec[role]
        files[`/etc/ipsec.d/private/${role}.key`] = fs.readFileSync(path.join(FIXTURES, `${f.fixture}-${role}.key`))
        files[`/etc/ipsec.d/certs/${role}.crt`] = fs.readFileSync(path.join(FIXTURES, `${f.fixture}-${role}.crt`))
        env.WASM_LOCAL_PRIVKEY_FILE = `/etc/ipsec.d/private/${role}.key`
      }
      if (cert && spec[role].kind === 'compgen') env.WASM_LOCAL_PRIVKEY_FILE = `/etc/ipsec.d/private/${role}.key`
      w.postMessage({ type: 'INIT', payload: { role, proposalMode, auth: cert ? 'dual' : 'psk', netSab: sabs[role], files, env } })
    }
    const provisionRole = async (role) => {
      const k = spec[role]
      const sl = await p11(role, 'C_GetSlotList', {}); if (sl.rv) throw new Error(`${role} C_GetSlotList 0x${sl.rv.toString(16)}`)
      const op = await p11(role, 'C_OpenSession', { slot: sl.data.slots[0] }); if (op.rv) throw new Error(`${role} C_OpenSession 0x${op.rv.toString(16)}`)
      const hSess = op.data.hSess
      const lg = await p11(role, 'C_Login', { hSess, pin: '1234' }); if (lg.rv && lg.rv !== 0x100) throw new Error(`${role} C_Login 0x${lg.rv.toString(16)}`)
      const cn = `vpn-${role}`
      // key id under which the key is stored; for the "absent key" negative the token key gets a DIFFERENT id,
      // so charon's lookup by the id in the certificate/identity must come up empty.
      const storedId = sc.absentKey === role ? crypto.randomBytes(20) : kid[role]
      if (k.kind === 'mldsa') {
        const g = await p11(role, 'C_GenerateKeyPair_MLDSA', { hSess, variant: k.variant, ckaId: Array.from(storedId) }); if (g.rv) throw new Error(`${role} ML-DSA-${k.variant} keygen 0x${g.rv.toString(16)}`)
        const v = await p11(role, 'C_GetAttributeValue', { hSess, hObj: g.data.hPub, attrType: 0x11 }); if (v.rv) throw new Error(`${role} CKA_VALUE 0x${v.rv.toString(16)}`)
        const alg = tlv(0x30, oid(ML_OID[k.variant]))
        const tbs = tbsCert(cn, alg, tlv(0x30, alg, bits(Buffer.from(v.data.value))), kid[role])
        const r = await p11(role, 'C_Sign_MLDSA', { hSess, hPri: g.data.hPri, data: Array.from(tbs) }); if (r.rv) throw new Error(`${role} C_Sign ML-DSA rv=0x${r.rv.toString(16)} ${r.data.stage || ''}`)
        L(`### ${role}: ML-DSA-${k.variant} cert TBS signed through C_Sign (size query ${r.data.sizeQuery} B, signature ${r.data.sig.length} B, public key ${v.data.value.length} B)`)
        return pem(tlv(0x30, tbs, alg, bits(Buffer.from(r.data.sig))))
      }
      if (k.kind === 'slhdsa') {
        const g = await p11(role, 'C_GenerateKeyPair_SLHDSA', { hSess, paramSet: SLH[k.n].ps, ckaId: Array.from(storedId) }); if (g.rv) throw new Error(`${role} SLH-DSA-SHA2-${k.n}s keygen rv=0x${g.rv.toString(16)}`)
        const v = await p11(role, 'C_GetAttributeValue', { hSess, hObj: g.data.hPub, attrType: 0x11 }); if (v.rv) throw new Error(`${role} CKA_VALUE 0x${v.rv.toString(16)}`)
        const alg = tlv(0x30, oid(SLH[k.n].oid))
        const tbs = tbsCert(cn, alg, tlv(0x30, alg, bits(Buffer.from(v.data.value))), kid[role])
        const r = await p11(role, 'C_Sign_SLHDSA', { hSess, hPri: g.data.hPri, data: Array.from(tbs) }); if (r.rv) throw new Error(`${role} C_Sign SLH-DSA rv=0x${r.rv.toString(16)} ${r.data.stage || ''}`)
        L(`### ${role}: SLH-DSA-SHA2-${k.n}s cert TBS signed through C_Sign (signature ${r.data.sig.length} B, public key ${v.data.value.length} B)`)
        return pem(tlv(0x30, tbs, alg, bits(Buffer.from(r.data.sig))))
      }
      if (k.kind === 'rsa') {
        const g = await p11(role, 'C_GenerateKeyPair_RSA', { hSess, bits: k.bits, ckaId: Array.from(storedId) }); if (g.rv) throw new Error(`${role} RSA-${k.bits} keygen 0x${g.rv.toString(16)}`)
        const n = await p11(role, 'C_GetAttributeValue', { hSess, hObj: g.data.hPub, attrType: 0x120 }); if (n.rv) throw new Error(`${role} CKA_MODULUS 0x${n.rv.toString(16)}`)
        const e = await p11(role, 'C_GetAttributeValue', { hSess, hObj: g.data.hPub, attrType: 0x122 }); if (e.rv) throw new Error(`${role} CKA_PUBLIC_EXPONENT 0x${e.rv.toString(16)}`)
        const spkiAlg = tlv(0x30, oid('1.2.840.113549.1.1.1'), Buffer.from([5, 0]))
        const spki = tlv(0x30, spkiAlg, bits(tlv(0x30, derInt(Buffer.from(n.data.value)), derInt(Buffer.from(e.data.value)))))
        const sigAlg = tlv(0x30, oid('1.2.840.113549.1.1.11'), Buffer.from([5, 0]))
        const tbs = tbsCert(cn, sigAlg, spki, kid[role])
        const r = await p11(role, 'C_Sign_RSA_SHA256', { hSess, hPri: g.data.hPri, data: Array.from(tbs) }); if (r.rv) throw new Error(`${role} C_Sign CKM_SHA256_RSA_PKCS rv=0x${r.rv.toString(16)} ${r.data.stage || ''}`)
        L(`### ${role}: RSA-${k.bits} cert TBS signed through C_Sign CKM_SHA256_RSA_PKCS (signature ${r.data.sig.length} B)`)
        return pem(tlv(0x30, tbs, sigAlg, bits(Buffer.from(r.data.sig))))
      }
      throw new Error('unknown key kind ' + k.kind)
    }
    const provision = async () => {
      if (cert) {
        const certs = {}
        for (const r of roles) {
          if (spec[r].kind === 'composite') continue
          if (spec[r].kind === 'compgen') {
            const g = await p11(r, 'wasm_gen_composite', { type: spec[r].type, dn: `CN=vpn-${r}, O=PQC-Simulation`, days: 3650, keyPath: `/etc/ipsec.d/private/${r}.key`, certPath: `/etc/ipsec.d/certs/${r}.crt`, ca: false })
            if (g.rv) throw new Error(`${r} wasm_gen_composite(${spec[r].type}) failed`)
            L(`### ${r}: wasm_gen_composite ${spec[r].type} -> ${g.data.pem.length} B certificate PEM, key at /etc/ipsec.d/private/${r}.key`)
            certs[r] = g.data.pem
            continue
          }
          certs[r] = await provisionRole(r)
        }
        if (sc.untrustedPeer) {
          // the responder is handed a DIFFERENT certificate as "the initiator's": same key type, other key
          const g = await p11('responder', 'wasm_gen_composite', { type: spec.initiator.type, dn: 'CN=impostor, O=PQC-Simulation', days: 3650, keyPath: "/tmp/impostor.key", certPath: "/tmp/impostor.crt", ca: false })
          if (g.rv) throw new Error('impostor generation failed')
          certs.initiatorSeenByResponder = g.data.pem
        }
        // each peer needs its own cert and the peer's cert as trust anchor
        const all = { ...certs }
        for (const r of roles) if (spec[r].kind === 'composite') all[r] = fs.readFileSync(path.join(FIXTURES, `${spec[r].fixture}-${r}.crt`), 'utf8')
        for (const r of roles) workers[r].postMessage({ type: 'WRITE_FILES', payload: { files: { '/etc/ipsec.d/certs/initiator.crt': (r === 'responder' && certs.initiatorSeenByResponder) || all.initiator, '/etc/ipsec.d/certs/responder.crt': all.responder } } })
        await new Promise((r) => setTimeout(r, 300))
      }
      for (const r of roles) workers[r].postMessage({ type: 'START' })
    }

    // expected identities (what the OTHER peer is called in the verification line)
    // composite certs carry no SubjectKeyIdentifier, so charon names the peer by the SHA-1 key id of its public key;
    // the expectation is that identity as the OTHER peer printed it in its own "(myself)" signing line
    // (a cross-check between the two daemons, not a constant we computed).
    const myselfId = (role) => { for (const l of lines[role]) { const m = /authentication of '([^']+)' \(myself\) with /.exec(l); if (m) return m[1] } return null }
    const idOf = (role) => cert ? (isComp(spec[role]) ? myselfId(role) : colon(kid[role])) : (role === 'initiator' ? '192.168.0.1' : '192.168.0.2')
    const methodOf = (k) => k.kind === 'mldsa' ? `ML_DSA_${k.variant}` : k.kind === 'rsa' ? 'RSA_EMSA_PKCS1_SHA2_256' : isComp(k) ? k.label : k.kind === 'slhdsa' ? `SLH_DSA_SHA2_${k.n}S` : null

    for (const r of roles) spawn(r)

    const check = () => {
      const res = {}
      const miss = []
      for (const me of roles) {
        const other = me === 'initiator' ? 'responder' : 'initiator'
        const L_ = lines[me]
        const has = (re) => L_.some((l) => re.test(l))
        res[`${me}.IKE_SA`] = has(/IKE_SA \S+\[\d+\] established between/)
        res[`${me}.CHILD_SA`] = has(/CHILD_SA \S+\{\d+\} established with/)
        res[`${me}.proposal`] = has(new RegExp('selected proposal: ' + KE_SEL[sc.ke.mode](sc.ke.size).replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&') + '\\s*$'))
        const esp = sc.esp?.expect ?? ESP_GCM
        const espLines = L_.filter((l) => /selected proposal: ESP:/.test(l))
        res[`${me}.ESP proposal`] = espLines.length > 0 && espLines.every((l) => l.trimEnd().endsWith('selected proposal: ' + esp.sel))
        const ciphers = L_.map((l) => /using (\S+) for encryption/.exec(l)?.[1]).filter(Boolean)
        res[`${me}.ESP cipher installed`] = ciphers.length > 0 && ciphers.every((c) => c === esp.cipher)
        // verification of the OTHER peer; "(myself)" lines are excluded by construction
        let id = idOf(other), method
        if (cert) method = methodOf(spec[other]); else method = 'pre-shared key'
        if (!id) { res[`${me}.verifies.${other}`] = false; continue }
        const idRe = id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
        res[`${me}.verifies.${other}`] = L_.some((l) => !/\(myself\)/.test(l) && new RegExp(`authentication of '${idRe}' with ${method} successful`).test(l))
        // RFC 8784: both peers must log that the PPK was applied for the configured PPK_ID
        if (sc.ppk && !sc.negative) res[`${me}.ppk`] = has(new RegExp(`using PPK for PPK_ID '${sc.ppk.id}'`))
      }
      if (sc.rekey) {
        // both peers must log the completed rekey of the IKE_SA (new SA number, "rekeyed between") and of the CHILD_SA
        for (const me of roles) {
          res[`${me}.IKE_SA rekeyed`] = lines[me].some((l) => /IKE_SA \S+\[[2-9]\] rekeyed between/.test(l))
          res[`${me}.CHILD_SA rekeyed`] = lines[me].some((l) => /rekeyed CHILD_SA \S+\{1\} with SPIs \S+ \S+ with \S+\{2\} with SPIs/.test(l))
        }
      }
      for (const [k, v] of Object.entries(res)) if (!v) miss.push(k)
      return miss
    }
    const failMarker = () => roles.some((r) => lines[r].some((l) => /AUTHENTICATION_FAILED|authentication failed|MAC mismatched|no private key found|PPK required|no shared key found|failed to authenticate/i.test(l)))
    const established = () => roles.some((r) => lines[r].some((l) => /IKE_SA \S+\[\d+\] established between/.test(l)))
    const childUp = () => roles.some((r) => lines[r].some((l) => /CHILD_SA \S+\{\d+\} established with/.test(l)))
    const childRefused = () => roles.some((r) => lines[r].some((l) => /NO_PROPOSAL_CHOSEN|no acceptable proposal found/i.test(l)))
    const pollTimer = setInterval(() => {
      if (sc.negative === 'child') {
        if (childUp()) return finish({ status: 'FAIL', detail: 'negative scenario but a CHILD_SA was established' })
        if (childRefused() && Date.now() - t0 > 8000) return finish({ status: 'PASS', detail: 'CHILD_SA refused as required (no proposal chosen)' })
        if (Date.now() - t0 > timeoutMs) return finish({ status: 'FAIL', detail: 'no CHILD_SA, but no refusal logged either' })
        return
      }
      if (sc.negative) {
        if (established()) return finish({ status: 'FAIL', detail: 'negative scenario but an IKE_SA was established' })
        if (Date.now() - t0 > timeoutMs || (failMarker() && Date.now() - t0 > 8000)) {
          return failMarker() ? finish({ status: 'PASS', detail: 'handshake refused as required (failure marker logged, no IKE_SA)' })
                              : finish({ status: 'FAIL', detail: 'no IKE_SA, but no failure marker either (cannot tell refusal from a hang)' })
        }
        return
      }
      const miss = check()
      if (miss.length === 0) {
        if (!result) { result = Date.now() } // settle briefly so late lines are logged
        if (Date.now() - result > 800) return finish({ status: 'PASS', detail: `all assertions held, ${pkts} packets` })
      }
      if (Date.now() - t0 > timeoutMs) finish({ status: 'FAIL', detail: `timeout ${timeoutMs / 1000}s, missing: ${miss.join(', ')}` })
    }, 200)
  })
}

let failed = 0
const summary = []
for (const sc of S) {
  if (filter.length && !filter.some((f) => sc.name.includes(f))) continue
  const r = await runScenario(sc)
  summary.push(r)
  console.log(`${r.status === 'PASS' ? 'PASS' : 'FAIL'} ${r.name} — ${r.detail}`)
  if (r.status !== 'PASS') failed++
}
console.log(`\n${summary.length - failed}/${summary.length} scenarios passed (logs in ${logDir})`)
process.exit(failed || summary.length === 0 ? 1 : 0)
