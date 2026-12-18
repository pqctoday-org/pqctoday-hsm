// SPDX-License-Identifier: GPL-2.0-or-later
// Worker for tests/strongswan-handshake.mjs: runs ONE charon (strongSwan WASM) in a node
// worker_threads worker, the same way public/wasm/strongswan_worker.js does in a browser
// worker (INIT / GEN_KEYS / PANEL_PKCS11 / WRITE_FILES / START, packet I/O through a
// SharedArrayBuffer, env vars read by strongswan-wasm-shims/wasm_backend.c).
// It builds nothing: it loads the already built <charonDir>/charon (JS glue) + charon.wasm.
const { parentPort, workerData } = require('node:worker_threads')
const fs = require('node:fs')
const vm = require('node:vm')
const path = require('node:path')

const CHARON_DIR = workerData.charonDir
globalThis.require = require
globalThis.__dirname = CHARON_DIR
globalThis.__filename = path.join(CHARON_DIR, 'charon')
globalThis.self = globalThis
globalThis.postMessage = (m, t) => parentPort.postMessage(m, t || [])
const post = (m, t) => parentPort.postMessage(m, t || [])
const log = (text, level = 'info') => post({ type: 'LOG', payload: { level, text } })

let netSab = null
let role = 'responder'
let proposalMode = 0
let authMode = 'psk'

// PKCS#11 numeric constants (PKCS#11 v3.2, as used by strongswan_worker.js)
const CKA = { CLASS: 0, TOKEN: 1, PRIVATE: 2, VALUE: 0x11, KEY_TYPE: 0x100, ID: 0x102, SENSITIVE: 0x103, ENCRYPT: 0x104,
  DECRYPT: 0x105, WRAP: 0x106, UNWRAP: 0x107, SIGN: 0x108, VERIFY: 0x10a, DERIVE: 0x10c, MODULUS: 0x120,
  MODULUS_BITS: 0x121, PUBLIC_EXPONENT: 0x122, EXTRACTABLE: 0x162, PARAMETER_SET: 0x61d }

parentPort.on('message', (e) => {
  const { type, payload } = e
  const M = globalThis.Module
  if (type === 'START' && M && M._main) {
    const savedSp = M.stackSave()
    const argv = ['./charon', '--role', role]
    const ptrs = argv.map((s) => { const l = M.lengthBytesUTF8(s) + 1; const p = M.stackAlloc(l); M.stringToUTF8(s, p, l); return p })
    const argvPtr = M.stackAlloc(ptrs.length * 4)
    const dv = new DataView(globalThis._wasmMemory.buffer)
    ptrs.forEach((p, i) => dv.setUint32(argvPtr + i * 4, p, true))
    if (M._pkcs11_set_rpc_mode) M._pkcs11_set_rpc_mode(0)
    if (M._wasm_set_proposal_mode) M._wasm_set_proposal_mode(proposalMode)
    if (M._wasm_set_auth_mode) M._wasm_set_auth_mode(authMode === 'dual' ? 1 : 0)
    else log('_wasm_set_auth_mode not exported!', 'error')
    log(`[WASM] Starting charon daemon (role=${role})...`)
    M._main(ptrs.length, argvPtr) // blocks in the receive loop
    M.stackRestore(savedSp)
    return
  }
  if (type === 'GEN_KEYS' && M && M._wasm_hsm_init) {
    const { algType, slot0Size, slot1Size } = payload
    const rc = M._wasm_hsm_init(algType, slot0Size, slot1Size)
    if (rc === 0) post({ type: 'KEYS_READY' })
    else log(`wasm_hsm_init failed rc=${rc}`, 'error')
    return
  }
  if (type === 'PANEL_PKCS11' && M) {
    const { reqId, op, args } = payload
    const reply = (rv, data) => post({ type: 'PANEL_PKCS11_RESULT', payload: { reqId, rv, data } })
    try {
      const dv = () => new DataView(M.HEAPU8.buffer)
      const mkTemplate = (attrs) => {
        const t = M._malloc(attrs.length * 12)
        attrs.forEach((a, i) => {
          let p, l
          if (a.k === 'b') { l = 1; p = M._malloc(1); M.HEAPU8[p] = a.v ? 1 : 0 }
          else if (a.k === 'y') { l = a.v.length; p = M._malloc(l); M.HEAPU8.set(a.v, p) }
          else { l = 4; p = M._malloc(4); dv().setUint32(p, a.v >>> 0, true) }
          dv().setUint32(t + i * 12, a.t, true); dv().setUint32(t + i * 12 + 4, p, true); dv().setUint32(t + i * 12 + 8, l, true)
        })
        return { t, n: attrs.length }
      }
      const mech = (m) => { const p = M._malloc(12); dv().setUint32(p, m, true); dv().setUint32(p + 4, 0, true); dv().setUint32(p + 8, 0, true); return p }
      const getAttr = (hSess, hObj, type) => {
        const t = M._malloc(12)
        dv().setUint32(t, type, true); dv().setUint32(t + 4, 0, true); dv().setUint32(t + 8, 0, true)
        let rv = M._C_GetAttributeValue(hSess, hObj, t, 1) >>> 0
        if (rv !== 0) return { rv }
        const len = dv().getUint32(t + 8, true), vp = M._malloc(len)
        dv().setUint32(t + 4, vp, true); dv().setUint32(t + 8, len, true)
        rv = M._C_GetAttributeValue(hSess, hObj, t, 1) >>> 0
        return { rv, value: rv === 0 ? Array.from(M.HEAPU8.subarray(vp, vp + len)) : null }
      }
      // C_SignInit / C_Sign(NULL) size query / C_SignInit again / C_Sign — same sequence as the Hub worker.
      const sign = (hSess, hPri, mechanism, data) => {
        const mp = mech(mechanism)
        let rv = M._C_SignInit(hSess, mp, hPri) >>> 0
        if (rv) return { rv, stage: 'SignInit' }
        const dp = M._malloc(data.length); M.HEAPU8.set(data, dp)
        const sl = M._malloc(4); dv().setUint32(sl, 0, true)
        rv = M._C_Sign(hSess, dp, data.length, 0, sl) >>> 0
        if (rv) return { rv, stage: 'SignSizeQuery' }
        M._C_SignInit(hSess, mp, hPri)
        const n = dv().getUint32(sl, true), sp = M._malloc(n)
        dv().setUint32(sl, n, true)
        rv = M._C_Sign(hSess, dp, data.length, sp, sl) >>> 0
        const fl = dv().getUint32(sl, true)
        return { rv, sig: rv === 0 ? Array.from(M.HEAPU8.subarray(sp, sp + fl)) : null, sizeQuery: n }
      }
      switch (op) {
        case 'wasm_gen_composite': {
          // charon-side composite key + self-signed certificate (strongSwan's own builders); returns the cert PEM
          const cstr = (str) => { const n = M.lengthBytesUTF8(str) + 1; const p = M._malloc(n); M.stringToUTF8(str, p, n); return p }
          const pp = M._wasm_gen_composite(cstr(args.type), cstr(args.dn), args.days | 0, cstr(args.keyPath), cstr(args.certPath), args.ca ? 1 : 0)
          if (!pp) { reply(1, {}); break }
          const pem = M.UTF8ToString(pp); M._free(pp)
          reply(0, { pem }); break
        }
        case 'C_GetSlotList': {
          const cnt = M._malloc(4); dv().setUint32(cnt, 0, true)
          M._C_GetSlotList(1, 0, cnt)
          const n = dv().getUint32(cnt, true)
          const lp = M._malloc(n * 4 + 4); dv().setUint32(cnt, n, true)
          const rv = M._C_GetSlotList(1, lp, cnt) >>> 0
          const slots = []
          for (let i = 0; i < n; i++) slots.push(dv().getUint32(lp + i * 4, true))
          reply(rv, { slots }); break
        }
        case 'C_OpenSession': {
          const sp = M._malloc(4)
          const rv = M._C_OpenSession(args.slot >>> 0, 6, 0, 0, sp) >>> 0
          reply(rv, { hSess: rv === 0 ? dv().getUint32(sp, true) : 0 }); break
        }
        case 'C_Login': {
          const pin = new TextEncoder().encode(args.pin || '1234')
          const pp = M._malloc(pin.length); M.HEAPU8.set(pin, pp)
          reply(M._C_Login(args.hSess >>> 0, 1, pp, pin.length) >>> 0, {}); break
        }
        case 'C_GenerateKeyPair_MLDSA': {
          const ps = args.variant === 44 ? 1 : args.variant === 87 ? 3 : 2
          const id = new Uint8Array(args.ckaId)
          const pub = mkTemplate([{ t: CKA.CLASS, k: 'u', v: 2 }, { t: CKA.KEY_TYPE, k: 'u', v: 0x4a }, { t: CKA.TOKEN, k: 'b', v: true },
            { t: CKA.VERIFY, k: 'b', v: true }, { t: CKA.ENCRYPT, k: 'b', v: false }, { t: CKA.WRAP, k: 'b', v: false },
            { t: CKA.PARAMETER_SET, k: 'u', v: ps }, { t: CKA.ID, k: 'y', v: id }])
          const pri = mkTemplate([{ t: CKA.CLASS, k: 'u', v: 3 }, { t: CKA.KEY_TYPE, k: 'u', v: 0x4a }, { t: CKA.TOKEN, k: 'b', v: true },
            { t: CKA.PRIVATE, k: 'b', v: true }, { t: CKA.SENSITIVE, k: 'b', v: true }, { t: CKA.EXTRACTABLE, k: 'b', v: false },
            { t: CKA.SIGN, k: 'b', v: true }, { t: CKA.DECRYPT, k: 'b', v: false }, { t: CKA.UNWRAP, k: 'b', v: false },
            { t: CKA.DERIVE, k: 'b', v: false }, { t: CKA.ID, k: 'y', v: id }])
          const hp = M._malloc(4), hr = M._malloc(4)
          const rv = M._C_GenerateKeyPair(args.hSess >>> 0, mech(0x1c), pub.t, pub.n, pri.t, pri.n, hp, hr) >>> 0
          reply(rv, { hPub: rv === 0 ? dv().getUint32(hp, true) : 0, hPri: rv === 0 ? dv().getUint32(hr, true) : 0 }); break
        }
        case 'C_GenerateKeyPair_SLHDSA': {
          // CKK_SLH_DSA = 0x4b, CKM_SLH_DSA_KEY_PAIR_GEN = 0x2d, CKA_PARAMETER_SET = CKP_SLH_DSA_*
          const id = new Uint8Array(args.ckaId)
          const pub = mkTemplate([{ t: CKA.CLASS, k: 'u', v: 2 }, { t: CKA.KEY_TYPE, k: 'u', v: 0x4b }, { t: CKA.TOKEN, k: 'b', v: true },
            { t: CKA.VERIFY, k: 'b', v: true }, { t: CKA.PARAMETER_SET, k: 'u', v: args.paramSet }, { t: CKA.ID, k: 'y', v: id }])
          const pri = mkTemplate([{ t: CKA.CLASS, k: 'u', v: 3 }, { t: CKA.KEY_TYPE, k: 'u', v: 0x4b }, { t: CKA.TOKEN, k: 'b', v: true },
            { t: CKA.PRIVATE, k: 'b', v: true }, { t: CKA.SENSITIVE, k: 'b', v: true }, { t: CKA.EXTRACTABLE, k: 'b', v: false },
            { t: CKA.SIGN, k: 'b', v: true }, { t: CKA.ID, k: 'y', v: id }])
          const hp = M._malloc(4), hr = M._malloc(4)
          const rv = M._C_GenerateKeyPair(args.hSess >>> 0, mech(0x2d), pub.t, pub.n, pri.t, pri.n, hp, hr) >>> 0
          reply(rv, { hPub: rv === 0 ? dv().getUint32(hp, true) : 0, hPri: rv === 0 ? dv().getUint32(hr, true) : 0 }); break
        }
        case 'C_Sign_SLHDSA': { const r = sign(args.hSess >>> 0, args.hPri >>> 0, 0x2e, new Uint8Array(args.data)); reply(r.rv, r); break }
        case 'C_GenerateKeyPair_RSA': {
          const id = new Uint8Array(args.ckaId)
          const pub = mkTemplate([{ t: CKA.CLASS, k: 'u', v: 2 }, { t: CKA.KEY_TYPE, k: 'u', v: 0 }, { t: CKA.TOKEN, k: 'b', v: true },
            { t: CKA.VERIFY, k: 'b', v: true }, { t: CKA.ENCRYPT, k: 'b', v: false }, { t: CKA.WRAP, k: 'b', v: false },
            { t: CKA.MODULUS_BITS, k: 'u', v: args.bits }, { t: CKA.PUBLIC_EXPONENT, k: 'y', v: new Uint8Array([1, 0, 1]) },
            { t: CKA.ID, k: 'y', v: id }])
          const pri = mkTemplate([{ t: CKA.CLASS, k: 'u', v: 3 }, { t: CKA.KEY_TYPE, k: 'u', v: 0 }, { t: CKA.TOKEN, k: 'b', v: true },
            { t: CKA.PRIVATE, k: 'b', v: true }, { t: CKA.SENSITIVE, k: 'b', v: true }, { t: CKA.EXTRACTABLE, k: 'b', v: false },
            { t: CKA.SIGN, k: 'b', v: true }, { t: CKA.DECRYPT, k: 'b', v: false }, { t: CKA.UNWRAP, k: 'b', v: false },
            { t: CKA.DERIVE, k: 'b', v: false }, { t: CKA.ID, k: 'y', v: id }])
          const hp = M._malloc(4), hr = M._malloc(4)
          const rv = M._C_GenerateKeyPair(args.hSess >>> 0, mech(0x0), pub.t, pub.n, pri.t, pri.n, hp, hr) >>> 0
          reply(rv, { hPub: rv === 0 ? dv().getUint32(hp, true) : 0, hPri: rv === 0 ? dv().getUint32(hr, true) : 0 }); break
        }
        case 'C_GetAttributeValue': {
          const r = getAttr(args.hSess >>> 0, args.hObj >>> 0, args.attrType >>> 0)
          reply(r.rv, { value: r.value }); break
        }
        case 'C_Sign_MLDSA': { const r = sign(args.hSess >>> 0, args.hPri >>> 0, 0x1d, new Uint8Array(args.data)); reply(r.rv, r); break }
        case 'C_Sign_RSA_SHA256': { const r = sign(args.hSess >>> 0, args.hPri >>> 0, 0x40, new Uint8Array(args.data)); reply(r.rv, r); break }
        default: reply(0x54, {})
      }
    } catch (err) { log(`[PANEL_PKCS11] ${op}: ${err.stack || err}`, 'error'); reply(5, {}) }
    return
  }
  if (type === 'WRITE_FILES' && M) {
    const FS = globalThis.FS
    for (const [p, c] of Object.entries(payload.files || {})) {
      const parts = p.split('/').filter(Boolean); let d = ''
      for (let i = 0; i < parts.length - 1; i++) { d += '/' + parts[i]; try { FS.mkdir(d) } catch (_) {} }
      FS.writeFile(p, c)
    }
    log(`[WORKER] WRITE_FILES wrote ${Object.keys(payload.files || {}).length} file(s)`)
    return
  }
  if (type !== 'INIT') return

  role = payload.role
  proposalMode = payload.proposalMode ?? 0
  authMode = payload.auth || 'psk'
  netSab = payload.netSab
  const files = payload.files || {}
  const env = payload.env || {}

  globalThis.Module = {
    noInitialRun: true, noExitRuntime: true,
    preRun: [() => {
      const FS = globalThis.FS, ENV = globalThis.ENV
      for (const d of ['/usr', '/usr/local', '/var', '/var/run', '/var/lib', '/var/lib/softhsmv3', '/var/lib/softhsmv3/tokens', '/etc', '/etc/ipsec.d', '/etc/ipsec.d/certs', '/etc/ipsec.d/private', '/etc/ipsec.d/cacerts', '/usr/local/etc', '/usr/local/etc/strongswan.d']) { try { FS.mkdir(d) } catch (_) {} }
      FS.writeFile('/etc/softhsmv3.conf', 'directories.tokendir = /var/lib/softhsmv3/tokens\nobjectstore.backend = file\nlog.level = DEBUG\n')
      for (const [p, c] of Object.entries(files)) FS.writeFile(p, c)
      for (const [k, v] of Object.entries(env)) ENV[k] = v
    }],
    print: (t) => log(t),
    printErr: (t) => log(t),
    instantiateWasm: (imports, successCallback) => {
      // Same import patching as strongswan_worker.js: dlopen/dlsym stubs for the PKCS#11 module.
      const envImports = imports.env || imports.a || imports.asmLibraryArg || {}
      const nameToKey = {}
      for (const [k, fn] of Object.entries(envImports)) if (fn && fn.name) nameToKey[fn.name] = k
      let wasmMemory = null
      const u2s = (ptr) => { const h = new Uint8Array(wasmMemory.buffer); let s = '', i = ptr; while (h[i]) s += String.fromCharCode(h[i++]); return s }
      for (const key of Object.keys(envImports).filter((k) => !Object.values(nameToKey).includes(k))) {
        const orig = envImports[key]
        envImports[key] = (...a) => {
          if (a.length >= 1 && wasmMemory) {
            try {
              const s = u2s(a[0])
              if (s && (s.endsWith('.so') || s.includes('lib'))) return 1
              if (s === 'C_GetFunctionList') {
                const fn = globalThis.Module._pkcs11_wasm_C_GetFunctionList || globalThis.Module._C_GetFunctionList
                if (fn && globalThis.Module.addFunction) return globalThis.Module.addFunction(fn, 'ii')
                return 0
              }
            } catch (_) {}
          }
          return orig ? orig(...a) : 0
        }
      }
      const buf = fs.readFileSync(path.join(CHARON_DIR, 'charon.wasm'))
      WebAssembly.instantiate(buf, imports).then(({ instance, module }) => {
        for (const v of Object.values(instance.exports)) if (v instanceof WebAssembly.Memory) { wasmMemory = v; break }
        globalThis._wasmMemory = wasmMemory
        if (netSab) globalThis.Module._wasm_net_sab = netSab
        successCallback(instance, module)
      }).catch((err) => post({ type: 'ERROR', payload: `WASM setup failed: ${err.stack || err}` }))
      return {}
    },
    onRuntimeInitialized: () => post({ type: 'READY' }),
    onExit: (c) => log(`[WASM] charon exited with code ${c}`, 'error'),
    onAbort: (r) => log(`[WASM] charon ABORTED: ${r}`, 'error'),
  }
  try {
    vm.runInThisContext(fs.readFileSync(path.join(CHARON_DIR, 'charon'), 'utf8'), { filename: path.join(CHARON_DIR, 'charon') })
  } catch (err) { post({ type: 'ERROR', payload: `glue load failed: ${err.stack || err}` }) }
})
