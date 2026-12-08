// Key derivation for the Chirp Journal web page, matching the app
// (lib/services/sync/journal_crypto.dart):
//
//   master = PBKDF2-HMAC-SHA256(password, salt, iterations, 32 bytes)
//   auth   = HKDF-SHA256(master, salt = "", info = "chirp-journal/auth")
//   unlock = HKDF-SHA256(master, salt = "", info = "chirp-journal/unlock")
//
// SHA-256, HMAC, PBKDF2 and HKDF are written out here because browsers only
// offer WebCrypto on HTTPS pages, and signing in should work on a home
// network over plain HTTP too. AES-GCM (unwrapping the journal key) does
// need WebCrypto, so it only works over HTTPS or on localhost.
'use strict';

const ChirpCrypto = (() => {
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);
  const IV = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
    0x1f83d9ab, 0x5be0cd19,
  ];
  const W = new Uint32Array(64);

  // One SHA-256 compression of the 64-byte block at bytes[off] into state.
  function compress(state, bytes, off) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      W[i] =
        (bytes[j] << 24) | (bytes[j + 1] << 16) | (bytes[j + 2] << 8) |
        bytes[j + 3];
    }
    for (let i = 16; i < 64; i++) {
      const a = W[i - 15], b = W[i - 2];
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 =
        ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, h] = state;
    for (let i = 0; i < 64; i++) {
      const S1 =
        ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^
        ((e >>> 25) | (e << 7));
      const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
      const S0 =
        ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^
        ((a >>> 22) | (a << 10));
      const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    state[0] = (state[0] + a) | 0; state[1] = (state[1] + b) | 0;
    state[2] = (state[2] + c) | 0; state[3] = (state[3] + d) | 0;
    state[4] = (state[4] + e) | 0; state[5] = (state[5] + f) | 0;
    state[6] = (state[6] + g) | 0; state[7] = (state[7] + h) | 0;
  }

  // SHA-256 of `data`, continuing from `state` after `prefixBytes` bytes.
  function finish(state, data, prefixBytes) {
    const total = prefixBytes + data.length;
    const padded = new Uint8Array(((data.length + 9 + 63) >> 6) << 6);
    padded.set(data);
    padded[data.length] = 0x80;
    const bits = total * 8;
    const view = new DataView(padded.buffer);
    view.setUint32(padded.length - 8, Math.floor(bits / 0x100000000));
    view.setUint32(padded.length - 4, bits >>> 0);
    for (let off = 0; off < padded.length; off += 64) compress(state, padded, off);
    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) outView.setUint32(i * 4, state[i]);
    return out;
  }

  function sha256(data) {
    return finish(Int32Array.from(IV), data, 0);
  }

  // HMAC-SHA256 with the key's inner and outer states computed once, so
  // PBKDF2 costs two compressions per iteration.
  function hmacKey(key) {
    if (key.length > 64) key = sha256(key);
    const block = new Uint8Array(64);
    block.set(key);
    const inner = Int32Array.from(IV), outer = Int32Array.from(IV);
    const ipad = block.map((b) => b ^ 0x36), opad = block.map((b) => b ^ 0x5c);
    compress(inner, ipad, 0);
    compress(outer, opad, 0);
    return (data) =>
      finish(Int32Array.from(outer), finish(Int32Array.from(inner), data, 64), 64);
  }

  function pbkdf2(password, salt, iterations, length) {
    const mac = hmacKey(password);
    const out = new Uint8Array(length);
    for (let block = 1, done = 0; done < length; block++) {
      const first = new Uint8Array(salt.length + 4);
      first.set(salt);
      new DataView(first.buffer).setUint32(salt.length, block);
      let u = mac(first);
      const t = u.slice();
      for (let i = 1; i < iterations; i++) {
        u = mac(u);
        for (let j = 0; j < 32; j++) t[j] ^= u[j];
      }
      out.set(t.subarray(0, Math.min(32, length - done)), done);
      done += 32;
    }
    return out;
  }

  function hkdf(ikm, info, length = 32) {
    const prk = hmacKey(new Uint8Array(0))(ikm);
    const mac = hmacKey(prk);
    const out = new Uint8Array(length);
    let prev = new Uint8Array(0);
    for (let i = 1, done = 0; done < length; i++) {
      const input = new Uint8Array(prev.length + info.length + 1);
      input.set(prev);
      input.set(info, prev.length);
      input[input.length - 1] = i;
      prev = mac(input);
      out.set(prev.subarray(0, Math.min(32, length - done)), done);
      done += 32;
    }
    return out;
  }

  const utf8 = (s) => new TextEncoder().encode(s);
  const b64 = (bytes) => btoa(String.fromCharCode(...bytes));
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const b64url = (bytes) =>
    b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const random = (n) => crypto.getRandomValues(new Uint8Array(n));

  function passwordKeys(password, salt, iterations) {
    const master = pbkdf2(utf8(password), salt, iterations, 32);
    return {
      authKey: hkdf(master, utf8('chirp-journal/auth')),
      unlockKey: hkdf(master, utf8('chirp-journal/unlock')),
    };
  }

  const canSeal = () => !!(globalThis.crypto && crypto.subtle);

  async function aesKey(raw) {
    return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, [
      'encrypt',
      'decrypt',
    ]);
  }

  // base64(nonce || ciphertext || tag), like the app's `_seal`.
  async function seal(key, plain, aad) {
    const nonce = random(12);
    const sealed = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: utf8(aad) },
        await aesKey(key),
        plain,
      ),
    );
    const out = new Uint8Array(12 + sealed.length);
    out.set(nonce);
    out.set(sealed, 12);
    return b64(out);
  }

  async function open(key, sealedB64, aad) {
    const bytes = unb64(sealedB64);
    return new Uint8Array(
      await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: utf8(aad) },
        await aesKey(key),
        bytes.subarray(12),
      ),
    );
  }

  return {
    sha256, pbkdf2, hkdf, passwordKeys, utf8, b64, unb64, b64url, random,
    canSeal, seal, open,
  };
})();

if (typeof module !== 'undefined') module.exports = ChirpCrypto;
