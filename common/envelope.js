/*
 * RailCop -- message envelope: canonical form, HMAC authentication, replay guard.
 *
 * Every operational message on both paths uses this envelope so the direct link
 * and the MQTT link carry byte-identical semantics and can be compared.
 * Under the `baseline` profile signatures are absent; under `hardened` they are
 * produced and required.
 */
'use strict';

(function (root, factory) {
  const isNode = typeof require === 'function' && typeof module !== 'undefined';
  const mod = factory(isNode ? require('crypto') : null, isNode);
  if (isNode) module.exports = mod; else root.RailEnvelope = mod;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (nodeCrypto, isNode) {

  const SIGNED_FIELDS = [
    'v', 'type', 'trainId', 'crossingId', 'seq', 'ts', 'nonce',
    'lat', 'lon', 'chainage', 'speedMps', 'accelMps2', 'headingDeg',
    'direction', 'lengthM', 'action', 'etaSec', 'reason', 'issuedBy'
  ];

  /** Deterministic serialisation of the authenticated subset of fields. */
  function canonical(msg) {
    const parts = [];
    for (const k of SIGNED_FIELDS) {
      if (msg[k] === undefined || msg[k] === null) continue;
      const v = typeof msg[k] === 'number' ? round6(msg[k]) : msg[k];
      parts.push(k + '=' + v);
    }
    return parts.join('|');
  }
  const round6 = (n) => (Number.isFinite(n) ? Math.round(n * 1e6) / 1e6 : 0);

  /* ------------------------------------------------------- HMAC-SHA256 */

  function hmacNode(keyHex, data) {
    return nodeCrypto.createHmac('sha256', Buffer.from(keyHex, 'hex'))
      .update(data, 'utf8').digest('hex');
  }

  /** Browser path: WebCrypto, async. */
  async function hmacWeb(keyHex, data) {
    const keyBytes = new Uint8Array(keyHex.match(/../g).map((h) => parseInt(h, 16)));
    const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
    return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  function randomNonce() {
    if (isNode) return nodeCrypto.randomBytes(8).toString('hex');
    const a = new Uint8Array(8); crypto.getRandomValues(a);
    return [...a].map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  /** Attach nonce + signature (Node, synchronous). */
  function sign(msg, keyHex) {
    msg.nonce = msg.nonce || randomNonce();
    msg.sig = hmacNode(keyHex, canonical(msg));
    return msg;
  }

  /** Attach nonce + signature (browser, async). */
  async function signAsync(msg, keyHex) {
    msg.nonce = msg.nonce || randomNonce();
    msg.sig = await hmacWeb(keyHex, canonical(msg));
    return msg;
  }

  /* ----------------------------------------------------- replay defence */

  class ReplayGuard {
    constructor({ windowMs = 5000, maxEntries = 4096 } = {}) {
      this.windowMs = windowMs; this.maxEntries = maxEntries;
      this.seen = new Map();        // nonce -> ts
      this.highSeq = new Map();     // trainId -> highest accepted seq
    }
    /** @returns {{ok:boolean, reason?:string}} */
    check(msg, now = Date.now()) {
      if (msg.nonce) {
        if (this.seen.has(msg.nonce)) return { ok: false, reason: 'nonce_replay' };
        this.seen.set(msg.nonce, now);
        if (this.seen.size > this.maxEntries) {
          for (const [n, t] of this.seen) { if (now - t > this.windowMs) this.seen.delete(n); }
          while (this.seen.size > this.maxEntries) this.seen.delete(this.seen.keys().next().value);
        }
      }
      if (typeof msg.seq === 'number' && msg.trainId) {
        const hi = this.highSeq.get(msg.trainId);
        if (hi !== undefined && msg.seq <= hi) return { ok: false, reason: 'stale_sequence' };
        this.highSeq.set(msg.trainId, msg.seq);
      }
      return { ok: true };
    }
  }

  /* ----------------------------------------------------- verification */

  /**
   * Structural + cryptographic + freshness validation.
   * @param {object} msg
   * @param {object} opts {profile, keyFor(id)->hex, maxSkewMs, maxAgeMs, replayGuard, now}
   */
  function verify(msg, opts) {
    const now = opts.now || Date.now();
    if (!msg || typeof msg !== 'object') return { ok: false, reason: 'not_an_object' };
    if (msg.v !== 1) return { ok: false, reason: 'bad_version' };
    if (!msg.type) return { ok: false, reason: 'missing_type' };
    if (typeof msg.ts !== 'number') return { ok: false, reason: 'missing_timestamp' };

    const age = now - msg.ts;
    if (age > (opts.maxAgeMs || 2500)) return { ok: false, reason: 'stale', ageMs: age };
    if (age < -(opts.maxSkewMs || 1500)) return { ok: false, reason: 'future_timestamp', ageMs: age };

    if (opts.profile === 'hardened') {
      const id = msg.type === 'cmd' ? (msg.issuedBy || 'occ') : msg.trainId;
      const key = opts.keyFor ? opts.keyFor(id) : null;
      if (!key) return { ok: false, reason: 'no_key_for_identity' };
      if (!msg.sig) return { ok: false, reason: 'missing_signature' };
      const expect = hmacNode(key, canonical(msg));
      const a = Buffer.from(expect, 'hex'), b = Buffer.from(String(msg.sig), 'hex');
      if (a.length !== b.length || !nodeCrypto.timingSafeEqual(a, b)) {
        return { ok: false, reason: 'bad_signature' };
      }
      if (opts.replayGuard) {
        const r = opts.replayGuard.check(msg, now);
        if (!r.ok) return { ok: false, reason: r.reason };
      }
    }
    return { ok: true, ageMs: age };
  }

  return { SIGNED_FIELDS, canonical, sign, signAsync, verify, randomNonce, ReplayGuard,
           hmac: isNode ? hmacNode : hmacWeb };
});
