/*
 * RailCop Level System -- MQTT 3.1.1 packet codec
 * ------------------------------------------------
 * A from-scratch implementation of the MQTT v3.1.1 (OASIS) wire format.
 * No external dependencies. Runs unchanged in Node.js and in the browser
 * (Node's Buffer is a Uint8Array subclass, so Uint8Array-only code is portable).
 *
 * Supported packet types: CONNECT, CONNACK, PUBLISH, PUBACK, SUBSCRIBE,
 * SUBACK, UNSUBSCRIBE, UNSUBACK, PINGREQ, PINGRESP, DISCONNECT.
 * Supported QoS levels: 0 (at most once) and 1 (at least once).
 */
'use strict';

(function (root, factory) {
  const mod = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = mod;
  else root.MQTTPacket = mod;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {

  const TYPE = {
    CONNECT: 1, CONNACK: 2, PUBLISH: 3, PUBACK: 4, PUBREC: 5, PUBREL: 6,
    PUBCOMP: 7, SUBSCRIBE: 8, SUBACK: 9, UNSUBSCRIBE: 10, UNSUBACK: 11,
    PINGREQ: 12, PINGRESP: 13, DISCONNECT: 14
  };
  const TYPE_NAME = Object.fromEntries(Object.entries(TYPE).map(([k, v]) => [v, k]));

  const CONNACK_CODE = {
    ACCEPTED: 0,
    UNACCEPTABLE_PROTOCOL_VERSION: 1,
    IDENTIFIER_REJECTED: 2,
    SERVER_UNAVAILABLE: 3,
    BAD_CREDENTIALS: 4,
    NOT_AUTHORIZED: 5
  };

  const enc = new TextEncoder();
  const dec = new TextDecoder('utf-8');

  /* ----------------------------------------------------------- byte writer */
  class Writer {
    constructor() { this.b = []; }
    u8(v) { this.b.push(v & 0xff); return this; }
    u16(v) { this.b.push((v >> 8) & 0xff, v & 0xff); return this; }
    bytes(u8arr) { for (let i = 0; i < u8arr.length; i++) this.b.push(u8arr[i]); return this; }
    /** UTF-8 string prefixed with a 2-byte big-endian length */
    str(s) { const u = enc.encode(s == null ? '' : String(s)); this.u16(u.length); return this.bytes(u); }
    get length() { return this.b.length; }
    toU8() { return new Uint8Array(this.b); }
  }

  /** Variable Byte Integer (MQTT "Remaining Length"), 1..4 bytes */
  function encodeVarInt(n) {
    if (n < 0 || n > 268435455) throw new RangeError('remaining length out of range: ' + n);
    const out = [];
    do {
      let digit = n % 128;
      n = Math.floor(n / 128);
      if (n > 0) digit |= 0x80;
      out.push(digit);
    } while (n > 0);
    return out;
  }

  /** Decode a Variable Byte Integer. Returns {value, size} or null if incomplete. */
  function decodeVarInt(u8, offset) {
    let multiplier = 1, value = 0, size = 0, byte;
    do {
      if (offset + size >= u8.length) return null;      // need more bytes
      if (size === 4) throw new Error('malformed remaining length');
      byte = u8[offset + size];
      value += (byte & 0x7f) * multiplier;
      multiplier *= 128;
      size++;
    } while ((byte & 0x80) !== 0);
    return { value, size };
  }

  function frame(type, flags, payloadWriter) {
    const body = payloadWriter.toU8();
    const rl = encodeVarInt(body.length);
    const out = new Uint8Array(1 + rl.length + body.length);
    out[0] = ((type & 0x0f) << 4) | (flags & 0x0f);
    out.set(rl, 1);
    out.set(body, 1 + rl.length);
    return out;
  }

  /* -------------------------------------------------------------- encoders */

  function encodeConnect(o) {
    const w = new Writer();
    w.str('MQTT').u8(4);                               // protocol name + level 4 (3.1.1)
    let flags = 0;
    if (o.cleanSession !== false) flags |= 0x02;
    if (o.will) {
      flags |= 0x04;
      flags |= (o.will.qos || 0) << 3;
      if (o.will.retain) flags |= 0x20;
    }
    if (o.password != null) flags |= 0x40;
    if (o.username != null) flags |= 0x80;
    w.u8(flags);
    w.u16(o.keepAlive == null ? 60 : o.keepAlive);
    w.str(o.clientId || '');
    if (o.will) { w.str(o.will.topic); const p = toU8(o.will.payload); w.u16(p.length); w.bytes(p); }
    if (o.username != null) w.str(o.username);
    if (o.password != null) { const p = toU8(o.password); w.u16(p.length); w.bytes(p); }
    return frame(TYPE.CONNECT, 0, w);
  }

  function encodeConnack(sessionPresent, returnCode) {
    const w = new Writer();
    w.u8(sessionPresent ? 1 : 0).u8(returnCode & 0xff);
    return frame(TYPE.CONNACK, 0, w);
  }

  function encodePublish(o) {
    const w = new Writer();
    w.str(o.topic);
    const qos = o.qos || 0;
    if (qos > 0) w.u16(o.packetId);
    w.bytes(toU8(o.payload));
    let flags = (qos << 1);
    if (o.retain) flags |= 0x01;
    if (o.dup) flags |= 0x08;
    return frame(TYPE.PUBLISH, flags, w);
  }

  function encodePuback(packetId) {
    return frame(TYPE.PUBACK, 0, new Writer().u16(packetId));
  }

  function encodeSubscribe(o) {
    const w = new Writer();
    w.u16(o.packetId);
    for (const s of o.subscriptions) w.str(s.topic).u8(s.qos || 0);
    return frame(TYPE.SUBSCRIBE, 0x02, w);             // SUBSCRIBE must use flags 0010
  }

  function encodeSuback(o) {
    const w = new Writer();
    w.u16(o.packetId);
    for (const rc of o.returnCodes) w.u8(rc);
    return frame(TYPE.SUBACK, 0, w);
  }

  function encodeUnsubscribe(o) {
    const w = new Writer();
    w.u16(o.packetId);
    for (const t of o.topics) w.str(t);
    return frame(TYPE.UNSUBSCRIBE, 0x02, w);
  }

  function encodeUnsuback(packetId) {
    return frame(TYPE.UNSUBACK, 0, new Writer().u16(packetId));
  }

  const encodePingreq = () => frame(TYPE.PINGREQ, 0, new Writer());
  const encodePingresp = () => frame(TYPE.PINGRESP, 0, new Writer());
  const encodeDisconnect = () => frame(TYPE.DISCONNECT, 0, new Writer());

  /* -------------------------------------------------------------- decoders */

  class Reader {
    constructor(u8) { this.u8 = u8; this.i = 0; }
    get remaining() { return this.u8.length - this.i; }
    u8r() { this.need(1); return this.u8[this.i++]; }
    u16r() { this.need(2); const v = (this.u8[this.i] << 8) | this.u8[this.i + 1]; this.i += 2; return v; }
    strr() { const n = this.u16r(); this.need(n); const s = dec.decode(this.u8.subarray(this.i, this.i + n)); this.i += n; return s; }
    rest() { const s = this.u8.subarray(this.i); this.i = this.u8.length; return s; }
    need(n) { if (this.remaining < n) throw new Error('truncated packet'); }
  }

  /** Decode one complete packet given its fixed-header byte and variable body. */
  function decodeBody(headerByte, body) {
    const type = (headerByte >> 4) & 0x0f;
    const flags = headerByte & 0x0f;
    const r = new Reader(body);
    const p = { type, typeName: TYPE_NAME[type] || 'RESERVED_' + type, flags };

    switch (type) {
      case TYPE.CONNECT: {
        p.protocolName = r.strr();
        p.protocolLevel = r.u8r();
        const cf = r.u8r();
        p.cleanSession = !!(cf & 0x02);
        p.willFlag = !!(cf & 0x04);
        p.willQos = (cf >> 3) & 0x03;
        p.willRetain = !!(cf & 0x20);
        p.hasPassword = !!(cf & 0x40);
        p.hasUsername = !!(cf & 0x80);
        p.keepAlive = r.u16r();
        p.clientId = r.strr();
        if (p.willFlag) { p.will = { topic: r.strr() }; const n = r.u16r(); r.need(n); p.will.payload = body.subarray(r.i, r.i + n); r.i += n; }
        if (p.hasUsername) p.username = r.strr();
        if (p.hasPassword) { const n = r.u16r(); r.need(n); p.password = dec.decode(body.subarray(r.i, r.i + n)); r.i += n; }
        break;
      }
      case TYPE.CONNACK:
        p.sessionPresent = !!(r.u8r() & 0x01);
        p.returnCode = r.u8r();
        break;
      case TYPE.PUBLISH:
        p.dup = !!(flags & 0x08);
        p.qos = (flags >> 1) & 0x03;
        p.retain = !!(flags & 0x01);
        p.topic = r.strr();
        if (p.qos > 0) p.packetId = r.u16r();
        p.payload = r.rest();
        break;
      case TYPE.PUBACK: case TYPE.PUBREC: case TYPE.PUBREL:
      case TYPE.PUBCOMP: case TYPE.UNSUBACK:
        p.packetId = r.u16r();
        break;
      case TYPE.SUBSCRIBE:
        p.packetId = r.u16r();
        p.subscriptions = [];
        while (r.remaining > 0) { const topic = r.strr(); const qos = r.u8r() & 0x03; p.subscriptions.push({ topic, qos }); }
        break;
      case TYPE.SUBACK:
        p.packetId = r.u16r();
        p.returnCodes = [];
        while (r.remaining > 0) p.returnCodes.push(r.u8r());
        break;
      case TYPE.UNSUBSCRIBE:
        p.packetId = r.u16r();
        p.topics = [];
        while (r.remaining > 0) p.topics.push(r.strr());
        break;
      case TYPE.PINGREQ: case TYPE.PINGRESP: case TYPE.DISCONNECT:
        break;
      default:
        throw new Error('unsupported MQTT packet type ' + type);
    }
    return p;
  }

  /**
   * Incremental stream parser. Handles TCP segmentation: feed() accepts any
   * chunking and returns however many whole packets are now available.
   */
  class Parser {
    constructor(opts) {
      this.buf = new Uint8Array(0);
      this.maxPacketSize = (opts && opts.maxPacketSize) || 1 << 20; // 1 MiB guard
    }
    feed(chunk) {
      const c = toU8(chunk);
      const merged = new Uint8Array(this.buf.length + c.length);
      merged.set(this.buf, 0); merged.set(c, this.buf.length);
      this.buf = merged;
      const out = [];
      for (;;) {
        if (this.buf.length < 2) break;
        const vi = decodeVarInt(this.buf, 1);
        if (!vi) break;                                      // length field incomplete
        const total = 1 + vi.size + vi.value;
        if (total > this.maxPacketSize) throw new Error('packet exceeds max size (' + total + ')');
        if (this.buf.length < total) break;                  // body incomplete
        const headerByte = this.buf[0];
        const body = this.buf.subarray(1 + vi.size, total);
        out.push(decodeBody(headerByte, body));
        this.buf = this.buf.subarray(total);
      }
      return out;
    }
  }

  /* --------------------------------------------------------------- helpers */

  function toU8(x) {
    if (x == null) return new Uint8Array(0);
    if (x instanceof Uint8Array) return x;
    if (typeof x === 'string') return enc.encode(x);
    if (x instanceof ArrayBuffer) return new Uint8Array(x);
    if (Array.isArray(x)) return new Uint8Array(x);
    if (x.buffer instanceof ArrayBuffer) return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
    return enc.encode(String(x));
  }

  const utf8Decode = (u8) => dec.decode(toU8(u8));

  /**
   * MQTT topic filter match ('+' single level, '#' multi level).
   * Per spec, wildcards never match topics beginning with '$'.
   */
  function topicMatches(filter, topic) {
    if (filter === topic) return true;
    const f = filter.split('/'), t = topic.split('/');
    if ((f[0] === '#' || f[0] === '+') && t[0].startsWith('$')) return false;
    let i = 0;
    for (; i < f.length; i++) {
      if (f[i] === '#') return true;                    // '#' must be last; matches rest
      if (i >= t.length) return f[i] === '' && i === t.length;
      if (f[i] !== '+' && f[i] !== t[i]) return false;
    }
    return i === t.length;
  }

  /** Validate a topic filter for SUBSCRIBE. */
  function validFilter(filter) {
    if (typeof filter !== 'string' || filter.length === 0) return false;
    const parts = filter.split('/');
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (p === '#' && i !== parts.length - 1) return false;
      if (p.length > 1 && (p.includes('#') || p.includes('+'))) return false;
    }
    return true;
  }

  /** Validate a topic name for PUBLISH (no wildcards allowed). */
  function validTopicName(topic) {
    return typeof topic === 'string' && topic.length > 0 &&
      !topic.includes('#') && !topic.includes('+');
  }

  return {
    TYPE, TYPE_NAME, CONNACK_CODE,
    encodeConnect, encodeConnack, encodePublish, encodePuback,
    encodeSubscribe, encodeSuback, encodeUnsubscribe, encodeUnsuback,
    encodePingreq, encodePingresp, encodeDisconnect,
    encodeVarInt, decodeVarInt, decodeBody, Parser,
    toU8, utf8Decode, topicMatches, validFilter, validTopicName
  };
});
