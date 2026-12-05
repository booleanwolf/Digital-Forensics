/*
 * RailCop Level System -- minimal RFC 6455 WebSocket server + client (Node.js)
 * ---------------------------------------------------------------------------
 * Implemented from scratch on top of `net`/`http` so the whole stack runs with
 * zero third-party packages. Supports text/binary frames, fragmentation,
 * ping/pong keepalive and the close handshake. No permessage-deflate.
 */
'use strict';

const crypto = require('crypto');
const http = require('http');
const net = require('net');
const { EventEmitter } = require('events');

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const OP = { CONT: 0x0, TEXT: 0x1, BINARY: 0x2, CLOSE: 0x8, PING: 0x9, PONG: 0xa };

const acceptKey = (key) =>
  crypto.createHash('sha1').update(key + GUID).digest('base64');

/* --------------------------------------------------------------- framing */

function buildFrame(opcode, payload, mask) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload || '');
  const len = data.length;
  let header;
  if (len < 126) header = Buffer.alloc(2);
  else if (len < 65536) { header = Buffer.alloc(4); header.writeUInt16BE(len, 2); }
  else { header = Buffer.alloc(10); header.writeUInt32BE(0, 2); header.writeUInt32BE(len, 6); }
  header[0] = 0x80 | opcode;                                  // FIN + opcode
  header[1] = len < 126 ? len : (len < 65536 ? 126 : 127);
  if (!mask) return Buffer.concat([header, data]);
  header[1] |= 0x80;
  const key = crypto.randomBytes(4);
  const masked = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i++) masked[i] = data[i] ^ key[i & 3];
  return Buffer.concat([header, key, masked]);
}

/** Incremental frame parser; `onMessage(opcode, buffer)` per complete message. */
class FrameParser {
  constructor({ maxPayload = 4 << 20, onMessage, onControl, onError }) {
    this.buf = Buffer.alloc(0);
    this.maxPayload = maxPayload;
    this.onMessage = onMessage; this.onControl = onControl; this.onError = onError;
    this.fragOp = null; this.frags = [];
  }
  feed(chunk) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    for (;;) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0], b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0, opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f, off = 2;
      if (len === 126) { if (this.buf.length < 4) return; len = this.buf.readUInt16BE(2); off = 4; }
      else if (len === 127) {
        if (this.buf.length < 10) return;
        const hi = this.buf.readUInt32BE(2), lo = this.buf.readUInt32BE(6);
        if (hi !== 0) return this.onError(new Error('frame too large'));
        len = lo; off = 10;
      }
      if (len > this.maxPayload) return this.onError(new Error('payload exceeds limit'));
      const keyLen = masked ? 4 : 0;
      if (this.buf.length < off + keyLen + len) return;        // wait for more
      let payload = this.buf.subarray(off + keyLen, off + keyLen + len);
      if (masked) {
        const key = this.buf.subarray(off, off + 4);
        const out = Buffer.allocUnsafe(len);
        for (let i = 0; i < len; i++) out[i] = payload[i] ^ key[i & 3];
        payload = out;
      } else {
        payload = Buffer.from(payload);
      }
      this.buf = this.buf.subarray(off + keyLen + len);

      if (opcode >= 0x8) { this.onControl(opcode, payload); continue; }   // control frames
      if (opcode === OP.CONT) {
        if (this.fragOp == null) return this.onError(new Error('unexpected continuation'));
        this.frags.push(payload);
      } else {
        if (this.fragOp != null) return this.onError(new Error('interleaved fragments'));
        if (!fin) { this.fragOp = opcode; this.frags = [payload]; continue; }
        this.onMessage(opcode, payload); continue;
      }
      if (fin) {
        const op = this.fragOp, data = Buffer.concat(this.frags);
        this.fragOp = null; this.frags = [];
        this.onMessage(op, data);
      }
    }
  }
}

/* ------------------------------------------------------------ connection */

class WSConnection extends EventEmitter {
  /** @param {net.Socket} socket @param {boolean} isClient clients must mask */
  constructor(socket, isClient = false) {
    super();
    this.socket = socket;
    this.isClient = isClient;
    this.closed = false;
    this.remote = socket.remoteAddress + ':' + socket.remotePort;
    this.parser = new FrameParser({
      onMessage: (op, data) => {
        if (op === OP.TEXT) this.emit('message', data.toString('utf8'), false);
        else this.emit('message', data, true);
      },
      onControl: (op, data) => {
        if (op === OP.PING) this._raw(buildFrame(OP.PONG, data, this.isClient));
        else if (op === OP.PONG) this.emit('pong', data);
        else if (op === OP.CLOSE) {
          const code = data.length >= 2 ? data.readUInt16BE(0) : 1005;
          if (!this.closed) { this.closed = true; this._raw(buildFrame(OP.CLOSE, data, this.isClient)); }
          this.socket.end();
          this.emit('close', code);
        }
      },
      onError: (err) => { this.emit('error', err); this.destroy(); }
    });
    socket.on('data', (c) => { try { this.parser.feed(c); } catch (e) { this.emit('error', e); this.destroy(); } });
    socket.on('close', () => { if (!this.closed) { this.closed = true; this.emit('close', 1006); } });
    socket.on('error', (e) => this.emit('error', e));
    socket.setNoDelay(true);
  }
  _raw(buf) { if (this.socket.writable) this.socket.write(buf); }
  send(data) {
    if (this.closed) return false;
    const isBin = Buffer.isBuffer(data) || data instanceof Uint8Array;
    const payload = isBin ? Buffer.from(data.buffer || data, data.byteOffset || 0, data.byteLength ?? data.length) : Buffer.from(String(data), 'utf8');
    this._raw(buildFrame(isBin ? OP.BINARY : OP.TEXT, payload, this.isClient));
    return true;
  }
  ping(data) { this._raw(buildFrame(OP.PING, data || Buffer.alloc(0), this.isClient)); }
  close(code = 1000, reason = '') {
    if (this.closed) return;
    this.closed = true;
    const r = Buffer.from(reason, 'utf8');
    const p = Buffer.allocUnsafe(2 + r.length);
    p.writeUInt16BE(code, 0); r.copy(p, 2);
    this._raw(buildFrame(OP.CLOSE, p, this.isClient));
    this.socket.end();
  }
  destroy() { this.closed = true; try { this.socket.destroy(); } catch (_) {} }
}

/* ---------------------------------------------------------------- server */

/**
 * Attach WebSocket upgrade handling to an http.Server.
 * @param {http.Server} server
 * @param {(conn: WSConnection, req: http.IncomingMessage) => void} onConnection
 * @param {{path?: string, subprotocols?: string[]}} opts
 */
function attach(server, onConnection, opts = {}) {
  server.on('upgrade', (req, socket, head) => {
    const key = req.headers['sec-websocket-key'];
    const ver = req.headers['sec-websocket-version'];
    if (String(req.headers.upgrade || '').toLowerCase() !== 'websocket' || !key || ver !== '13') {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n'); return socket.destroy();
    }
    if (opts.path) {
      const p = req.url.split('?')[0];
      if (p !== opts.path) { socket.write('HTTP/1.1 404 Not Found\r\n\r\n'); return socket.destroy(); }
    }
    const lines = [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      'Sec-WebSocket-Accept: ' + acceptKey(key)
    ];
    // Negotiate a subprotocol if the client offered one we support.
    let chosen = null;
    if (opts.subprotocols && req.headers['sec-websocket-protocol']) {
      const offered = req.headers['sec-websocket-protocol'].split(',').map((s) => s.trim());
      chosen = offered.find((p) => opts.subprotocols.includes(p)) || null;
      if (chosen) lines.push('Sec-WebSocket-Protocol: ' + chosen);
    }
    socket.write(lines.join('\r\n') + '\r\n\r\n');
    const conn = new WSConnection(socket, false);
    conn.protocol = chosen;
    conn.url = req.url;
    if (head && head.length) conn.parser.feed(head);
    onConnection(conn, req);
  });
  return server;
}

/** Stand up an http.Server that only speaks WebSocket. */
function createServer(port, onConnection, opts = {}) {
  const server = http.createServer((req, res) => { res.writeHead(426); res.end('Upgrade Required'); });
  attach(server, onConnection, opts);
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, opts.host || '0.0.0.0', () => resolve(server));
  });
}

/* ---------------------------------------------------------------- client */

/** Connect to ws://host:port/path. Resolves with a WSConnection. */
function connect(url, opts = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const key = crypto.randomBytes(16).toString('base64');
    const port = u.port ? Number(u.port) : 80;
    const socket = net.connect({ host: u.hostname, port }, () => {
      const headers = [
        `GET ${u.pathname || '/'}${u.search || ''} HTTP/1.1`,
        `Host: ${u.hostname}:${port}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${key}`,
        'Sec-WebSocket-Version: 13'
      ];
      if (opts.protocols) headers.push('Sec-WebSocket-Protocol: ' + [].concat(opts.protocols).join(', '));
      socket.write(headers.join('\r\n') + '\r\n\r\n');
    });
    socket.setTimeout(opts.timeout || 10000, () => { socket.destroy(new Error('ws connect timeout')); });
    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf('\r\n\r\n');
      if (idx < 0) return;
      const headerText = buf.subarray(0, idx).toString('latin1');
      const rest = buf.subarray(idx + 4);
      socket.removeListener('data', onData);
      socket.setTimeout(0);
      if (!/^HTTP\/1\.1 101/.test(headerText)) {
        socket.destroy();
        return reject(new Error('ws handshake failed: ' + headerText.split('\r\n')[0]));
      }
      const m = /sec-websocket-accept:\s*(\S+)/i.exec(headerText);
      if (!m || m[1] !== acceptKey(key)) { socket.destroy(); return reject(new Error('bad Sec-WebSocket-Accept')); }
      const conn = new WSConnection(socket, true);
      if (rest.length) conn.parser.feed(rest);
      resolve(conn);
    };
    socket.on('data', onData);
    socket.once('error', reject);
  });
}

module.exports = { OP, attach, createServer, connect, WSConnection, buildFrame, FrameParser, acceptKey };
