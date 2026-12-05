/*
 * RailCop -- MQTT 3.1.1 client, built on common/mqtt-packet.js.
 * ------------------------------------------------------------
 * One implementation serves three environments:
 *   mqtt://host:port  -> raw TCP           (Node services)
 *   ws://host:port/p  -> WebSocket         (Node services and the browser app)
 * Features: auto-reconnect with backoff, keepalive PINGREQ, QoS 0/1 publish,
 * subscription restore after reconnect, per-topic handlers.
 */
'use strict';

(function (root, factory) {
  const mod = factory(
    typeof require === 'function' ? require('./mqtt-packet.js') : root.MQTTPacket,
    typeof require === 'function' ? require : null
  );
  if (typeof module !== 'undefined' && module.exports) module.exports = mod;
  else root.MQTTClient = mod;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (M, req) {

  const isNode = typeof process !== 'undefined' && process.versions && process.versions.node;

  class MqttClient {
    /**
     * @param {string} url  mqtt://host:port or ws://host:port/path
     * @param {object} opts {clientId, username, password, keepAlive, will,
     *                       reconnectMs, onConnect, onClose, onError, logger}
     */
    constructor(url, opts = {}) {
      this.url = url;
      this.opts = opts;
      this.clientId = opts.clientId || 'railcop-' + Math.random().toString(16).slice(2, 10);
      this.keepAlive = opts.keepAlive == null ? 30 : opts.keepAlive;
      this.handlers = [];                      // [{filter, fn}]
      this.subscriptions = new Map();          // filter -> qos  (restored on reconnect)
      this.connected = false;
      this.closedByUser = false;
      this.packetId = 0;
      this.inflight = new Map();
      this.parser = new M.Parser();
      this.reconnectMs = opts.reconnectMs == null ? 1000 : opts.reconnectMs;
      this.reconnectAttempt = 0;
      this.stats = { sent: 0, received: 0, reconnects: 0 };
      this._connWaiters = [];
    }

    log(level, msg, f) { if (this.opts.logger) this.opts.logger[level](msg, f); }

    nextId() { this.packetId = (this.packetId % 65535) + 1; return this.packetId; }

    /* ------------------------------------------------------------ connect */

    connect() {
      this.closedByUser = false;
      return new Promise((resolve, reject) => {
        this._connWaiters.push({ resolve, reject });
        this._open();
      });
    }

    _open() {
      const u = this.url;
      const onOpen = () => {
        this.parser = new M.Parser();
        this._send(M.encodeConnect({
          clientId: this.clientId, keepAlive: this.keepAlive, cleanSession: true,
          username: this.opts.username, password: this.opts.password, will: this.opts.will
        }));
      };
      const onBytes = (buf) => this._onBytes(buf);
      const onClosed = () => this._onClosed();

      if (u.startsWith('mqtt://') || u.startsWith('tcp://')) {
        const net = req('net');
        const m = /^(?:mqtt|tcp):\/\/([^:/]+)(?::(\d+))?/.exec(u);
        const sock = net.connect({ host: m[1], port: Number(m[2] || 1883) }, onOpen);
        sock.setNoDelay(true);
        sock.on('data', onBytes);
        sock.on('close', onClosed);
        sock.on('error', (e) => { this.log('debug', 'socket error', { err: e.message }); });
        this.tx = { send: (b) => sock.write(Buffer.from(b)), close: () => sock.end(), destroy: () => sock.destroy() };
      } else if (isNode) {
        const WS = req('./websocket.js');
        WS.connect(u, { protocols: 'mqtt' }).then((conn) => {
          this.tx = { send: (b) => conn.send(Buffer.from(b)), close: () => conn.close(), destroy: () => conn.destroy() };
          conn.on('message', (d, bin) => onBytes(bin ? d : Buffer.from(String(d), 'binary')));
          conn.on('close', onClosed);
          conn.on('error', () => {});
          onOpen();
        }).catch(() => { this._onClosed(); });
      } else {
        const sock = new WebSocket(u, 'mqtt');
        sock.binaryType = 'arraybuffer';
        sock.onopen = onOpen;
        sock.onmessage = (ev) => onBytes(new Uint8Array(ev.data));
        sock.onclose = onClosed;
        sock.onerror = () => {};
        this.tx = { send: (b) => { if (sock.readyState === 1) sock.send(b); }, close: () => sock.close(), destroy: () => sock.close() };
      }
    }

    _send(bytes) { this.stats.sent++; if (this.tx) this.tx.send(bytes); }

    _onBytes(buf) {
      let packets;
      try { packets = this.parser.feed(buf); }
      catch (e) { this.log('warn', 'parse error, resetting link', { err: e.message }); return this.tx.destroy(); }
      for (const p of packets) this._onPacket(p);
    }

    _onPacket(p) {
      this.stats.received++;
      switch (p.type) {
        case M.TYPE.CONNACK:
          if (p.returnCode !== 0) {
            const err = new Error('CONNACK refused, code ' + p.returnCode);
            this.log('error', 'broker refused connection', { code: p.returnCode });
            this._settle(err);
            this.closedByUser = true;           // do not hammer a refusing broker
            return this.tx.destroy();
          }
          this.connected = true;
          this.reconnectAttempt = 0;
          this.log('info', 'connected to broker', { url: this.url, clientId: this.clientId });
          // Restore subscriptions after a reconnect.
          if (this.subscriptions.size) {
            const subs = [...this.subscriptions.entries()].map(([topic, qos]) => ({ topic, qos }));
            this._send(M.encodeSubscribe({ packetId: this.nextId(), subscriptions: subs }));
          }
          this._startPing();
          this._settle(null);
          if (this.opts.onConnect) this.opts.onConnect(this);
          return;
        case M.TYPE.PUBLISH: {
          if (p.qos === 1) this._send(M.encodePuback(p.packetId));
          const text = M.utf8Decode(p.payload);
          for (const h of this.handlers) {
            if (M.topicMatches(h.filter, p.topic)) {
              try { h.fn(p.topic, text, p); } catch (e) { this.log('error', 'handler threw', { err: e.message, topic: p.topic }); }
            }
          }
          return;
        }
        case M.TYPE.PUBACK: this.inflight.delete(p.packetId); return;
        case M.TYPE.SUBACK:
          if (p.returnCodes.some((c) => c === 0x80)) this.log('warn', 'subscription refused by broker', { codes: p.returnCodes });
          return;
        case M.TYPE.PINGRESP: this.lastPong = Date.now(); return;
        default: return;
      }
    }

    _settle(err) {
      const w = this._connWaiters; this._connWaiters = [];
      for (const { resolve, reject } of w) err ? reject(err) : resolve(this);
    }

    _startPing() {
      clearInterval(this.pingTimer);
      if (this.keepAlive <= 0) return;
      this.pingTimer = setInterval(() => {
        if (this.connected) this._send(M.encodePingreq());
      }, Math.max(1000, (this.keepAlive * 1000) / 2));
    }

    _onClosed() {
      const was = this.connected;
      this.connected = false;
      clearInterval(this.pingTimer);
      if (was) { this.log('warn', 'link to broker lost'); if (this.opts.onClose) this.opts.onClose(); }
      if (this.closedByUser || this.reconnectMs <= 0) return this._settle(was ? null : new Error('connection closed'));
      this.reconnectAttempt++;
      this.stats.reconnects++;
      const delay = Math.min(this.reconnectMs * Math.pow(1.6, Math.min(this.reconnectAttempt, 8)), 15000);
      setTimeout(() => { if (!this.closedByUser) this._open(); }, delay);
    }

    /* --------------------------------------------------------------- api */

    publish(topic, payload, opts = {}) {
      if (!this.connected) return false;
      const qos = opts.qos || 0;
      const packetId = qos > 0 ? this.nextId() : undefined;
      const body = typeof payload === 'string' ? payload : JSON.stringify(payload);
      if (qos > 0) this.inflight.set(packetId, { topic, at: Date.now() });
      this._send(M.encodePublish({ topic, payload: body, qos, retain: !!opts.retain, packetId }));
      return true;
    }

    subscribe(filter, fn, qos = 0) {
      this.handlers.push({ filter, fn });
      this.subscriptions.set(filter, qos);
      if (this.connected) this._send(M.encodeSubscribe({ packetId: this.nextId(), subscriptions: [{ topic: filter, qos }] }));
      return this;
    }

    unsubscribe(filter) {
      this.handlers = this.handlers.filter((h) => h.filter !== filter);
      this.subscriptions.delete(filter);
      if (this.connected) this._send(M.encodeUnsubscribe({ packetId: this.nextId(), topics: [filter] }));
    }

    end() {
      this.closedByUser = true;
      clearInterval(this.pingTimer);
      if (this.connected) { try { this._send(M.encodeDisconnect()); } catch (_) {} }
      if (this.tx) setTimeout(() => this.tx.destroy(), 20);
      this.connected = false;
    }
  }

  return { MqttClient };
});
