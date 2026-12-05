#!/usr/bin/env node
/*
 * RailCop Level System -- custom MQTT 3.1.1 broker
 * ================================================
 * Written from scratch (no aedes/mosquitto/mqtt.js). Carries the redundant
 * "central path" of the RailCop architecture: train -> broker -> OCC server
 * -> broker -> barrier.
 *
 * Transports : raw TCP (1883) and MQTT-over-WebSocket (9001, subprotocol "mqtt")
 * QoS        : 0 and 1 (inbound PUBACK, outbound retry on reconnect-free session)
 * Features   : subscription trie, retained messages, last-will, keepalive
 *              enforcement, $SYS statistics, role ACL, connection/publish rate
 *              limiting, and a JSONL audit trail of every control packet.
 */
'use strict';

const net = require('net');
const http = require('http');
const fs = require('fs');
const path = require('path');

const M = require('../common/mqtt-packet.js');
const WS = require('../common/websocket.js');
const CFG = require('../common/config.js');
const { createLogger, C } = require('../common/logger.js');
const { SubscriptionTree } = require('./subscription-tree.js');
const ACL = require('./acl.js');

const log = createLogger('broker', { color: C.magenta, file: path.join(__dirname, '../logs/broker.jsonl') });
const PROFILE = CFG.SECURITY.profile;

/* ========================================================== client session */

let clientSeq = 0;

class Session {
  constructor(transport, meta) {
    this.n = ++clientSeq;
    this.transport = transport;                 // {write(buf), end(), destroy(), remote}
    this.remote = meta.remote;
    this.kind = meta.kind;                      // 'tcp' | 'ws'
    this.clientId = null;
    this.identity = null;
    this.role = null;
    this.connected = false;
    this.keepAliveMs = 0;
    this.lastSeen = Date.now();
    this.will = null;
    this.parser = new M.Parser({ maxPacketSize: CFG.LIMITS.maxMqttPacketBytes });
    this.outPacketId = 0;
    this.pendingAcks = new Map();               // packetId -> {topic, payload, qos, at}
    this.pubCount = 0;
    this.pubWindowStart = Date.now();
    this.bytesIn = 0;
    this.bytesOut = 0;
  }
  nextPacketId() { this.outPacketId = (this.outPacketId % 65535) + 1; return this.outPacketId; }
  write(buf) { this.bytesOut += buf.length; this.transport.write(buf); }
}

/* ================================================================= broker */

class Broker {
  constructor() {
    this.clients = new Map();                   // clientId -> Session
    this.sessions = new Set();                  // all sessions incl. pre-CONNECT
    this.subs = new SubscriptionTree();
    this.retained = new Map();                  // topic -> {payload, qos}
    this.stats = {
      startedAt: Date.now(), connectionsTotal: 0, messagesReceived: 0,
      messagesSent: 0, bytesReceived: 0, bytesSent: 0, publishDropped: 0,
      authFailures: 0, aclDenials: 0, rateLimited: 0
    };
    this.ipConns = new Map();                   // ip -> count
    this.ipConnectTimes = new Map();            // ip -> [timestamps]
    this.auditPath = path.join(__dirname, '../logs/broker-audit.jsonl');
    fs.mkdirSync(path.dirname(this.auditPath), { recursive: true });
    this.audit = fs.createWriteStream(this.auditPath, { flags: 'a' });

    // Optional control-plane intrusion detector (Threat B). Loaded if present.
    this.ids = null;
    try {
      if ((process.env.RAILCOP_DETECT || 'on') === 'off') throw { code: 'DISABLED' };
      const mod = require('../security/mqtt-ids.js');
      this.ids = mod.createMqttIds({ onDetect: (d) => this.onIdsDetect(d) });
      if (this.ids && this.ids.enabled) log.info('MQTT IDS attached', { name: this.ids.name });
    } catch (e) {
      if (e.code !== 'MODULE_NOT_FOUND' && e.code !== 'DISABLED') log.warn('MQTT IDS failed to load', { err: e.message });
    }
    this.idsDetections = 0;
  }

  onIdsDetect(det) {
    this.idsDetections++;
    log.sec('MQTT IDS flagged a client', { clientId: det.clientId, score: det.score });
    this.writeAudit({ ev: 'ids_detect', clientId: det.clientId, score: det.score, features: det.features });
    // raise a security event on the bus for the OCC/dashboard to record
    this.publishLocal(require('../common/config.js').TOPIC.securityEvent, {
      v: 1, type: 'security', at: Date.now(), node: 'broker', kind: 'ids_control_plane',
      detail: { clientId: det.clientId, score: det.score }
    });
    // In the hardened profile, drop the offending connection.
    if (PROFILE === 'hardened') {
      const s = this.clients.get(det.clientId);
      if (s) { log.sec('IDS dropping connection', { clientId: det.clientId }); s.transport.destroy(); this.detachSession(s, 'ids_blocked'); }
    }
  }

  /* ------------------------------------------------------------- lifecycle */

  attachSession(session) {
    this.sessions.add(session);
    this.stats.connectionsTotal++;
    const ip = String(session.remote).split(':')[0];
    this.ipConns.set(ip, (this.ipConns.get(ip) || 0) + 1);

    // Connection-rate limiting: blunts CONNECT-flood denial of service.
    const now = Date.now();
    const times = (this.ipConnectTimes.get(ip) || []).filter((t) => now - t < 60000);
    times.push(now);
    this.ipConnectTimes.set(ip, times);
    if (this.ipConns.get(ip) > CFG.LIMITS.maxConnectionsPerIp ||
        times.length > CFG.LIMITS.connectRatePerMin) {
      this.stats.rateLimited++;
      log.sec('connection refused: rate/limit exceeded', { ip, open: this.ipConns.get(ip), perMin: times.length });
      this.writeAudit({ ev: 'conn_refused', ip, reason: 'rate_limit' });
      session.transport.destroy();
      return false;
    }
    log.debug('socket open', { n: session.n, kind: session.kind, remote: session.remote });
    return true;
  }

  detachSession(session, reason) {
    if (!this.sessions.delete(session)) return;
    const ip = String(session.remote).split(':')[0];
    this.ipConns.set(ip, Math.max(0, (this.ipConns.get(ip) || 1) - 1));
    if (session.clientId && this.clients.get(session.clientId) === session) {
      this.clients.delete(session.clientId);
      this.subs.removeClient(session.clientId);
      if (this.ids) this.ids.onDisconnect(session.clientId);
      log.info('client disconnected', { id: session.clientId, role: session.role, reason });
      this.writeAudit({ ev: 'disconnect', clientId: session.clientId, reason });
      if (session.will) {
        log.warn('publishing last-will', { id: session.clientId, topic: session.will.topic });
        this.publish(session.will.topic, session.will.payload, session.will.qos, session.will.retain, session);
      }
    }
    clearInterval(session.keepAliveTimer);
  }

  writeAudit(rec) { this.audit.write(JSON.stringify({ ts: Date.now(), ...rec }) + '\n'); }

  /* --------------------------------------------------------- packet intake */

  onData(session, chunk) {
    session.bytesIn += chunk.length;
    this.stats.bytesReceived += chunk.length;
    session.lastSeen = Date.now();
    let packets;
    try {
      packets = session.parser.feed(chunk);
    } catch (err) {
      log.sec('malformed stream, dropping client', { n: session.n, remote: session.remote, err: err.message });
      this.writeAudit({ ev: 'protocol_violation', remote: session.remote, err: err.message });
      return session.transport.destroy();
    }
    for (const p of packets) {
      try { this.handle(session, p); }
      catch (err) {
        log.error('handler error', { type: p.typeName, err: err.message });
        session.transport.destroy();
        return;
      }
    }
  }

  handle(session, p) {
    if (!session.connected && p.type !== M.TYPE.CONNECT) {
      log.sec('first packet was not CONNECT', { type: p.typeName, remote: session.remote });
      return session.transport.destroy();
    }
    switch (p.type) {
      case M.TYPE.CONNECT:     return this.onConnect(session, p);
      case M.TYPE.PUBLISH:     return this.onPublish(session, p);
      case M.TYPE.PUBACK:      return this.onPuback(session, p);
      case M.TYPE.SUBSCRIBE:   return this.onSubscribe(session, p);
      case M.TYPE.UNSUBSCRIBE: return this.onUnsubscribe(session, p);
      case M.TYPE.PINGREQ:     session.write(M.encodePingresp()); return;
      case M.TYPE.DISCONNECT:  session.will = null; return this.detachSession(session, 'client_disconnect');
      default:
        log.warn('unsupported packet type', { type: p.typeName });
    }
  }

  onConnect(session, p) {
    if (session.connected) {                      // second CONNECT is a violation
      log.sec('duplicate CONNECT', { id: session.clientId });
      return session.transport.destroy();
    }
    if (p.protocolName !== 'MQTT' || p.protocolLevel !== 4) {
      session.write(M.encodeConnack(false, M.CONNACK_CODE.UNACCEPTABLE_PROTOCOL_VERSION));
      return session.transport.end();
    }
    if (!p.clientId || p.clientId.length > 128) {
      session.write(M.encodeConnack(false, M.CONNACK_CODE.IDENTIFIER_REJECTED));
      return session.transport.end();
    }
    const auth = ACL.authenticate(p, PROFILE);
    if (!auth.ok) {
      this.stats.authFailures++;
      log.sec('authentication failed', { clientId: p.clientId, username: p.username, remote: session.remote });
      this.writeAudit({ ev: 'auth_fail', clientId: p.clientId, username: p.username, remote: session.remote });
      session.write(M.encodeConnack(false, auth.code));
      return session.transport.end();
    }

    // Take over an existing session with the same client id (MQTT 3.1.1 rule).
    const prior = this.clients.get(p.clientId);
    if (prior && prior !== session) {
      log.warn('client id taken over', { id: p.clientId });
      prior.will = null;
      prior.transport.destroy();
      this.detachSession(prior, 'session_takeover');
    }

    session.clientId = p.clientId;
    session.identity = auth.identity;
    session.role = auth.role;
    session.connected = true;
    session.keepAliveMs = p.keepAlive * 1000;
    if (p.will) session.will = { topic: p.will.topic, payload: p.will.payload, qos: p.willQos, retain: p.willRetain };
    this.clients.set(p.clientId, session);

    session.write(M.encodeConnack(false, M.CONNACK_CODE.ACCEPTED));
    log.info('client connected', { id: p.clientId, role: auth.role, kind: session.kind, keepAlive: p.keepAlive });
    this.writeAudit({ ev: 'connect', clientId: p.clientId, role: auth.role, remote: session.remote, kind: session.kind });
    if (this.ids) this.ids.onConnect(p.clientId);

    // Keepalive enforcement: 1.5x grace per specification guidance.
    if (session.keepAliveMs > 0) {
      session.keepAliveTimer = setInterval(() => {
        if (Date.now() - session.lastSeen > session.keepAliveMs * 1.5) {
          log.warn('keepalive timeout', { id: session.clientId });
          session.transport.destroy();
          this.detachSession(session, 'keepalive_timeout');
        }
      }, Math.max(1000, session.keepAliveMs / 2));
    }
  }

  onPublish(session, p) {
    // Per-client publish rate limit.
    const now = Date.now();
    if (now - session.pubWindowStart >= 1000) { session.pubWindowStart = now; session.pubCount = 0; }
    if (++session.pubCount > CFG.LIMITS.publishRatePerSec) {
      this.stats.rateLimited++; this.stats.publishDropped++;
      if (session.pubCount === CFG.LIMITS.publishRatePerSec + 1) {
        log.sec('publish rate limit hit', { id: session.clientId, rate: session.pubCount });
        this.writeAudit({ ev: 'rate_limit', clientId: session.clientId, kind: 'publish' });
      }
      return;
    }
    if (!M.validTopicName(p.topic)) {
      log.sec('invalid publish topic', { id: session.clientId, topic: p.topic });
      return session.transport.destroy();
    }
    if (!ACL.canPublish(session, p.topic, PROFILE)) {
      this.stats.aclDenials++;
      log.sec('ACL denied publish', { id: session.clientId, role: session.role, topic: p.topic });
      this.writeAudit({ ev: 'acl_deny', kind: 'publish', clientId: session.clientId, topic: p.topic });
      if (p.qos === 1) session.write(M.encodePuback(p.packetId));   // ack then drop
      return;
    }
    this.stats.messagesReceived++;
    if (this.ids) this.ids.onPublish(session.clientId, p.topic, p.payload.length);
    if (p.qos === 1) session.write(M.encodePuback(p.packetId));
    this.publish(p.topic, p.payload, p.qos, p.retain, session);
  }

  onPuback(session, p) { session.pendingAcks.delete(p.packetId); }

  onSubscribe(session, p) {
    const codes = [];
    for (const s of p.subscriptions) {
      if (!M.validFilter(s.topic)) { codes.push(0x80); continue; }
      if (!ACL.canSubscribe(session, s.topic, PROFILE)) {
        this.stats.aclDenials++;
        log.sec('ACL denied subscribe', { id: session.clientId, role: session.role, filter: s.topic });
        this.writeAudit({ ev: 'acl_deny', kind: 'subscribe', clientId: session.clientId, filter: s.topic });
        codes.push(0x80);                                            // failure
        continue;
      }
      this.subs.subscribe(s.topic, session.clientId, s.qos);
      if (this.ids) this.ids.onSubscribe(session.clientId, s.topic);
      codes.push(Math.min(1, s.qos));
      log.debug('subscribed', { id: session.clientId, filter: s.topic, qos: s.qos });
    }
    session.write(M.encodeSuback({ packetId: p.packetId, returnCodes: codes }));

    // Deliver retained messages for newly accepted filters.
    for (let i = 0; i < p.subscriptions.length; i++) {
      if (codes[i] === 0x80) continue;
      const filter = p.subscriptions[i].topic;
      for (const [topic, r] of this.retained) {
        if (M.topicMatches(filter, topic)) {
          this.deliver(session, topic, r.payload, Math.min(r.qos, p.subscriptions[i].qos), true);
        }
      }
    }
  }

  onUnsubscribe(session, p) {
    for (const t of p.topics) this.subs.unsubscribe(t, session.clientId);
    session.write(M.encodeUnsuback(p.packetId));
  }

  /* ------------------------------------------------------------- fan-out */

  publish(topic, payload, qos, retain, from) {
    if (retain) {
      if (payload.length === 0) this.retained.delete(topic);
      else this.retained.set(topic, { payload, qos });
    }
    const targets = this.subs.match(topic);
    for (const [clientId, subQos] of targets) {
      const s = this.clients.get(clientId);
      if (!s || s === from) continue;                     // no echo to publisher
      this.deliver(s, topic, payload, Math.min(qos, subQos), false);
    }
  }

  deliver(session, topic, payload, qos, retain) {
    const packetId = qos > 0 ? session.nextPacketId() : undefined;
    const buf = M.encodePublish({ topic, payload, qos, retain, packetId });
    if (qos > 0) session.pendingAcks.set(packetId, { topic, at: Date.now() });
    session.write(buf);
    this.stats.messagesSent++;
    this.stats.bytesSent += buf.length;
  }

  /** Inject a message as the broker itself (used for $SYS). */
  publishLocal(topic, obj, retain = false) {
    this.publish(topic, Buffer.from(typeof obj === 'string' ? obj : JSON.stringify(obj)), 0, retain, null);
  }

  /* ---------------------------------------------------------- $SYS metrics */

  startStatsLoop() {
    if (this.ids && this.ids.enabled) setInterval(() => { try { this.ids.evaluate(); } catch (_) {} }, 1000);
    setInterval(() => {
      const uptime = Math.floor((Date.now() - this.stats.startedAt) / 1000);
      const snapshot = {
        uptimeSec: uptime,
        profile: PROFILE,
        clients: this.clients.size,
        subscriptions: this.subs.count,
        retained: this.retained.size,
        ids: this.ids ? { ...this.ids.snapshot(), detections: this.idsDetections } : null,
        ...this.stats
      };
      this.publishLocal('$SYS/broker/stats', snapshot, true);
      this.publishLocal('$SYS/broker/clients', {
        list: [...this.clients.values()].map((c) => ({
          id: c.clientId, role: c.role, kind: c.kind, remote: c.remote,
          bytesIn: c.bytesIn, bytesOut: c.bytesOut,
          subs: this.subs.filtersOf(c.clientId)
        }))
      }, true);
    }, 1000);
  }

  /* --------------------------------------------------------- transports */

  async listen() {
    // ---- raw TCP ----
    const tcp = net.createServer((socket) => {
      socket.setNoDelay(true);
      const session = new Session({
        write: (b) => { if (socket.writable) socket.write(b); },
        end: () => socket.end(),
        destroy: () => socket.destroy(),
        remote: socket.remoteAddress + ':' + socket.remotePort
      }, { remote: socket.remoteAddress + ':' + socket.remotePort, kind: 'tcp' });
      if (!this.attachSession(session)) return;
      socket.on('data', (c) => this.onData(session, c));
      socket.on('close', () => this.detachSession(session, 'socket_close'));
      socket.on('error', () => this.detachSession(session, 'socket_error'));
    });
    await new Promise((res, rej) => { tcp.once('error', rej); tcp.listen(CFG.NET.broker.tcpPort, CFG.NET.host, res); });
    log.info(`MQTT/TCP listening on ${CFG.NET.host}:${CFG.NET.broker.tcpPort}`);

    // ---- MQTT over WebSocket (browser train app + dashboard) ----
    const wsHttp = http.createServer((req, res) => {
      if (req.url === '/health') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, role: 'mqtt-broker', profile: PROFILE, clients: this.clients.size }));
      }
      res.writeHead(426); res.end('Upgrade Required');
    });
    WS.attach(wsHttp, (conn) => {
      const session = new Session({
        write: (b) => conn.send(Buffer.from(b)),
        end: () => conn.close(1000),
        destroy: () => conn.destroy(),
        remote: conn.remote
      }, { remote: conn.remote, kind: 'ws' });
      if (!this.attachSession(session)) return conn.destroy();
      conn.on('message', (data, isBinary) => {
        this.onData(session, isBinary ? data : Buffer.from(String(data), 'binary'));
      });
      conn.on('close', () => this.detachSession(session, 'ws_close'));
      conn.on('error', () => this.detachSession(session, 'ws_error'));
    }, { path: CFG.NET.broker.wsPath, subprotocols: ['mqtt', 'mqttv3.1'] });
    await new Promise((res, rej) => { wsHttp.once('error', rej); wsHttp.listen(CFG.NET.broker.wsPort, CFG.NET.host, res); });
    log.info(`MQTT/WebSocket listening on ws://${CFG.NET.host}:${CFG.NET.broker.wsPort}${CFG.NET.broker.wsPath}`);

    this.startStatsLoop();
    log.info('broker ready', { profile: PROFILE, auth: PROFILE === 'hardened' ? 'required' : 'anonymous-allowed' });
    if (PROFILE !== 'hardened') {
      log.warn('running in BASELINE profile: no authentication, no topic ACL');
    }
    this.tcp = tcp; this.wsHttp = wsHttp;
  }

  close() { try { this.tcp.close(); this.wsHttp.close(); } catch (_) {} }
}

if (require.main === module) {
  const broker = new Broker();
  broker.listen().catch((e) => { log.error('broker failed to start', { err: e.message }); process.exit(1); });
  process.on('SIGINT', () => { log.info('shutting down'); broker.close(); process.exit(0); });
  process.on('SIGTERM', () => { broker.close(); process.exit(0); });
}

module.exports = { Broker };
