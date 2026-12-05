#!/usr/bin/env node
/*
 * RailCop Level System -- central control server (OCC)
 * ====================================================
 * Role in the architecture:
 *   1. subscribes to every train's telemetry on the MQTT bus
 *   2. maintains the corridor picture: which train is where, how fast, and
 *      which crossings each one is about to reach
 *   3. issues authenticated CLOSE / RELEASE commands to those crossings --
 *      this is PATH B, running in parallel with the trains' direct links
 *   4. serves the train app, the operations dashboard and the REST/live API
 *
 * The server is deliberately not in the critical path: if it dies, the direct
 * path still protects the crossings, and vice versa.
 */
'use strict';

const http = require('http');
const path = require('path');

const CFG = require('../common/config.js');
const GEO = require('../common/geo.js');
const WS = require('../common/websocket.js');
const ENV = require('../common/envelope.js');
const { MqttClient } = require('../common/mqtt-client.js');
const { createLogger, C } = require('../common/logger.js');
const { computeIntent, ACTION } = require('../barrier/decision.js');
const { createStaticHandler } = require('./static.js');
const ACLCreds = require('../broker/acl.js');

const log = createLogger('occ-server', { color: C.blue, file: path.join(__dirname, '../logs/server.jsonl') });
const PROFILE = CFG.SECURITY.profile;
const track = new GEO.Track(CFG.TRACK_WAYPOINTS);

// Resolve every crossing onto the corridor once, at boot.
const crossings = CFG.CROSSINGS.map((c) => ({
  ...c, chainage: track.project(c.lat, c.lon).chainage
})).sort((a, b) => a.chainage - b.chainage);

/* ================================================================= state */

const trains = new Map();        // trainId -> live record
const barrierStates = new Map(); // crossingId -> last published state
const securityEvents = [];       // ring buffer
const brokerStats = { value: null };

const metrics = {
  startedAt: Date.now(),
  telemetryIn: 0, commandsOut: 0, rejected: {}, bySource: {},
  commandLatency: []             // ms from train timestamp to command publish
};
const bump = (o, k) => { o[k] = (o[k] || 0) + 1; };

const replayGuard = new ENV.ReplayGuard({
  windowMs: CFG.SECURITY.replayWindowMs, maxEntries: CFG.SECURITY.nonceCacheSize
});

/* --------------------------------------------- optional detection plug-in */
let detector = null;
try {
  if ((process.env.RAILCOP_DETECT || 'on') === 'off') throw { code: 'DISABLED' };
  const mod = require('../security/detector.js');
  detector = mod.createDetector ? mod.createDetector({ nodeId: 'occ-server', track, log }) : null;
  if (detector) log.info('detection layer attached', { name: detector.name || 'detector' });
} catch (e) {
  if (e.code !== 'MODULE_NOT_FOUND' && e.code !== 'DISABLED') log.warn('detector failed to load', { err: e.message });
}

/* ================================================= telemetry -> commands */

function onTelemetry(msg, arrivedAt) {
  metrics.telemetryIn++;

  const v = ENV.verify(msg, {
    profile: PROFILE,
    keyFor: (id) => CFG.SECURITY.psk[id] || CFG.SECURITY.serverKey,
    maxAgeMs: CFG.TIMING.staleTelemetryMs,
    maxSkewMs: CFG.TIMING.maxClockSkewMs,
    replayGuard
  });
  if (!v.ok) {
    bump(metrics.rejected, v.reason);
    log.sec('telemetry rejected', { reason: v.reason, trainId: msg && msg.trainId });
    recordSecurityEvent({ node: 'occ-server', kind: 'envelope_reject', detail: { reason: v.reason, trainId: msg && msg.trainId } });
    return;
  }

  const proj = (msg.chainage != null) ? { chainage: msg.chainage, offset: 0 } : track.project(msg.lat, msg.lon);
  const spec = CFG.TRAINS.find((t) => t.id === msg.trainId);
  const prev = trains.get(msg.trainId);

  const rec = {
    trainId: msg.trainId,
    name: (spec && spec.name) || msg.trainId,
    lat: msg.lat, lon: msg.lon,
    chainage: proj.chainage, offsetM: proj.offset,
    speedMps: msg.speedMps, accelMps2: msg.accelMps2,
    headingDeg: msg.headingDeg, direction: msg.direction,
    lengthM: msg.lengthM || (spec && spec.lengthM) || 200,
    seq: msg.seq, ts: msg.ts, src: msg.src || 'unknown',
    arrivedAt, latencyMs: arrivedAt - msg.ts,
    trust: null
  };
  bump(metrics.bySource, rec.src);

  if (detector) {
    const verdict = detector.inspect(rec, { previous: prev, raw: msg, path: 'central' });
    if (verdict) {
      rec.trust = verdict.score;
      rec.verdict = verdict;
      if (verdict.action === 'reject') {
        bump(metrics.rejected, 'detector:' + (verdict.label || 'anomaly'));
        log.sec('telemetry quarantined by detector', { trainId: rec.trainId, label: verdict.label, score: verdict.score });
        recordSecurityEvent({ node: 'occ-server', kind: 'detector_reject', detail: { trainId: rec.trainId, ...verdict } });
        // Do not let a quarantined sample drive commands, but keep it visible.
        trains.set(msg.trainId, { ...rec, quarantined: true });
        return;
      }
      if (verdict.action === 'flag') {
        log.warn('telemetry flagged', { trainId: rec.trainId, label: verdict.label, score: verdict.score });
        recordSecurityEvent({ node: 'occ-server', kind: 'detector_flag', detail: { trainId: rec.trainId, ...verdict } });
      }
    }
  }

  trains.set(msg.trainId, rec);
  issueCommands(rec);
}

/** Work out, for this train, which crossings need a command right now. */
function issueCommands(rec) {
  for (const c of crossings) {
    const intent = computeIntent(c.chainage, rec, CFG.TIMING);
    if (intent.action === ACTION.IGNORE) continue;

    const cmd = {
      v: 1, type: 'cmd', crossingId: c.id, trainId: rec.trainId,
      action: intent.action,
      etaSec: intent.etaSec == null ? null : +intent.etaSec.toFixed(2),
      aheadM: Math.round(intent.aheadM),
      chainage: +rec.chainage.toFixed(2), speedMps: rec.speedMps,
      direction: rec.direction, lengthM: rec.lengthM,
      reason: intent.reason, seq: rec.seq, ts: Date.now(), issuedBy: 'occ-server'
    };
    if (PROFILE === 'hardened') ENV.sign(cmd, CFG.SECURITY.serverKey);

    if (mqtt && mqtt.connected) {
      mqtt.publish(CFG.TOPIC.barrierCmd(c.id), cmd, { qos: 1 });
      metrics.commandsOut++;
      metrics.commandLatency.push(cmd.ts - rec.ts);
      if (metrics.commandLatency.length > 3000) metrics.commandLatency.shift();
    }
  }
}

function recordSecurityEvent(ev) {
  const rec = { at: Date.now(), ...ev };
  securityEvents.push(rec);
  if (securityEvents.length > 600) securityEvents.shift();
  broadcast({ kind: 'security', event: rec });
}

/* ====================================================== dashboard feed */

const liveClients = new Set();

function broadcast(obj) {
  const text = JSON.stringify(obj);
  for (const c of liveClients) { try { c.send(text); } catch (_) {} }
}

function snapshot() {
  const now = Date.now();
  const lat = metrics.commandLatency;
  const sortedLat = [...lat].sort((a, b) => a - b);
  return {
    kind: 'snapshot',
    at: now,
    profile: PROFILE,
    detector: detector ? (detector.name || 'detector') : null,
    corridor: { waypoints: CFG.TRACK_WAYPOINTS, lengthM: Math.round(track.length) },
    crossings: crossings.map((c) => ({
      id: c.id, name: c.name, lat: c.lat, lon: c.lon,
      chainage: Math.round(c.chainage), roadClass: c.roadClass,
      live: barrierStates.get(c.id) || null
    })),
    trains: [...trains.values()].map((t) => ({
      ...t, ageMs: now - t.ts,
      stale: now - t.ts > 3000
    })),
    broker: brokerStats.value,
    server: {
      uptimeSec: Math.round((now - metrics.startedAt) / 1000),
      telemetryIn: metrics.telemetryIn, commandsOut: metrics.commandsOut,
      rejected: metrics.rejected, bySource: metrics.bySource,
      commandLatencyMs: sortedLat.length ? {
        p50: sortedLat[Math.floor(sortedLat.length * 0.5)],
        p95: sortedLat[Math.floor(sortedLat.length * 0.95)],
        max: sortedLat[sortedLat.length - 1]
      } : null
    },
    securityEvents: securityEvents.slice(-80)
  };
}

/* ========================================================= http + mqtt */

let mqtt = null;

async function main() {
  const serveStatic = createStaticHandler([
    { prefix: '/train', dir: path.join(__dirname, '../train-app') },
    { prefix: '/common', dir: path.join(__dirname, '../common') },
    { prefix: '/', dir: path.join(__dirname, '../dashboard') }
  ]);

  const server = http.createServer((req, res) => {
    const urlPath = req.url.split('?')[0];
    const json = (code, body) => {
      res.writeHead(code, { 'content-type': 'application/json', 'access-control-allow-origin': '*' });
      res.end(JSON.stringify(body, null, 2));
    };

    if (urlPath === '/api/state') return json(200, snapshot());
    if (urlPath === '/api/config') {
      return json(200, {
        broker: { wsUrl: `ws://${req.headers.host.split(':')[0]}:${CFG.NET.broker.wsPort}${CFG.NET.broker.wsPath}` },
        barrierBasePort: CFG.NET.barrierBasePort,
        barrierDirectPath: CFG.NET.barrierDirectPath,
        crossings: crossings.map((c) => ({
          id: c.id, name: c.name, lat: c.lat, lon: c.lon,
          chainage: Math.round(c.chainage),
          directPort: CFG.NET.barrierBasePort + (CFG.CROSSINGS.findIndex((x) => x.id === c.id) + 1)
        })),
        trains: CFG.TRAINS,
        timing: CFG.TIMING,
        waypoints: CFG.TRACK_WAYPOINTS,
        profile: PROFILE,
        psk: PROFILE === 'hardened' ? CFG.SECURITY.psk : null,   // demo key distribution
        mqttCreds: PROFILE === 'hardened'
          ? Object.fromEntries(CFG.TRAINS.map((t) => [t.id, ACLCreds.credentialFor(t.id)]))
          : null
      });
    }
    if (urlPath === '/api/security') return json(200, { events: securityEvents });
    if (urlPath === '/api/metrics') return json(200, { server: snapshot().server, barriers: [...barrierStates.values()] });
    if (urlPath === '/health') return json(200, { ok: true, role: 'occ-server', profile: PROFILE });

    if (serveStatic(req, res, urlPath)) return;
    json(404, { error: 'not found' });
  });

  WS.attach(server, (conn) => {
    liveClients.add(conn);
    log.debug('dashboard attached', { remote: conn.remote, clients: liveClients.size });
    conn.send(JSON.stringify(snapshot()));
    conn.on('close', () => liveClients.delete(conn));
    conn.on('error', () => liveClients.delete(conn));
  }, { path: '/live' });

  await new Promise((res, rej) => { server.once('error', rej); server.listen(CFG.NET.central.httpPort, CFG.NET.host, res); });
  log.info(`OCC server on http://0.0.0.0:${CFG.NET.central.httpPort}`);
  log.info(`  dashboard  http://localhost:${CFG.NET.central.httpPort}/`);
  log.info(`  train app  http://localhost:${CFG.NET.central.httpPort}/train/`);

  /* ---- MQTT bus ---- */
  const creds = PROFILE === 'hardened' ? ACLCreds.credentialFor('occ-server') : {};
  mqtt = new MqttClient(`mqtt://127.0.0.1:${CFG.NET.broker.tcpPort}`, {
    clientId: 'occ-server', keepAlive: 20, logger: log,
    username: creds.username, password: creds.password
  });

  mqtt.subscribe(CFG.TOPIC.trainTelemetryAny, (topic, text) => {
    const arrivedAt = Date.now();
    let msg; try { msg = JSON.parse(text); } catch (_) { bump(metrics.rejected, 'bad_json'); return; }
    onTelemetry(msg, arrivedAt);
  }, 1);

  mqtt.subscribe(CFG.TOPIC.barrierStateAny, (topic, text) => {
    try {
      const st = JSON.parse(text);
      barrierStates.set(st.crossingId, st);
    } catch (_) {}
  }, 0);

  mqtt.subscribe(CFG.TOPIC.securityEvent, (topic, text) => {
    try { recordSecurityEvent(JSON.parse(text)); } catch (_) {}
  }, 0);

  mqtt.subscribe('$SYS/broker/stats', (topic, text) => {
    try { brokerStats.value = JSON.parse(text); } catch (_) {}
  }, 0);

  await mqtt.connect().catch((e) => log.error('cannot reach broker', { err: e.message }));

  // Push a full picture to dashboards at 5 Hz.
  setInterval(() => { if (liveClients.size) broadcast(snapshot()); }, 200);

  // Drop trains that have gone silent.
  setInterval(() => {
    const now = Date.now();
    for (const [id, t] of trains) if (now - t.ts > 60000) { trains.delete(id); log.info('train record expired', { id }); }
  }, 10000);

  process.on('SIGINT', () => { log.info('shutdown'); process.exit(0); });
}

main().catch((e) => { log.error('server failed to start', { err: e.message, stack: e.stack }); process.exit(1); });
