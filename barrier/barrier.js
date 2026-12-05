#!/usr/bin/env node
/*
 * RailCop Level System -- level-crossing barrier controller
 * ========================================================
 * One process per crossing. It receives the same operational intent over two
 * independent paths and acts on whichever arrives first:
 *
 *   PATH A (direct)   train phone  ---WebSocket/UDP--->  this controller
 *   PATH B (central)  train phone  --MQTT-->  broker --> OCC server
 *                                                   --> broker --> this controller
 *
 * Neither path is a backup that has to be switched in: both run continuously,
 * so the loss of either one is invisible to the road user. Divergence between
 * them is itself an alarm.
 *
 * Usage: node barrier/barrier.js --id LC-03
 */
'use strict';

const http = require('http');
const dgram = require('dgram');
const path = require('path');

const CFG = require('../common/config.js');
const GEO = require('../common/geo.js');
const WS = require('../common/websocket.js');
const ENV = require('../common/envelope.js');
const { MqttClient } = require('../common/mqtt-client.js');
const { createLogger, C } = require('../common/logger.js');
const { ACTION, STATE, PATH, computeIntent, Arbiter, BoomActuator } = require('./decision.js');
const ACLCreds = require('../broker/acl.js');

/* ---------------------------------------------------------------- startup */

const argv = process.argv.slice(2);
const argOf = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const CROSSING_ID = argOf('--id', 'LC-01');

const crossing = CFG.CROSSINGS.find((c) => c.id === CROSSING_ID);
if (!crossing) { console.error('unknown crossing id: ' + CROSSING_ID); process.exit(1); }

const index = CFG.CROSSINGS.indexOf(crossing) + 1;
const HTTP_PORT = CFG.NET.barrierBasePort + index;
const UDP_PORT = CFG.NET.barrierUdpBasePort + index;
const PROFILE = CFG.SECURITY.profile;
const DEFENSE_ON = (process.env.RAILCOP_DETECT || 'on') !== 'off';

const track = new GEO.Track(CFG.TRACK_WAYPOINTS);
const chainage = track.project(crossing.lat, crossing.lon).chainage;

const log = createLogger(CROSSING_ID, {
  color: C.yellow,
  file: path.join(__dirname, `../logs/barrier-${CROSSING_ID}.jsonl`)
});

/* --------------------------------------------- optional detection plug-in */
// The security phase drops a module here; without it the controller runs the
// stock (baseline) validation only.
let detector = null;
try {
  if ((process.env.RAILCOP_DETECT || 'on') === 'off') throw { code: 'DISABLED' };
  const mod = require('../security/detector.js');
  detector = mod.createDetector ? mod.createDetector({ crossingId: CROSSING_ID, chainage, track, log }) : null;
  if (detector) log.info('detection layer attached', { name: detector.name || 'detector' });
} catch (e) {
  if (e.code !== 'MODULE_NOT_FOUND' && e.code !== 'DISABLED') log.warn('detector failed to load', { err: e.message });
}

/* ================================================================= state */

const replayGuard = new ENV.ReplayGuard({
  windowMs: CFG.SECURITY.replayWindowMs, maxEntries: CFG.SECURITY.nonceCacheSize
});

const metrics = {
  startedAt: Date.now(),
  rx: { direct: 0, central: 0 },
  rejected: {},                 // reason -> count
  quarantined: 0,
  actuations: 0,
  closures: 0,
  escalations: [],
  pathOutage: { direct: false, central: false },
  lastRx: { direct: 0, central: 0 }
};
const bump = (obj, k) => { obj[k] = (obj[k] || 0) + 1; };

const arbiter = new Arbiter({
  corroborationWindowMs: 2500,
  onEscalate: (e) => {
    metrics.escalations.push({ at: Date.now(), ...e });
    if (metrics.escalations.length > 100) metrics.escalations.shift();
    log.sec('PATH DIVERGENCE: the two channels disagree', e);
    publishSecurityEvent('path_divergence', e);
  }
});

const boom = new BoomActuator({
  travelMs: CFG.TIMING.barrierTravelMs,
  reopenHoldMs: CFG.TIMING.reopenHoldMs,
  watchdogMs: CFG.TIMING.watchdogMs,
  onChange: (rec) => {
    metrics.actuations++;
    if (rec.to === STATE.CLOSING) metrics.closures++;
    const level = rec.to === STATE.FAILSAFE_CLOSED ? 'sec' : 'info';
    log[level](`boom ${rec.from} -> ${rec.to}`, rec);
    publishState(rec);
    if (rec.to === STATE.FAILSAFE_CLOSED) publishSecurityEvent('failsafe_engaged', rec);
  }
});

/* --------------------------------------------------- telemetry bookkeeping */

const trainView = new Map();   // trainId -> last accepted telemetry + derived

function ingestTelemetry(msg, pathName, arrivedAt) {
  metrics.rx[pathName]++;
  metrics.lastRx[pathName] = arrivedAt;

  // ---- layer 1: envelope validation (structure, freshness, signature) ----
  const v = ENV.verify(msg, {
    profile: PROFILE,
    keyFor: (id) => CFG.SECURITY.psk[id] || CFG.SECURITY.serverKey,
    maxAgeMs: CFG.TIMING.staleTelemetryMs,
    maxSkewMs: CFG.TIMING.maxClockSkewMs,
    replayGuard
  });
  if (!v.ok) {
    bump(metrics.rejected, v.reason);
    log.sec('message rejected', { path: pathName, reason: v.reason, trainId: msg && msg.trainId });
    publishSecurityEvent('envelope_reject', { path: pathName, reason: v.reason, trainId: msg && msg.trainId });
    return;
  }

  // ---- derive the one-dimensional view used by the decision logic ----
  const proj = (msg.chainage != null)
    ? { chainage: msg.chainage, offset: 0 }
    : track.project(msg.lat, msg.lon);
  const derived = {
    trainId: msg.trainId,
    chainage: proj.chainage,
    offsetM: proj.offset,
    speedMps: msg.speedMps,
    accelMps2: msg.accelMps2,
    direction: msg.direction,
    lengthM: msg.lengthM || 200,
    ts: msg.ts,
    seq: msg.seq,
    src: msg.src,
    path: pathName
  };

  // ---- layer 2: pluggable detection (security phase) ----
  if (detector) {
    const verdict = detector.inspect(derived, { previous: trainView.get(msg.trainId), raw: msg, path: pathName });
    if (verdict && verdict.action === 'reject') {
      metrics.quarantined++;
      bump(metrics.rejected, 'detector:' + (verdict.label || 'anomaly'));
      log.sec('message quarantined by detector', { path: pathName, trainId: msg.trainId, label: verdict.label, score: verdict.score, reasons: verdict.reasons });
      publishSecurityEvent('detector_reject', { path: pathName, trainId: msg.trainId, label: verdict.label, score: verdict.score, reasons: verdict.reasons });
      // SECURITY-AWARE FAIL-SAFE: do not act on the falsified sample, but do not
      // simply drop it either. If the LAST TRUSTED position had this train
      // approaching the crossing, coast on that trusted state and bias toward a
      // closed road. A spoof can then cause at most a nuisance closure, never an
      // unsafe opening in front of a real train.
      // Bias toward a closed road if EITHER the last trusted position OR the
      // (untrusted but conservatively used) reported position puts this train in
      // the approach zone. Reported position is only ever used to CLOSE, never to
      // open, so a spoof cannot exploit it.
      const candidates = [];
      if (verdict.lastTrusted && verdict.lastTrusted.chainage != null) candidates.push({ s: verdict.lastTrusted, basis: 'last_trusted' });
      if (derived.chainage != null) candidates.push({ s: derived, basis: 'reported_conservative' });
      let held = null;
      for (const c of candidates) {
        if (computeIntent(chainage, c.s, CFG.TIMING).action === ACTION.CLOSE) { held = c; break; }
      }
      if (held) {
        const fresh = boom.reserve(msg.trainId, { reason: 'security_holddown', viaPath: pathName, basis: held.basis });
        if (fresh) {
          log.sec('security hold-down: biasing crossing closed', { trainId: msg.trainId, basis: held.basis, chainage: Math.round(held.s.chainage) });
          publishSecurityEvent('security_holddown', { crossingId: CROSSING_ID, trainId: msg.trainId, basis: held.basis, chainage: Math.round(held.s.chainage) });
        }
      }
      return;
    }
    if (verdict && verdict.action === 'flag') {
      log.warn('message flagged, still actioned', { trainId: msg.trainId, label: verdict.label, score: verdict.score });
      publishSecurityEvent('detector_flag', { path: pathName, trainId: msg.trainId, ...verdict });
    }
    derived.trust = verdict ? verdict.score : null;
  }

  trainView.set(msg.trainId, derived);

  // ---- layer 3: operational decision ----
  const intent = computeIntent(chainage, derived, CFG.TIMING);
  applyIntent(intent, derived, pathName, arrivedAt);
}

function applyIntent(intent, derived, pathName, arrivedAt) {
  if (intent.action === ACTION.IGNORE) {
    if (boom.reservations.has(derived.trainId)) boom.touch();
    return;
  }

  // PHYSICAL CROSS-VALIDATION (defence-in-depth, works without cryptography):
  // a RELEASE is only honoured if independently-sensed telemetry for the same
  // train agrees the train has cleared. A forged RELEASE (rogue command on the
  // central path) is refused because the barrier's own direct-path telemetry
  // still shows the train on or approaching the crossing. This closes the gap
  // where the arbiter keys on action and would otherwise treat a RELEASE as a
  // fresh decision rather than a contradiction of the live CLOSE.
  if (DEFENSE_ON && intent.action === ACTION.RELEASE) {
    const local = trainView.get(derived.trainId);
    const fresh = local && (Date.now() - local.ts) < CFG.TIMING.staleTelemetryMs * 3;
    if (fresh && local.path !== pathName) {
      const localIntent = computeIntent(chainage, local, CFG.TIMING);
      if (localIntent.action === ACTION.CLOSE) {
        bump(metrics.rejected, 'release_crosscheck');
        log.sec('RELEASE refused: contradicts independent telemetry', {
          trainId: derived.trainId, commandPath: pathName, witnessPath: local.path,
          witnessChainage: Math.round(local.chainage), reason: intent.reason
        });
        publishSecurityEvent('release_crosscheck_refused', {
          crossingId: CROSSING_ID, trainId: derived.trainId, commandPath: pathName, witnessPath: local.path
        });
        return;
      }
    }
  }

  const key = `${derived.trainId}:${intent.action}`;
  const decision = arbiter.offer({ key, action: intent.action, path: pathName, at: arrivedAt });

  if (decision.role === 'confirm') {
    boom.touch();
    log.debug(`corroborated by ${pathName}`, { trainId: derived.trainId, action: intent.action, winnerWasAheadMs: decision.deltaMs, winner: decision.winner });
    return;
  }
  if (decision.role === 'repeat') { boom.touch(); return; }

  if (intent.action === ACTION.CLOSE) {
    const fresh = boom.reserve(derived.trainId, {
      reason: intent.reason, etaSec: intent.etaSec, aheadM: Math.round(intent.aheadM), viaPath: pathName
    });
    if (fresh) {
      log.info(`CLOSE for ${derived.trainId}`, {
        wonBy: pathName, etaSec: intent.etaSec == null ? null : +intent.etaSec.toFixed(1),
        aheadM: Math.round(intent.aheadM), reason: intent.reason
      });
    }
  } else if (intent.action === ACTION.RELEASE) {
    if (boom.release(derived.trainId, { reason: intent.reason, viaPath: pathName })) {
      log.info(`RELEASE for ${derived.trainId}`, { wonBy: pathName, reason: intent.reason });
    }
  }
}

/* --------------------------------------- PATH B: central command from OCC */

function ingestCommand(msg, arrivedAt) {
  metrics.rx.central++;
  metrics.lastRx.central = arrivedAt;
  const v = ENV.verify(msg, {
    profile: PROFILE,
    keyFor: () => CFG.SECURITY.serverKey,
    maxAgeMs: CFG.TIMING.staleTelemetryMs,
    maxSkewMs: CFG.TIMING.maxClockSkewMs,
    replayGuard
  });
  if (!v.ok) {
    bump(metrics.rejected, 'cmd:' + v.reason);
    log.sec('central command rejected', { reason: v.reason });
    publishSecurityEvent('cmd_reject', { reason: v.reason, trainId: msg && msg.trainId });
    return;
  }
  if (msg.crossingId !== CROSSING_ID) return;

  const derived = {
    trainId: msg.trainId, chainage: msg.chainage, speedMps: msg.speedMps,
    direction: msg.direction, lengthM: msg.lengthM || 200, ts: msg.ts, seq: msg.seq,
    path: PATH.CENTRAL, src: 'occ'
  };
  if (!trainView.has(msg.trainId)) trainView.set(msg.trainId, derived);
  applyIntent({ action: msg.action, etaSec: msg.etaSec, aheadM: msg.aheadM ?? 0, reason: 'occ:' + msg.reason },
    derived, PATH.CENTRAL, arrivedAt);
}

/* ------------------------------------------------------------- publishing */

let mqtt = null;

function publishState(trigger) {
  if (!mqtt || !mqtt.connected) return;
  mqtt.publish(CFG.TOPIC.barrierState(CROSSING_ID), {
    v: 1, type: 'state', crossingId: CROSSING_ID, name: crossing.name,
    lat: crossing.lat, lon: crossing.lon, chainage: Math.round(chainage),
    ts: Date.now(), ...boom.snapshot(),
    arbiter: arbiter.summary(),
    rx: metrics.rx, rejected: metrics.rejected, quarantined: metrics.quarantined,
    pathHealth: pathHealth(), trigger: trigger || null, profile: PROFILE,
    detector: detector ? (detector.name || 'detector') : null
  }, { retain: true });
}

function publishSecurityEvent(kind, detail) {
  if (!mqtt || !mqtt.connected) return;
  mqtt.publish(CFG.TOPIC.securityEvent, {
    v: 1, type: 'security', at: Date.now(), node: CROSSING_ID, kind, detail
  });
}

function pathHealth() {
  const now = Date.now();
  const grade = (last) => {
    if (!last) return 'never';
    const age = now - last;
    return age < 1500 ? 'up' : age < 5000 ? 'degraded' : 'down';
  };
  return { direct: grade(metrics.lastRx.direct), central: grade(metrics.lastRx.central) };
}

/* ------------------------------------------------------------- transports */

async function main() {
  log.info(`crossing ${CROSSING_ID} "${crossing.name}"`, {
    chainageM: Math.round(chainage), httpPort: HTTP_PORT, udpPort: UDP_PORT, profile: PROFILE
  });

  /* ---- PATH A: direct link from trains (WebSocket + UDP) ---- */
  const server = http.createServer((req, res) => {
    const url = req.url.split('?')[0];
    const json = (code, body) => {
      res.writeHead(code, { 'content-type': 'application/json', 'access-control-allow-origin': '*' });
      res.end(JSON.stringify(body, null, 2));
    };
    if (url === '/status') {
      return json(200, {
        crossingId: CROSSING_ID, name: crossing.name, roadClass: crossing.roadClass,
        lat: crossing.lat, lon: crossing.lon, chainageM: Math.round(chainage),
        profile: PROFILE, detector: detector ? (detector.name || 'detector') : null,
        ...boom.snapshot(), pathHealth: pathHealth(),
        trains: [...trainView.values()].map((t) => ({
          trainId: t.trainId, chainage: Math.round(t.chainage), speedMps: t.speedMps,
          direction: t.direction, ageMs: Date.now() - t.ts, lastPath: t.path
        }))
      });
    }
    if (url === '/metrics') {
      return json(200, {
        uptimeSec: Math.round((Date.now() - metrics.startedAt) / 1000),
        ...metrics, arbiter: arbiter.summary(),
        boomHistory: boom.history.slice(-40)
      });
    }
    if (url === '/history') return json(200, boom.history);
    json(404, { error: 'not found', endpoints: ['/status', '/metrics', '/history', 'ws ' + CFG.NET.barrierDirectPath] });
  });

  WS.attach(server, (conn, req) => {
    const who = (new URL(req.url, 'http://x')).searchParams.get('train') || 'unknown';
    log.info('direct link established', { train: who, remote: conn.remote });
    conn.send(JSON.stringify({ v: 1, type: 'hello', crossingId: CROSSING_ID, name: crossing.name,
      chainage: Math.round(chainage), lat: crossing.lat, lon: crossing.lon, profile: PROFILE }));
    conn.on('message', (data) => {
      const arrivedAt = Date.now();
      let msg; try { msg = JSON.parse(String(data)); } catch (_) {
        bump(metrics.rejected, 'bad_json'); return;
      }
      if (msg.type === 'telemetry') ingestTelemetry(msg, PATH.DIRECT, arrivedAt);
    });
    conn.on('close', () => log.info('direct link closed', { train: who }));
    conn.on('error', () => {});
  }, { path: CFG.NET.barrierDirectPath });

  await new Promise((res, rej) => { server.once('error', rej); server.listen(HTTP_PORT, CFG.NET.host, res); });
  log.info(`direct path listening on ws://0.0.0.0:${HTTP_PORT}${CFG.NET.barrierDirectPath} (HTTP /status,/metrics)`);

  // UDP variant of the direct path, for native/embedded trainborne units.
  const udp = dgram.createSocket('udp4');
  udp.on('message', (buf) => {
    const arrivedAt = Date.now();
    let msg; try { msg = JSON.parse(buf.toString('utf8')); } catch (_) { bump(metrics.rejected, 'bad_json'); return; }
    if (msg.type === 'telemetry') ingestTelemetry(msg, PATH.DIRECT, arrivedAt);
  });
  await new Promise((res) => udp.bind(UDP_PORT, res));
  log.info(`direct path (UDP) listening on 0.0.0.0:${UDP_PORT}`);

  /* ---- PATH B: central path via the MQTT broker ---- */
  const creds = PROFILE === 'hardened' ? ACLCreds.credentialFor(CROSSING_ID) : {};
  mqtt = new MqttClient(`mqtt://127.0.0.1:${CFG.NET.broker.tcpPort}`, {
    clientId: CROSSING_ID, keepAlive: 20, logger: log,
    username: creds.username, password: creds.password,
    will: { topic: CFG.TOPIC.barrierState(CROSSING_ID), qos: 0, retain: true,
            payload: JSON.stringify({ v: 1, type: 'state', crossingId: CROSSING_ID, state: 'OFFLINE', ts: Date.now() }) },
    onConnect: () => { publishState({ note: 'online' }); }
  });
  mqtt.subscribe(CFG.TOPIC.barrierCmd(CROSSING_ID), (topic, text) => {
    const arrivedAt = Date.now();
    let msg; try { msg = JSON.parse(text); } catch (_) { bump(metrics.rejected, 'bad_json'); return; }
    ingestCommand(msg, arrivedAt);
  }, 1);
  mqtt.connect().catch((e) => log.error('central path unavailable', { err: e.message }));

  /* ---- physical simulation + periodic state publication ---- */
  let last = Date.now();
  setInterval(() => {
    const now = Date.now();
    boom.tick(now - last);
    last = now;
  }, 50);
  setInterval(() => publishState(null), 250);

  // Prune train views that have gone quiet, so a vanished train cannot pin the boom.
  setInterval(() => {
    const now = Date.now();
    for (const [id, t] of trainView) if (now - t.ts > 30000) trainView.delete(id);
  }, 5000);

  process.on('SIGINT', () => { log.info('shutdown'); process.exit(0); });
}

main().catch((e) => { log.error('barrier failed to start', { err: e.message, stack: e.stack }); process.exit(1); });
