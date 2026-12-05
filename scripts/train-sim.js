#!/usr/bin/env node
/*
 * RailCop -- headless trainborne unit.
 * ===================================
 * The Node equivalent of the browser cab app: same corridor geometry, same
 * kinematics, same envelope, same two transmission paths. Used for automated
 * testing, for load generation, and to record datasets for the security phase.
 *
 *   node scripts/train-sim.js --id T-7001 --speed 65 --start 0 --dir 1
 *        [--paths both|direct|central] [--duration 120] [--quiet]
 *        [--no-stations] [--no-noise] [--record out.jsonl]
 */
'use strict';

const fs = require('fs');
const dgram = require('dgram');

const CFG = require('../common/config.js');
const GEO = require('../common/geo.js');
const WS = require('../common/websocket.js');
const ENV = require('../common/envelope.js');
const { MqttClient } = require('../common/mqtt-client.js');
const { createLogger, C } = require('../common/logger.js');
const ACLCreds = require('../broker/acl.js');

const argv = process.argv.slice(2);
const arg = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const flag = (n) => argv.includes(n);

const OPT = {
  id: arg('--id', 'T-7001'),
  targetKmh: Number(arg('--speed', 65)),
  start: Number(arg('--start', 0)),
  dir: Number(arg('--dir', 1)),
  paths: arg('--paths', 'both'),
  durationSec: Number(arg('--duration', 0)),
  stations: !flag('--no-stations'),
  noise: !flag('--no-noise'),
  record: arg('--record', null),
  quiet: flag('--quiet')
};

const spec = CFG.TRAINS.find((t) => t.id === OPT.id) || { id: OPT.id, maxSpeedMps: 22, lengthM: 200 };
const PROFILE = CFG.SECURITY.profile;
const track = new GEO.Track(CFG.TRACK_WAYPOINTS);
const crossings = CFG.CROSSINGS.map((c, i) => ({
  ...c, chainage: track.project(c.lat, c.lon).chainage,
  directPort: CFG.NET.barrierBasePort + i + 1,
  udpPort: CFG.NET.barrierUdpBasePort + i + 1
})).sort((a, b) => a.chainage - b.chainage);

const log = createLogger(OPT.id, { color: C.green, level: OPT.quiet ? 'warn' : 'info' });
const STATIONS = [0, 3400, 7200, 11800, 16400, 20200];

const S = {
  chainage: OPT.start, speedMps: 0, accelMps2: 0, direction: OPT.dir >= 0 ? 1 : -1,
  headingDeg: 0, seq: 0, dwellUntil: 0,
  targetMps: OPT.targetKmh / 3.6,
  sent: { direct: 0, central: 0 }
};

const direct = new Map();        // crossingId -> WSConnection
const udp = dgram.createSocket('udp4');
let mqtt = null;
let recorder = null;
if (OPT.record) { fs.mkdirSync(require('path').dirname(OPT.record), { recursive: true }); recorder = fs.createWriteStream(OPT.record, { flags: 'a' }); }

const gauss = () => (Math.random() + Math.random() + Math.random() + Math.random() - 2) * 1.4;

/* ------------------------------------------------------------- physics */

let lastTick = Date.now();
function physics() {
  const now = Date.now();
  const dt = Math.min(0.25, (now - lastTick) / 1000);
  lastTick = now;

  if (now < S.dwellUntil) {
    S.speedMps = Math.max(0, S.speedMps - 1.4 * dt);
    S.accelMps2 = S.speedMps > 0 ? -1.4 : 0;
  } else {
    let target = S.targetMps;
    if (OPT.stations) {
      const ahead = STATIONS.map((s) => (s - S.chainage) * S.direction).filter((d) => d > 1).sort((a, b) => a - b)[0];
      if (ahead != null) target = Math.min(target, Math.sqrt(2 * 0.9 * ahead));
    }
    const dv = target - S.speedMps;
    S.accelMps2 = Math.abs(dv) < 0.15 ? 0 : (dv > 0 ? 0.75 : -1.15);
    S.speedMps = Math.max(0, Math.min(spec.maxSpeedMps, S.speedMps + S.accelMps2 * dt));
  }

  S.chainage += S.speedMps * S.direction * dt;

  // Station dwell. `dwelledAt` stops the train re-triggering the same stop the
  // instant its dwell expires -- it must physically leave the platform first.
  if (OPT.stations && now >= S.dwellUntil) {
    const at = STATIONS.find((s) => Math.abs(s - S.chainage) < 60);
    if (S.dwelledAt != null && (at == null || at !== S.dwelledAt)) S.dwelledAt = null;
    if (at != null && S.speedMps < 0.4 && S.dwelledAt !== at) {
      S.dwellUntil = now + 12000;
      S.dwelledAt = at;
      log.info('station dwell', { chainage: Math.round(S.chainage), station: at });
    }
  }
  if (S.chainage >= track.length - 5) { S.chainage = track.length - 5; S.direction = -1; S.dwellUntil = now + 8000; S.dwelledAt = null; log.info('reversing at up-end'); }
  if (S.chainage <= 5 && S.direction < 0) { S.chainage = 5; S.direction = 1; S.dwellUntil = now + 8000; S.dwelledAt = null; log.info('reversing at down-end'); }

  const p = track.positionAt(S.chainage);
  S.lat = p.lat; S.lon = p.lon;
  S.headingDeg = S.direction > 0 ? p.bearing : (p.bearing + 180) % 360;
}

/* ------------------------------------------------------------- sampling */

function sample() {
  let { lat, lon } = S;
  let chainage = S.chainage, speed = S.speedMps, accel = S.accelMps2;
  if (OPT.noise) {
    lat += gauss() * 2.2 / 111320;
    lon += gauss() * 2.2 / (111320 * Math.cos(lat * Math.PI / 180));
    chainage += gauss() * 1.8;
    speed = Math.max(0, speed + gauss() * 0.15);
    accel += gauss() * 0.06;
  }
  const msg = {
    v: 1, type: 'telemetry', trainId: OPT.id, seq: ++S.seq, ts: Date.now(),
    lat: +lat.toFixed(7), lon: +lon.toFixed(7),
    chainage: +chainage.toFixed(2), speedMps: +speed.toFixed(3),
    accelMps2: +accel.toFixed(3), headingDeg: +S.headingDeg.toFixed(1),
    direction: S.direction, lengthM: spec.lengthM, src: 'node-sim'
  };
  if (PROFILE === 'hardened' && CFG.SECURITY.psk[OPT.id]) ENV.sign(msg, CFG.SECURITY.psk[OPT.id]);
  return msg;
}

function transmit() {
  const msg = sample();
  const body = JSON.stringify(msg);
  if (recorder) recorder.write(JSON.stringify({ ...msg, trueChainage: +S.chainage.toFixed(2), trueSpeed: +S.speedMps.toFixed(3), label: 'benign' }) + '\n');

  if (OPT.paths !== 'central') {
    for (const [, conn] of direct) { try { conn.send(body); S.sent.direct++; } catch (_) {} }
  }
  if (OPT.paths !== 'direct' && mqtt && mqtt.connected) {
    mqtt.publish(CFG.TOPIC.trainTelemetry(OPT.id), body, { qos: 0 });
    S.sent.central++;
  }
}

/* ---------------------------------------------------------- direct links */

function crossingsOfInterest() {
  const zone = CFG.TIMING.approachZoneM;
  const ahead = crossings.map((c) => ({ c, ahead: (c.chainage - S.chainage) * S.direction }))
    .filter((x) => x.ahead > -400).sort((a, b) => a.ahead - b.ahead);
  const want = ahead.filter((x) => x.ahead <= zone).map((x) => x.c);
  const beyond = ahead.find((x) => x.ahead > zone);
  if (beyond) want.push(beyond.c);
  return want.slice(0, 4);
}

async function housekeeping() {
  if (OPT.paths === 'central') return;
  const want = crossingsOfInterest();
  const wantIds = new Set(want.map((c) => c.id));
  for (const c of want) {
    if (direct.has(c.id) || direct.has('pending:' + c.id)) continue;
    direct.set('pending:' + c.id, { send() {} });
    try {
      const conn = await WS.connect(
        `ws://127.0.0.1:${c.directPort}${CFG.NET.barrierDirectPath}?train=${OPT.id}`, { protocols: [] });
      direct.delete('pending:' + c.id);
      direct.set(c.id, conn);
      conn.on('close', () => direct.delete(c.id));
      conn.on('error', () => direct.delete(c.id));
      conn.on('message', () => {});
      log.info('path A up', { to: c.id, name: c.name });
    } catch (e) {
      direct.delete('pending:' + c.id);
      log.debug('path A unavailable', { to: c.id, err: e.message });
    }
  }
  for (const key of [...direct.keys()]) {
    if (key.startsWith('pending:')) continue;
    if (!wantIds.has(key)) { try { direct.get(key).close(); } catch (_) {} direct.delete(key); }
  }
}

/* ----------------------------------------------------------------- main */

async function main() {
  log.info(`trainborne unit ${OPT.id}`, {
    target: OPT.targetKmh + ' km/h', start: OPT.start, dir: S.direction,
    paths: OPT.paths, profile: PROFILE
  });

  if (OPT.paths !== 'direct') {
    const creds = PROFILE === 'hardened' ? ACLCreds.credentialFor(OPT.id) : {};
    mqtt = new MqttClient(`mqtt://127.0.0.1:${CFG.NET.broker.tcpPort}`, {
      clientId: OPT.id, keepAlive: 20, logger: log,
      username: creds.username, password: creds.password
    });
    await mqtt.connect().catch((e) => log.error('path B unavailable', { err: e.message }));
  }

  setInterval(physics, 50);
  setInterval(transmit, Math.round(1000 / CFG.TIMING.telemetryHz));
  housekeeping();
  setInterval(housekeeping, 1000);
  if (!OPT.quiet) {
    setInterval(() => log.info('status', {
      chainage: Math.round(S.chainage), kmh: +(S.speedMps * 3.6).toFixed(1),
      dir: S.direction > 0 ? 'up' : 'down',
      linksA: [...direct.keys()].filter((k) => !k.startsWith('pending')).length,
      sent: S.sent
    }), 5000);
  }

  if (OPT.durationSec > 0) {
    setTimeout(() => {
      log.info('run complete', { sent: S.sent, seq: S.seq });
      if (recorder) recorder.end();
      process.exit(0);
    }, OPT.durationSec * 1000);
  }
  process.on('SIGINT', () => { log.info('stopping', { sent: S.sent }); process.exit(0); });
}

main().catch((e) => { log.error('sim failed', { err: e.message }); process.exit(1); });
