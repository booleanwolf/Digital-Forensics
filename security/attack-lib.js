/*
 * RailCop security research -- shared attacker utilities.
 * =====================================================
 * These tools attack the RailCop testbed on localhost for the defensive
 * research phase: they generate the labelled malicious traffic used to train
 * and evaluate the detection layer. They talk only to 127.0.0.1 and carry no
 * capability beyond what a attacker on the same network segment would have
 * against an unauthenticated MQTT/IoT deployment.
 */
'use strict';

const CFG = require('../common/config.js');
const GEO = require('../common/geo.js');
const ENV = require('../common/envelope.js');
const WS = require('../common/websocket.js');
const { MqttClient } = require('../common/mqtt-client.js');

const track = new GEO.Track(CFG.TRACK_WAYPOINTS);
const crossings = CFG.CROSSINGS.map((c, i) => ({
  ...c, chainage: track.project(c.lat, c.lon).chainage,
  directPort: CFG.NET.barrierBasePort + i + 1
})).sort((a, b) => a.chainage - b.chainage);

/** Build a telemetry message at a given chainage, with the system's own fields. */
function telemetryAt(trainId, chainage, speedMps, direction, seq, opts = {}) {
  const p = track.positionAt(Math.max(0, Math.min(track.length, chainage)));
  const spec = CFG.TRAINS.find((t) => t.id === trainId) || { lengthM: 200 };
  const msg = {
    v: 1, type: 'telemetry', trainId, seq, ts: opts.ts || Date.now(),
    lat: +((opts.lat ?? p.lat)).toFixed(7),
    lon: +((opts.lon ?? p.lon)).toFixed(7),
    chainage: +chainage.toFixed(2),
    speedMps: +speedMps.toFixed(3),
    accelMps2: +(opts.accel ?? 0).toFixed(3),
    headingDeg: +((opts.heading ?? (direction > 0 ? p.bearing : (p.bearing + 180) % 360))).toFixed(1),
    direction, lengthM: spec.lengthM, src: opts.src || 'spoof'
  };
  // If the attacker holds the key (insider / key compromise), sign it so that
  // crypto alone cannot stop the attack -- this is the GNSS-spoofing case.
  if (opts.signKey) ENV.sign(msg, opts.signKey);
  return msg;
}

/** Open a direct (Path A) WebSocket link to a specific crossing. */
async function openDirect(crossing, trainId) {
  const url = `ws://127.0.0.1:${crossing.directPort}${CFG.NET.barrierDirectPath}?train=${encodeURIComponent(trainId)}`;
  const conn = await WS.connect(url, { protocols: [] });
  conn.on('message', () => {});
  conn.on('error', () => {});
  return conn;
}

/** Connect an MQTT client (Path B). Honours the hardened profile if creds given. */
async function openMqtt(clientId, creds) {
  const c = new MqttClient(`mqtt://127.0.0.1:${CFG.NET.broker.tcpPort}`, {
    clientId, keepAlive: 20,
    username: creds && creds.username, password: creds && creds.password,
    reconnectMs: 0,
    logger: { debug() {}, info() {}, warn() {}, error() {} }
  });
  await c.connect();
  return c;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const nearestCrossingAhead = (chainage, dir) => {
  let best = null;
  for (const c of crossings) {
    const ahead = (c.chainage - chainage) * dir;
    if (ahead < 0) continue;
    if (!best || ahead < best.ahead) best = { c, ahead };
  }
  return best;
};

module.exports = { track, crossings, telemetryAt, openDirect, openMqtt, sleep, nearestCrossingAhead, CFG, ENV };
