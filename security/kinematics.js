/*
 * RailCop security -- shared kinematic train model + seeded RNG.
 * Used by the dataset generator so benign and attack trajectories come from
 * exactly the same physics the real train app and simulator use.
 */
'use strict';
const GEO = require('../common/geo.js');
const CFG = require('../common/config.js');

/* Deterministic RNG (mulberry32) so datasets are reproducible from a seed. */
function rng(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0; a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const gaussFrom = (r) => (r() + r() + r() + r() - 2) * 1.4;

const track = new GEO.Track(CFG.TRACK_WAYPOINTS);
const STATIONS = [0, 3400, 7200, 11800, 16400, 20200];
const crossings = CFG.CROSSINGS.map((c) => ({ ...c, chainage: track.project(c.lat, c.lon).chainage }))
  .sort((a, b) => a.chainage - b.chainage);

/**
 * Generate one benign run as a sequence of {reported sample, true state}.
 * The "reported" sample carries receiver-grade noise; the "true" fields are the
 * noise-free ground truth, used only to label and to measure, never as input.
 */
function benignRun(opt) {
  const r = rng(opt.seed || 1);
  const spec = CFG.TRAINS.find((t) => t.id === opt.trainId) || { lengthM: 200, maxSpeedMps: 22 };
  const hz = opt.hz || CFG.TIMING.telemetryHz;
  const dt = 1 / hz;
  const n = Math.round((opt.durationSec || 120) * hz);
  let chainage = opt.start != null ? opt.start : r() * track.length;
  let dir = opt.dir || (r() < 0.5 ? 1 : -1);
  let speed = 0, dwellUntil = 0, dwelledAt = null, seq = 0;
  // Random signal holds: a real train may stop anywhere (red signal, congestion)
  // for a while, fully consistent with physics. Including these in benign data
  // teaches the detector that a *consistently* stationary train is NOT an attack,
  // so it cannot use "stopped" as a shortcut for the freeze attack.
  const signalStops = [];
  const nStops = opt.signalStops || 0;
  for (let k = 0; k < nStops; k++) signalStops.push({ at: 200 + r() * (track.length - 400), held: false, until: 0, dur: 6000 + r() * 14000 });
  const target = (opt.targetMps != null ? opt.targetMps : (6 + r() * (spec.maxSpeedMps - 6)));
  const out = [];
  let tMs = opt.t0 || 0;

  for (let i = 0; i < n; i++) {
    tMs += dt * 1000;
    // --- physics ---
    // trigger a signal hold if we are near an un-used stop point and moving slow-ish
    for (const sp of signalStops) {
      if (!sp.held && Math.abs(chainage - sp.at) < 40) {
        sp.held = true; dwellUntil = Math.max(dwellUntil, tMs + sp.dur);
      }
    }
    if (tMs < dwellUntil) { speed = Math.max(0, speed - 1.4 * dt); }
    else {
      let tgt = target;
      if (opt.stations !== false) {
        const ahead = STATIONS.map((s) => (s - chainage) * dir).filter((d) => d > 1).sort((a, b) => a - b)[0];
        if (ahead != null) tgt = Math.min(tgt, Math.sqrt(2 * 0.9 * ahead));
      }
      const dv = tgt - speed;
      const acc = Math.abs(dv) < 0.15 ? 0 : (dv > 0 ? 0.75 : -1.15);
      speed = Math.max(0, Math.min(spec.maxSpeedMps, speed + acc * dt));
    }
    const accel = (out.length ? (speed - out[out.length - 1]._trueSpeed) / dt : 0);
    chainage += speed * dir * dt;
    if (opt.stations !== false && tMs >= dwellUntil) {
      const at = STATIONS.find((s) => Math.abs(s - chainage) < 60);
      if (dwelledAt != null && (at == null || at !== dwelledAt)) dwelledAt = null;
      if (at != null && speed < 0.4 && dwelledAt !== at) { dwellUntil = tMs + 12000; dwelledAt = at; }
    }
    if (chainage >= track.length - 5) { chainage = track.length - 5; dir = -1; dwellUntil = tMs + 8000; dwelledAt = null; }
    if (chainage <= 5 && dir < 0) { chainage = 5; dir = 1; dwellUntil = tMs + 8000; dwelledAt = null; }

    const p = track.positionAt(chainage);
    // --- reported (noisy) ---
    let lat = p.lat, lon = p.lon, rptCh = chainage, rptSp = speed, rptAcc = accel;
    if (opt.noise !== false) {
      lat += gaussFrom(r) * 2.2 / 111320;
      lon += gaussFrom(r) * 2.2 / (111320 * Math.cos(lat * Math.PI / 180));
      rptCh += gaussFrom(r) * 1.8;
      rptSp = Math.max(0, rptSp + gaussFrom(r) * 0.15);
      rptAcc += gaussFrom(r) * 0.06;
    }
    seq++;
    out.push({
      v: 1, type: 'telemetry', trainId: opt.trainId, seq, ts: Math.round(tMs),
      lat: +lat.toFixed(7), lon: +lon.toFixed(7), chainage: +rptCh.toFixed(2),
      speedMps: +rptSp.toFixed(3), accelMps2: +rptAcc.toFixed(3),
      headingDeg: +(dir > 0 ? p.bearing : (p.bearing + 180) % 360).toFixed(1),
      direction: dir, lengthM: spec.lengthM, src: 'phone-gps',
      _trueChainage: +chainage.toFixed(2), _trueSpeed: +speed.toFixed(3), _trueLat: p.lat, _trueLon: p.lon
    });
  }
  return out;
}

module.exports = { rng, gaussFrom, track, crossings, STATIONS, benignRun };
