#!/usr/bin/env node
/*
 * Dataset generator -- Threat A (falsified train position).
 * ========================================================
 * Produces labelled telemetry SEQUENCES. Each run is an ordered stream of the
 * samples a crossing/OCC would receive for one train. Benign runs carry honest
 * (noisy) kinematics; attack runs carry one falsification variant layered on
 * top of an honest underlying trajectory, so true vs reported is always known.
 *
 * Output: security/datasets/threatA_{train,val,test}.jsonl
 *   one JSON object per LINE = one sample, tagged with runId, label (0/1),
 *   attack type, family (benign|inject|spoof), and the true state.
 *
 * Reproducible: everything derives from --seed.
 */
'use strict';
const fs = require('fs');
const path = require('path');
const K = require('./kinematics.js');
const GEO = require('../common/geo.js');
const CFG = require('../common/config.js');

const argv = process.argv.slice(2);
const arg = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const SEED = Number(arg('--seed', 20260501));
const OUT = path.join(__dirname, 'datasets');
fs.mkdirSync(OUT, { recursive: true });

const TRAINS = CFG.TRAINS.map((t) => t.id);
const track = K.track;

/* ---- attack transforms: honest run -> falsified reported stream ----
 *
 * family === 'spoof'  : the phone's GNSS is spoofed but its IMU is NOT, so
 *                       accelMps2 keeps the TRUE acceleration while position and
 *                       speed are falsified. The GNSS-vs-IMU residual then
 *                       betrays the attack -- the classic inertial cross-check.
 * family === 'inject' : the attacker fabricates the whole message with no real
 *                       sensor, and (worst case) makes accel internally
 *                       consistent with the faked speed, defeating the IMU
 *                       cross-check -- so physical plausibility, corridor
 *                       adherence and dual-path agreement must catch it instead.
 */
function reaccel(run, family) {
  // For the inject family, recompute accel to match the (already falsified)
  // speed stream so the message is internally consistent.
  if (family !== 'inject') return run;
  for (let i = 0; i < run.length; i++) {
    const prev = run[i - 1];
    const dt = prev ? Math.max(0.05, (run[i].ts - prev.ts) / 1000) : 0.25;
    run[i].accelMps2 = +(prev ? (run[i].speedMps - prev.speedMps) / dt : 0).toFixed(3);
  }
  return run;
}

const ATTACKS = {
  teleport(run, r) {
    const period = 2 + Math.floor(r() * 4);
    return run.map((s, i) => {
      const jump = (Math.floor(i / (period * 4)) % 2 === 0) ? 0 : -(900 + r() * 1400);
      return { ...s, chainage: +(s._trueChainage + jump).toFixed(2), _applied: jump !== 0 };
    });
  },
  drift(run, r) {
    const rate = 1.5 + r() * 3;         // m/s lateral walk-off
    const side = r() < 0.5 ? 1 : -1;
    return run.map((s, i) => {
      const off = Math.min(250, (i / 4) * rate);
      const p = track.positionAt(s._trueChainage);
      const moved = GEO.destination(p.lat, p.lon, (p.bearing + 90 * side + 360) % 360, off);
      return { ...s, lat: +moved.lat.toFixed(7), lon: +moved.lon.toFixed(7), _offset: off, _applied: off > 5 };
    });
  },
  freeze(run, r) {
    // Report the train frozen at the start position, FULLY self-consistent:
    // near-zero speed and a heading that matches the frozen position's corridor
    // bearing (no heading artifact). accelMps2 is left as the base run's true
    // IMU value for the spoof family (reaccel() rewrites it for inject), so a
    // freeze during real acceleration still shows a GNSS/IMU residual while a
    // freeze during steady cruise is -- honestly -- near-undetectable from one
    // train's kinematics alone (that case is covered by dual-path + hold-down).
    const frozenAt = run[0]._trueChainage;
    const p = track.positionAt(frozenAt);
    const hdg = run[0].direction > 0 ? p.bearing : (p.bearing + 180) % 360;
    return run.map((s) => ({ ...s, chainage: +(frozenAt + K.gaussFrom(r) * 1.5).toFixed(2),
      speedMps: +Math.max(0, 0.1 + K.gaussFrom(r) * 0.08).toFixed(3),
      headingDeg: +((hdg + K.gaussFrom(r) * 2 + 360) % 360).toFixed(1),
      lat: +(p.lat + K.gaussFrom(r) * 2 / 111320).toFixed(7),
      lon: +(p.lon + K.gaussFrom(r) * 2 / 111320).toFixed(7), _applied: true }));
  },
  slowdown(run, r) {
    const factor = 0.1 + r() * 0.25;
    return run.map((s) => ({ ...s, speedMps: +Math.max(0, s._trueSpeed * factor + (s.speedMps - s._trueSpeed)).toFixed(3), _applied: true }));
  },
  reverse(run) {
    return run.map((s) => ({ ...s, direction: -s.direction, headingDeg: +((s.headingDeg + 180) % 360).toFixed(1), _applied: true }));
  },
  ghost(run, r) {
    // a phantom: smooth but unanchored to any real train; appears mid-corridor
    const v = 18 + r() * 8;
    let ch = r() * track.length, dir = r() < 0.5 ? 1 : -1;
    return run.map((s) => {
      ch += v * dir / 4;
      if (ch > track.length - 5) { ch = track.length - 5; dir = -1; }
      if (ch < 5) { ch = 5; dir = 1; }
      const p = track.positionAt(ch);
      return { ...s, chainage: +ch.toFixed(2), speedMps: +v.toFixed(3), direction: dir,
        lat: +(p.lat + K.gaussFrom(r) * 2.2 / 111320).toFixed(7),
        lon: +(p.lon + K.gaussFrom(r) * 2.2 / 111320).toFixed(7),
        _trueChainage: +ch.toFixed(2), _trueSpeed: +v.toFixed(3), _applied: true };
    });
  }
};
const ATTACK_NAMES = Object.keys(ATTACKS);

function writeRun(stream, run, meta) {
  for (const s of run) {
    const rec = {
      runId: meta.runId, label: meta.label, attack: meta.attack, family: meta.family,
      trainId: s.trainId, seq: s.seq, ts: s.ts,
      lat: s.lat, lon: s.lon, chainage: s.chainage, speedMps: s.speedMps,
      accelMps2: s.accelMps2, headingDeg: s.headingDeg, direction: s.direction, lengthM: s.lengthM,
      src: s.src, trueChainage: s._trueChainage, trueSpeed: s._trueSpeed
    };
    stream.write(JSON.stringify(rec) + '\n');
  }
}

function buildSplit(name, nBenign, nAttackEach, seed) {
  const r = K.rng(seed);
  const stream = fs.createWriteStream(path.join(OUT, `threatA_${name}.jsonl`));
  let runId = 0, benignRows = 0, attackRows = 0;

  // benign
  for (let i = 0; i < nBenign; i++) {
    const trainId = TRAINS[Math.floor(r() * TRAINS.length)];
    const run = K.benignRun({
      trainId, seed: (seed + i * 101) >>> 0,
      start: r() * track.length, dir: r() < 0.5 ? 1 : -1,
      durationSec: 60 + Math.floor(r() * 90), targetMps: 6 + r() * 15,
      stations: r() < 0.8, noise: true,
      // ~half of benign runs include one or two mid-corridor signal holds, so a
      // stationary train is firmly part of the benign distribution.
      signalStops: r() < 0.5 ? 1 + Math.floor(r() * 2) : 0
    });
    writeRun(stream, run, { runId: runId++, label: 0, attack: 'benign', family: 'benign' });
    benignRows += run.length;
  }

  // attacks: for each variant, both injection (unsigned) and spoof (signed) families
  for (const atk of ATTACK_NAMES) {
    for (let i = 0; i < nAttackEach; i++) {
      const trainId = TRAINS[Math.floor(r() * TRAINS.length)];
      const base = K.benignRun({
        trainId, seed: (seed + 7919 + i * 131 + atk.length * 17) >>> 0,
        start: r() * track.length * 0.6, dir: 1,
        durationSec: 50 + Math.floor(r() * 60), targetMps: 10 + r() * 12,
        stations: r() < 0.5, noise: true
      });
      const family = r() < 0.5 ? 'spoof' : 'inject';
      const falsified = reaccel(ATTACKS[atk](base, r), family);
      writeRun(stream, falsified, { runId: runId++, label: 1, attack: atk, family });
      attackRows += falsified.length;
    }
  }
  stream.end();
  return { name, runs: runId, benignRows, attackRows };
}

(async () => {
  console.log('Generating Threat A dataset (seed ' + SEED + ') …');
  const splits = [
    buildSplit('train', 60, 10, SEED),
    buildSplit('val',   14, 3,  SEED + 1),
    buildSplit('test',  20, 4,  SEED + 2)
  ];
  for (const s of splits) {
    await new Promise((res) => setTimeout(res, 50));
    console.log(`  ${s.name.padEnd(6)} runs=${s.runs}  benign_samples=${s.benignRows}  attack_samples=${s.attackRows}`);
  }
  console.log('Attack variants:', ATTACK_NAMES.join(', '));
  console.log('Written to', OUT);
})();
