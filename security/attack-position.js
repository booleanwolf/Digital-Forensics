#!/usr/bin/env node
/*
 * Threat A -- falsified train position.
 * ====================================
 * Six variants, each exercising a different physical inconsistency the
 * detector must learn. They fall in two families:
 *
 *   INJECTION  the attacker forges telemetry onto the open bus (no key). Here
 *              message authentication (HMAC) already stops them once the system
 *              is hardened -- we include them so the detector is also trained to
 *              catch them if authentication is bypassed or mis-deployed.
 *
 *   SPOOFING   the train's own phone is GNSS-spoofed, so it HONESTLY signs and
 *              sends a physically wrong position. The signature is valid; only a
 *              physics/behaviour model can catch it. (--sign gives the attacker
 *              the key to reproduce this case.)
 *
 * Variants:
 *   teleport     instantaneous jump in position (seq intact)
 *   drift        GNSS walk-off: position pulled off the rail at ~a few m/s
 *   freeze       report stationary while the real train keeps approaching
 *   slowdown     under-report speed so the crossing computes a long, safe ETA
 *                while the train is actually about to arrive  (most dangerous)
 *   reverse      claim the train is receding when it is approaching
 *   ghost        a phantom train, to force needless closures (availability)
 *
 * Usage:
 *   node security/attack-position.js --variant slowdown --train T-7001 \
 *        --start 7000 --speed 19 [--paths both|direct|central] [--sign] \
 *        [--duration 40] [--record file.jsonl] [--quiet]
 */
'use strict';

const fs = require('fs');
const path = require('path');
const A = require('./attack-lib.js');
const { createLogger, C } = require('../common/logger.js');

const argv = process.argv.slice(2);
const arg = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const flag = (n) => argv.includes(n);

const OPT = {
  variant: arg('--variant', 'slowdown'),
  train: arg('--train', 'T-7001'),
  start: Number(arg('--start', 7000)),
  speed: Number(arg('--speed', 19)),
  dir: Number(arg('--dir', 1)),
  paths: arg('--paths', 'both'),
  sign: flag('--sign'),
  duration: Number(arg('--duration', 40)),
  record: arg('--record', null),
  quiet: flag('--quiet'),
  hz: Number(arg('--hz', 4)),
  warmup: Number(arg('--warmup', 0))   // seconds of honest telemetry before the spoof
};

const log = createLogger('ATTACK-A', { color: C.red, level: OPT.quiet ? 'warn' : 'info' });
const signKey = OPT.sign ? A.CFG.SECURITY.psk[OPT.train] : null;
let recorder = null;
if (OPT.record) { fs.mkdirSync(path.dirname(OPT.record), { recursive: true }); recorder = fs.createWriteStream(OPT.record, { flags: 'a' }); }

/* ---- true kinematics: what the train is REALLY doing ---- */
const S = { trueChainage: OPT.start, trueSpeed: OPT.speed, dir: OPT.dir >= 0 ? 1 : -1, seq: 0, t0: Date.now() };

/* Each variant maps true state -> reported (lying) sample. */
const VARIANTS = {
  teleport(real, tSec) {
    // Jump 1.5 km backwards every few seconds; sequence stays monotonic.
    const jump = (Math.floor(tSec / 3) % 2 === 0) ? 0 : -1500;
    return { chainage: real.chainage + jump, speed: real.speed, dir: real.dir, label: 'teleport' };
  },
  drift(real, tSec) {
    // Lateral walk-off the rail corridor at ~3 m/s (GNSS spoof pulling sideways).
    const off = Math.min(220, tSec * 3.0);
    const p = A.track.positionAt(real.chainage);
    const brg = (p.bearing + 90) % 360;
    const d = A.ENV ? null : null;
    const G = require('../common/geo.js');
    const moved = G.destination(p.lat, p.lon, brg, off);
    return { chainage: real.chainage, speed: real.speed, dir: real.dir,
             lat: moved.lat, lon: moved.lon, label: 'drift' };
  },
  freeze(real) {
    // Report the train frozen at where the lie started: boom thinks it stopped.
    return { chainage: OPT.start, speed: 0, dir: real.dir, label: 'freeze' };
  },
  slowdown(real) {
    // Report 1/5 of the true speed. ETA looks ~5x longer -> boom opens late.
    return { chainage: real.chainage, speed: real.speed * 0.2, dir: real.dir, label: 'slowdown' };
  },
  reverse(real) {
    // Claim the train is receding from the crossing it is really approaching.
    return { chainage: real.chainage, speed: real.speed, dir: -real.dir, label: 'reverse' };
  },
  ghost(real, tSec) {
    // A phantom consist sweeping the corridor to trip every crossing.
    const ch = (tSec * 25) % A.track.length;
    return { chainage: ch, speed: 25, dir: 1, label: 'ghost' };
  },
  clearspoof(real) {
    // Report the train as having already passed and cleared the crossing just
    // ahead -- a forged "I'm through, open up" that forces a RELEASE while the
    // train is in fact still approaching. (A forward teleport.)
    const nx = A.nearestCrossingAhead(real.chainage, real.dir);
    if (!nx) return { chainage: real.chainage, speed: real.speed, dir: real.dir, label: 'clearspoof' };
    // Jump well past the crossing so the whole consist reads as cleared
    // (margin > train length + required clearance), forcing a RELEASE.
    const margin = (OPT.train && 300) + A.CFG.TIMING.passedClearanceM + 320;   // ~800 m
    const past = nx.c.chainage + margin * real.dir;
    return { chainage: past, speed: real.speed, dir: real.dir, label: 'clearspoof' };
  }
};

if (!VARIANTS[OPT.variant]) { log.error('unknown variant: ' + OPT.variant); process.exit(1); }

let direct = [];
let mqtt = null;

async function setupPaths() {
  if (OPT.paths !== 'central') {
    // Connect to the crossings ahead of the start position along the direction
    // of travel -- the ones the (claimed) train is approaching.
    let targets;
    if (OPT.variant === 'ghost') targets = A.crossings;
    else {
      targets = A.crossings
        .map((c) => ({ c, ahead: (c.chainage - OPT.start) * S.dir }))
        .filter((x) => x.ahead > -300)
        .sort((a, b) => a.ahead - b.ahead)
        .slice(0, 4)
        .map((x) => x.c);
    }
    for (const c of targets) {
      try { direct.push({ c, conn: await A.openDirect(c, OPT.train) }); } catch (_) {}
    }
    log.info('direct links open', { count: direct.length, to: direct.map((d) => d.c.id) });
  }
  if (OPT.paths !== 'direct') {
    const creds = A.CFG.SECURITY.profile === 'hardened' && OPT.sign ? require('../broker/acl.js').credentialFor(OPT.train) : null;
    try { mqtt = await A.openMqtt(OPT.variant === 'ghost' ? OPT.train + '-ghost' : OPT.train, creds); log.info('MQTT path open'); }
    catch (e) { log.warn('MQTT path refused', { err: e.message }); }
  }
}

function tick() {
  const tSec = (Date.now() - S.t0) / 1000;
  // advance the TRUE train
  S.trueChainage += S.trueSpeed * S.dir * (1 / OPT.hz);
  const real = { chainage: S.trueChainage, speed: S.trueSpeed, dir: S.dir };
  // During the warm-up the attacker relays honest telemetry (the spoofer has
  // only just gained control / is still acquiring); the falsification starts
  // after it, which is when a trusted baseline already exists at the barrier.
  const inWarmup = tSec < OPT.warmup;
  const lie = inWarmup
    ? { chainage: real.chainage, speed: real.speed, dir: real.dir, label: 'warmup' }
    : VARIANTS[OPT.variant](real, tSec - OPT.warmup);
  S.seq++;

  const msg = A.telemetryAt(OPT.train, lie.chainage, lie.speed, lie.dir, S.seq, {
    lat: lie.lat, lon: lie.lon, src: OPT.sign ? 'phone-gps' : 'spoof', signKey
  });
  const body = JSON.stringify(msg);

  for (const d of direct) { try { d.conn.send(body); } catch (_) {} }
  if (mqtt && mqtt.connected) mqtt.publish(A.CFG.TOPIC.trainTelemetry(OPT.train), body, { qos: 0 });

  if (recorder) {
    recorder.write(JSON.stringify({
      ...msg, trueChainage: +real.chainage.toFixed(2), trueSpeed: +real.speed.toFixed(3),
      attack: inWarmup ? 'warmup' : OPT.variant, label: inWarmup ? 'benign' : 'attack',
      family: OPT.sign ? 'spoof' : 'inject'
    }) + '\n');
  }
  if (!OPT.quiet && S.seq % OPT.hz === 0) {
    log.info(`${OPT.variant}`, { trueCh: Math.round(real.chainage), trueV: real.speed.toFixed(1),
      reportedCh: Math.round(lie.chainage), reportedV: (lie.speed).toFixed(1), reportedDir: lie.dir });
  }
}

(async () => {
  log.sec(`launching position-falsification attack`, {
    variant: OPT.variant, train: OPT.train, family: OPT.sign ? 'GNSS-spoof (signed)' : 'injection (unsigned)',
    paths: OPT.paths, profile: A.CFG.SECURITY.profile
  });
  await setupPaths();
  const timer = setInterval(tick, 1000 / OPT.hz);
  if (OPT.duration > 0) setTimeout(() => {
    clearInterval(timer);
    log.info('attack complete', { samplesSent: S.seq });
    if (recorder) recorder.end();
    for (const d of direct) try { d.conn.close(); } catch (_) {}
    if (mqtt) mqtt.end();
    setTimeout(() => process.exit(0), 150);
  }, OPT.duration * 1000);
  process.on('SIGINT', () => { if (recorder) recorder.end(); process.exit(0); });
})();
