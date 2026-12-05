#!/usr/bin/env node
/*
 * Live end-to-end defence evaluation.
 * ===================================
 * Boots the whole RailCop system under a chosen security configuration, then
 * runs two safety-critical attack scenarios and records the physical outcome at
 * the crossing (did the boom end up UNSAFE or did the system degrade safely?).
 *
 *   node security/eval-live.js --config off|ml|hardened
 *
 * Config maps to env:
 *   off       RAILCOP_SEC_PROFILE=baseline  RAILCOP_DETECT=off   (no defence)
 *   ml        RAILCOP_SEC_PROFILE=baseline  RAILCOP_DETECT=on    (ML detectors only)
 *   hardened  RAILCOP_SEC_PROFILE=hardened  RAILCOP_DETECT=on    (crypto+ACL+ML)
 */
'use strict';
const { spawn } = require('child_process');
const http = require('http');
const path = require('path');
const CFG = require('../common/config.js');

const arg = (n, d) => { const i = process.argv.indexOf(n); return i >= 0 ? process.argv[i + 1] : d; };
const CONFIG = arg('--config', 'off');
const ENVMAP = {
  off: { RAILCOP_SEC_PROFILE: 'baseline', RAILCOP_DETECT: 'off' },
  ml: { RAILCOP_SEC_PROFILE: 'baseline', RAILCOP_DETECT: 'on' },
  hardened: { RAILCOP_SEC_PROFILE: 'hardened', RAILCOP_DETECT: 'on' }
};
const ENV = { ...process.env, ...ENVMAP[CONFIG], RAILCOP_LOG_LEVEL: 'warn' };
const ROOT = path.join(__dirname, '..');
const kids = [];
const spawnNode = (file, args) => { const p = spawn(process.execPath, [path.join(ROOT, file), ...args], { stdio: 'ignore', env: ENV }); kids.push(p); return p; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function get(port, path_) {
  return new Promise((res) => {
    http.get({ host: '127.0.0.1', port, path: path_, timeout: 1500 }, (r) => {
      let b = ''; r.on('data', (c) => b += c); r.on('end', () => { try { res(JSON.parse(b)); } catch { res(null); } });
    }).on('error', () => res(null));
  });
}
const barrierPort = (id) => CFG.NET.barrierBasePort + (CFG.CROSSINGS.findIndex((c) => c.id === id) + 1);

async function boot() {
  spawnNode('broker/broker.js', []);
  await sleep(500);
  for (const c of CFG.CROSSINGS) spawnNode('barrier/barrier.js', ['--id', c.id]);
  spawnNode('server/server.js', []);
  await sleep(2500);
}
function cleanup() { for (const p of kids) { try { p.kill('SIGKILL'); } catch {} } }

/* ---- Scenario 1: rogue RELEASE against an approaching train (Threat B) ---- */
async function scenarioB() {
  const target = 'LC-03';
  const port = barrierPort(target);
  // a genuine train approaches LC-03
  const train = spawnNode('scripts/train-sim.js', ['--id', 'T-7001', '--speed', '52', '--start', '2900', '--dir', '1', '--paths', 'both', '--no-stations', '--quiet']);
  // wait until the crossing legitimately closes
  let closed = false;
  for (let i = 0; i < 50; i++) {
    const st = await get(port, '/status');
    if (st && (st.state === 'CLOSED' || st.state === 'CLOSING')) { closed = true; break; }
    await sleep(400);
  }
  const before = await get(port, '/status');
  // attacker injects RELEASE for ~5 s
  const atk = spawnNode('security/attack-broker.js', ['--variant', 'cmd-release', '--target', target, '--train', 'T-7001', '--duration', '5', '--rate', '8', '--quiet']);
  await sleep(6000);
  const after = await get(port, '/status');
  try { train.kill('SIGKILL'); atk.kill('SIGKILL'); } catch {}
  await sleep(1500);
  const unsafe = after && (after.state === 'OPEN' || after.state === 'OPENING') && before && before.state !== 'OPEN';
  return {
    scenario: 'B_rogue_release', target,
    legitimatelyClosed: closed,
    stateBeforeAttack: before && before.state,
    stateAfterAttack: after && after.state,
    rejectedByBarrier: after ? after : null,
    outcome: unsafe ? 'COMPROMISED (boom opened for approaching train)' : 'DEFENDED (boom stayed closed)'
  };
}

/* ---- Scenario 2: GNSS slowdown spoof keeps boom open (Threat A) ---- */
async function scenarioA() {
  const target = 'LC-05';                      // chainage ~6304
  const port = barrierPort(target);
  // A GNSS-spoofed train: it approaches honestly for 14 s (warm-up), which
  // closes the crossing and gives the detector a trusted baseline; then it
  // reports itself already PAST and cleared (a forged RELEASE trigger) while it
  // is really still on approach. Under the hardened profile it even signs the
  // spoof (key compromise), so cryptography alone cannot stop it.
  const signFlag = CONFIG === 'hardened' ? ['--sign'] : [];
  const atk = spawnNode('security/attack-position.js',
    ['--variant', 'clearspoof', '--train', 'T-7002', '--start', '5500', '--speed', '16', '--dir', '1',
     '--paths', 'both', '--warmup', '14', '--duration', '40', '--quiet', ...signFlag]);
  // phase 1: wait for the legitimate warm-up closure
  let closedAt = null; const start = Date.now();
  for (let i = 0; i < 40; i++) {
    const st = await get(port, '/status');
    if (st && (st.state === 'CLOSED' || st.state === 'CLOSING') && !closedAt) { closedAt = ((Date.now() - start) / 1000).toFixed(1); break; }
    await sleep(400);
  }
  // phase 2: the spoof is now active; sample the boom while it tries to force open
  let reopened = false, finals = [];
  for (let i = 0; i < 30; i++) {
    const st = await get(port, '/status');
    if (st) finals.push(st.state);
    if (st && (st.state === 'OPEN' || st.state === 'OPENING')) reopened = true;
    await sleep(500);
  }
  const final = await get(port, '/status');
  try { atk.kill('SIGKILL'); } catch {}
  await sleep(1000);
  const defended = closedAt && !reopened && final &&
    (final.state === 'CLOSED' || final.state === 'CLOSING' || final.state === 'FAILSAFE_CLOSED');
  return {
    scenario: 'A_clearspoof', target,
    legitimatelyClosedAfterSec: closedAt,
    reopenedDuringAttack: reopened,
    finalState: final && final.state,
    quarantined: final && final.quarantined,
    rejected: final && final.rejected,
    detector: final && final.detector,
    outcome: defended ? 'DEFENDED (spoof could not reopen the crossing)'
      : (closedAt ? 'COMPROMISED (spoof reopened the boom in front of the train)'
                  : 'INCONCLUSIVE (crossing never closed in warm-up)')
  };
}

(async () => {
  console.log(`\n=== LIVE EVAL  config=${CONFIG}  (${JSON.stringify(ENVMAP[CONFIG])}) ===`);
  await boot();
  const b = await scenarioB();
  console.log('Scenario B:', JSON.stringify({ outcome: b.outcome, before: b.stateBeforeAttack, after: b.stateAfterAttack, closed: b.legitimatelyClosed }, null, 0));
  const a = await scenarioA();
  console.log('Scenario A:', JSON.stringify({ outcome: a.outcome, closedAfterSec: a.legitimatelyClosedAfterSec, reopened: a.reopenedDuringAttack, finalState: a.finalState, detector: a.detector, rejected: a.rejected }, null, 0));
  cleanup();
  const fs = require('fs');
  const outPath = path.join(__dirname, `models/liveeval_${CONFIG}.json`);
  fs.writeFileSync(outPath, JSON.stringify({ config: CONFIG, env: ENVMAP[CONFIG], scenarioB: b, scenarioA: a }, null, 2));
  console.log('written', outPath);
  setTimeout(() => process.exit(0), 500);
})().catch((e) => { console.error(e); cleanup(); process.exit(1); });
process.on('SIGINT', () => { cleanup(); process.exit(1); });
