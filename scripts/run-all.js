#!/usr/bin/env node
/*
 * RailCop -- bring the whole system up on one machine.
 *   node scripts/run-all.js [--trains 2] [--profile baseline|hardened] [--no-trains]
 * Starts: custom MQTT broker, 10 barrier controllers, the OCC server, and
 * optionally some headless trains. Ctrl-C stops everything.
 */
'use strict';

const { spawn } = require('child_process');
const path = require('path');
const CFG = require('../common/config.js');
const { C } = require('../common/logger.js');

const argv = process.argv.slice(2);
const arg = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const PROFILE = arg('--profile', process.env.RAILCOP_SEC_PROFILE || 'baseline');
const TRAIN_COUNT = argv.includes('--no-trains') ? 0 : Number(arg('--trains', 2));
const ROOT = path.join(__dirname, '..');

const children = [];
function start(name, file, args, delayMs) {
  return new Promise((resolve) => setTimeout(() => {
    const p = spawn(process.execPath, [path.join(ROOT, file), ...args], {
      stdio: ['ignore', 'inherit', 'inherit'],
      env: { ...process.env, RAILCOP_SEC_PROFILE: PROFILE }
    });
    p.on('exit', (code) => {
      if (!shuttingDown) console.log(`${C.red}[run-all] ${name} exited with code ${code}${C.reset}`);
    });
    children.push({ name, p });
    resolve(p);
  }, delayMs));
}

let shuttingDown = false;
function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`\n${C.yellow}[run-all] stopping ${children.length} processes…${C.reset}`);
  for (const c of children) { try { c.p.kill('SIGTERM'); } catch (_) {} }
  setTimeout(() => { for (const c of children) { try { c.p.kill('SIGKILL'); } catch (_) {} } process.exit(0); }, 700);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

(async () => {
  console.log(`${C.bold}${C.cyan}
  ╔══════════════════════════════════════════════════════════════╗
  ║   RAILCOP LEVEL SYSTEM  ·  automated level-crossing control   ║
  ╚══════════════════════════════════════════════════════════════╝${C.reset}
  security profile : ${C.bold}${PROFILE}${C.reset}
  crossings        : ${CFG.CROSSINGS.length}
  headless trains  : ${TRAIN_COUNT}
`);

  await start('broker', 'broker/broker.js', [], 0);
  for (let i = 0; i < CFG.CROSSINGS.length; i++) {
    await start(CFG.CROSSINGS[i].id, 'barrier/barrier.js', ['--id', CFG.CROSSINGS[i].id], i === 0 ? 600 : 60);
  }
  await start('occ-server', 'server/server.js', [], 400);

  const presets = [
    ['T-7001', '68', '0', '1'],
    ['T-7002', '78', '20200', '-1'],
    ['T-7003', '55', '9000', '1']
  ];
  for (let i = 0; i < Math.min(TRAIN_COUNT, presets.length); i++) {
    const [id, speed, start_, dir] = presets[i];
    await start(id, 'scripts/train-sim.js', ['--id', id, '--speed', speed, '--start', start_, '--dir', dir, '--quiet'], 1200);
  }

  setTimeout(() => {
    console.log(`
${C.green}${C.bold}  system up${C.reset}
    dashboard  ${C.cyan}http://localhost:${CFG.NET.central.httpPort}/${C.reset}
    train app  ${C.cyan}http://localhost:${CFG.NET.central.httpPort}/train/${C.reset}
    broker     mqtt://localhost:${CFG.NET.broker.tcpPort}  ·  ws://localhost:${CFG.NET.broker.wsPort}${CFG.NET.broker.wsPath}
    barriers   http://localhost:${CFG.NET.barrierBasePort + 1}/status … :${CFG.NET.barrierBasePort + CFG.CROSSINGS.length}/status

  Ctrl-C to stop everything.
`);
  }, 2600);
})();
