#!/usr/bin/env node
/*
 * RailCop -- test suite for the safety-critical and protocol layers.
 *   node test/run-tests.js
 */
'use strict';
const assert = require('assert');

let pass = 0, fail = 0;
const groups = [];
function group(name, fn) { groups.push([name, fn]); }
function it(name, fn) {
  try { fn(); pass++; console.log('  \x1b[32m✓\x1b[0m ' + name); }
  catch (e) { fail++; console.log('  \x1b[31m✗ ' + name + '\x1b[0m\n      ' + e.message); }
}

const M = require('../common/mqtt-packet.js');
const GEO = require('../common/geo.js');
const ENV = require('../common/envelope.js');
const CFG = require('../common/config.js');
const D = require('../barrier/decision.js');
const { SubscriptionTree } = require('../broker/subscription-tree.js');
const ACL = require('../broker/acl.js');

/* ===================================================== MQTT wire format */
group('MQTT 3.1.1 codec', () => {
  it('round-trips CONNECT with credentials and will', () => {
    const p = new M.Parser();
    const [got] = p.feed(M.encodeConnect({
      clientId: 'T-1', keepAlive: 45, username: 'u', password: 'p',
      will: { topic: 'a/b', payload: 'bye', qos: 1, retain: true }
    }));
    assert.strictEqual(got.clientId, 'T-1');
    assert.strictEqual(got.keepAlive, 45);
    assert.strictEqual(got.username, 'u');
    assert.strictEqual(got.password, 'p');
    assert.strictEqual(got.will.topic, 'a/b');
    assert.strictEqual(got.willQos, 1);
    assert.strictEqual(got.willRetain, true);
  });
  it('reassembles packets split across arbitrary byte boundaries', () => {
    const bytes = Buffer.concat([
      Buffer.from(M.encodePublish({ topic: 'x/y', payload: 'hello', qos: 1, packetId: 7 })),
      Buffer.from(M.encodePingreq())
    ]);
    const p = new M.Parser();
    let out = [];
    for (const b of bytes) out = out.concat(p.feed(Uint8Array.of(b)));
    assert.deepStrictEqual(out.map((x) => x.typeName), ['PUBLISH', 'PINGREQ']);
    assert.strictEqual(M.utf8Decode(out[0].payload), 'hello');
    assert.strictEqual(out[0].packetId, 7);
  });
  it('encodes remaining length across the 1/2/3-byte boundaries', () => {
    for (const n of [0, 127, 128, 16383, 16384, 100000]) {
      const vi = M.encodeVarInt(n);
      const back = M.decodeVarInt(new Uint8Array([...vi, 0]), 0);
      assert.strictEqual(back.value, n, 'varint ' + n);
      assert.strictEqual(back.size, vi.length);
    }
  });
  it('rejects a packet above the size guard', () => {
    const p = new M.Parser({ maxPacketSize: 64 });
    assert.throws(() => p.feed(Buffer.from(M.encodePublish({ topic: 'a', payload: 'x'.repeat(200) }))));
  });
  it('matches topic wildcards per specification', () => {
    assert.ok(M.topicMatches('a/+/c', 'a/b/c'));
    assert.ok(!M.topicMatches('a/+/c', 'a/b/d'));
    assert.ok(!M.topicMatches('a/+', 'a/b/c'));
    assert.ok(M.topicMatches('a/#', 'a/b/c/d'));
    assert.ok(M.topicMatches('a/#', 'a'));
    assert.ok(!M.topicMatches('#', '$SYS/x'), 'wildcards must not match $-topics');
    assert.ok(M.topicMatches('$SYS/#', '$SYS/x'));
  });
  it('validates filters and topic names', () => {
    assert.ok(M.validFilter('a/+/#'));
    assert.ok(!M.validFilter('a/#/b'), '# must be last');
    assert.ok(!M.validFilter('a/b+/c'), 'wildcard must occupy a whole level');
    assert.ok(M.validTopicName('a/b'));
    assert.ok(!M.validTopicName('a/+'), 'publish topics carry no wildcards');
  });
});

/* ======================================================= broker routing */
group('Broker subscription routing', () => {
  it('routes to exact, +, and # subscribers and takes the highest QoS', () => {
    const t = new SubscriptionTree();
    t.subscribe('railcop/train/+/telemetry', 'occ', 1);
    t.subscribe('railcop/#', 'dash', 0);
    t.subscribe('railcop/train/T-1/telemetry', 'occ', 0);   // downgrade same client
    const m = t.match('railcop/train/T-1/telemetry');
    assert.strictEqual(m.get('occ'), 1, 'highest matching QoS wins');
    assert.strictEqual(m.get('dash'), 0);
  });
  it('does not leak $SYS to wildcard subscribers', () => {
    const t = new SubscriptionTree();
    t.subscribe('#', 'nosy', 0);
    assert.strictEqual(t.match('$SYS/broker/stats').size, 0);
  });
  it('removes all of one client and prunes the trie', () => {
    const t = new SubscriptionTree();
    t.subscribe('a/b/c', 'x', 0); t.subscribe('a/b/d', 'x', 0); t.subscribe('a/b/c', 'y', 0);
    assert.strictEqual(t.count, 3);
    t.removeClient('x');
    assert.strictEqual(t.count, 1);
    assert.strictEqual(t.match('a/b/c').size, 1);
    assert.strictEqual(t.match('a/b/d').size, 0);
  });
});

/* ============================================================ broker ACL */
group('Broker authentication and ACL', () => {
  it('accepts correct credentials and rejects wrong ones', () => {
    assert.ok(ACL.authenticate({ username: 'T-7001', password: 'train-7001!2026' }, 'hardened').ok);
    assert.ok(!ACL.authenticate({ username: 'T-7001', password: 'nope' }, 'hardened').ok);
    assert.ok(!ACL.authenticate({ username: 'ghost', password: 'x' }, 'hardened').ok);
    assert.ok(!ACL.authenticate({ clientId: 'anon' }, 'hardened').ok, 'anonymous refused when hardened');
  });
  it('confines a train to its own telemetry topic', () => {
    const c = { identity: 'T-7001', role: 'train' };
    assert.ok(ACL.canPublish(c, 'railcop/train/T-7001/telemetry', 'hardened'));
    assert.ok(!ACL.canPublish(c, 'railcop/train/T-7002/telemetry', 'hardened'), 'no impersonation');
    assert.ok(!ACL.canPublish(c, 'railcop/barrier/LC-01/cmd', 'hardened'), 'no command injection');
  });
  it('confines a barrier to its own state topic', () => {
    const c = { identity: 'LC-03', role: 'barrier' };
    assert.ok(ACL.canPublish(c, 'railcop/barrier/LC-03/state', 'hardened'));
    assert.ok(!ACL.canPublish(c, 'railcop/barrier/LC-04/state', 'hardened'));
    assert.ok(!ACL.canSubscribe(c, 'railcop/barrier/LC-04/cmd', 'hardened'));
    assert.ok(ACL.canSubscribe(c, 'railcop/barrier/LC-03/cmd', 'hardened'));
  });
  it('leaves everything open under the baseline profile', () => {
    const c = { identity: 'whoever', role: 'anonymous' };
    assert.ok(ACL.canPublish(c, 'railcop/barrier/LC-01/cmd', 'baseline'));
  });
});

/* ========================================================== geometry */
group('Corridor geometry', () => {
  const track = new GEO.Track(CFG.TRACK_WAYPOINTS);
  it('projects a point on the corridor back to its own chainage', () => {
    for (const s of [0, 1500, 7000, 13000, track.length - 1]) {
      const p = track.positionAt(s);
      const back = track.project(p.lat, p.lon);
      assert.ok(Math.abs(back.chainage - s) < 15, `chainage ${s} -> ${back.chainage.toFixed(1)}`);
      assert.ok(back.offset < 1, 'lateral offset must be ~0');
    }
  });
  it('reports a lateral offset for a point beside the corridor', () => {
    const p = track.positionAt(5000);
    const off = GEO.destination(p.lat, p.lon, (p.bearing + 90) % 360, 300);
    assert.ok(track.project(off.lat, off.lon).offset > 250);
  });
  it('agrees with haversine over a known separation', () => {
    const a = { lat: 23.7320, lon: 90.4265 };
    const b = GEO.destination(a.lat, a.lon, 45, 1000);
    assert.ok(Math.abs(GEO.haversine(a.lat, a.lon, b.lat, b.lon) - 1000) < 1);
  });
});

/* ===================================================== decision logic */
group('Crossing decision logic', () => {
  const T = CFG.TIMING;
  const X = 5000;
  const mk = (o) => ({ chainage: X, speedMps: 0, direction: 1, lengthM: 200, ...o });

  it('closes when earliest arrival falls inside the trigger window', () => {
    const r = D.computeIntent(X, mk({ chainage: 4400, speedMps: 19 }), T);
    assert.strictEqual(r.action, 'CLOSE');
    assert.ok(r.etaSec <= T.closeTriggerEtaSec);
  });
  it('ignores a train still far out', () => {
    assert.strictEqual(D.computeIntent(X, mk({ chainage: 2000, speedMps: 19 }), T).action, 'IGNORE');
  });
  it('holds the road for a stationary train close enough to reach the crossing', () => {
    const r = D.computeIntent(X, mk({ chainage: 4700, speedMps: 0 }), T);
    assert.strictEqual(r.action, 'CLOSE');
    assert.strictEqual(r.reason, 'stationary_within_reach');
  });
  it('does NOT hold the road for a train standing at a distant station', () => {
    const r = D.computeIntent(X, mk({ chainage: 3000, speedMps: 0 }), T);
    assert.strictEqual(r.action, 'IGNORE', 'a station stop 2 km away must not pin the boom');
  });
  it('keeps the boom down while any part of the consist is on the crossing', () => {
    const r = D.computeIntent(X, mk({ chainage: 5120, speedMps: 19, lengthM: 260 }), T);
    assert.strictEqual(r.action, 'CLOSE');
    assert.strictEqual(r.reason, 'occupying_crossing');
  });
  it('releases only once the tail is past the clearance margin', () => {
    const justPast = D.computeIntent(X, mk({ chainage: 5000 + 260 + 100, speedMps: 19, lengthM: 260 }), T);
    assert.strictEqual(justPast.action, 'CLOSE', '100 m is inside the 180 m margin');
    const clear = D.computeIntent(X, mk({ chainage: 5000 + 260 + 200, speedMps: 19, lengthM: 260 }), T);
    assert.strictEqual(clear.action, 'RELEASE');
  });
  it('handles down-line running symmetrically', () => {
    const r = D.computeIntent(X, mk({ chainage: 5500, speedMps: 19, direction: -1 }), T);
    assert.strictEqual(r.action, 'CLOSE');
    const far = D.computeIntent(X, mk({ chainage: 9000, speedMps: 19, direction: -1 }), T);
    assert.strictEqual(far.action, 'IGNORE');
  });
  it('earliest arrival is monotonic in distance and bounded by the traction envelope', () => {
    let prev = -1;
    for (const d of [0, 50, 100, 400, 1000, 3000]) {
      const t = D.earliestArrivalSec(d, 0, 0.8, 23);
      assert.ok(t > prev, 'monotonic'); prev = t;
    }
    // from rest, 32 s at a=0.8 capped at 23 m/s cannot cover much beyond ~410 m
    assert.ok(D.earliestArrivalSec(410, 0, 0.8, 23) > 32);
    assert.ok(D.earliestArrivalSec(390, 0, 0.8, 23) < 32);
  });
});

/* =========================================================== arbiter */
group('Dual-path arbiter', () => {
  it('acts on the first path and treats the second as corroboration', () => {
    const a = new D.Arbiter({});
    assert.strictEqual(a.offer({ key: 'k', action: 'CLOSE', path: 'direct', at: 1000 }).role, 'first');
    const second = a.offer({ key: 'k', action: 'CLOSE', path: 'central', at: 1060 });
    assert.strictEqual(second.role, 'confirm');
    assert.strictEqual(second.deltaMs, 60);
    assert.strictEqual(a.summary().corroborated, 1);
  });
  it('lets either path win', () => {
    const a = new D.Arbiter({});
    a.offer({ key: 'k1', action: 'CLOSE', path: 'central', at: 1 });
    a.offer({ key: 'k1', action: 'CLOSE', path: 'direct', at: 9 });
    assert.strictEqual(a.summary().firstBy.central, 1);
  });
  it('escalates on divergence and resolves to the restrictive outcome', () => {
    const seen = [];
    const a = new D.Arbiter({ onEscalate: (e) => seen.push(e) });
    a.offer({ key: 'k', action: 'RELEASE', path: 'central', at: 1000 });
    const r = a.offer({ key: 'k', action: 'CLOSE', path: 'direct', at: 1020 });
    assert.strictEqual(r.role, 'conflict');
    assert.strictEqual(r.resolved, 'CLOSE', 'CLOSE must beat RELEASE');
    assert.strictEqual(seen.length, 1);
    assert.strictEqual(a.summary().disagreements, 1);
  });
  it('does not re-actuate when one path repeats itself', () => {
    const a = new D.Arbiter({});
    a.offer({ key: 'k', action: 'CLOSE', path: 'direct', at: 1000 });
    assert.strictEqual(a.offer({ key: 'k', action: 'CLOSE', path: 'direct', at: 1100 }).act, false);
  });
  it('starts a new decision once the corroboration window has passed', () => {
    const a = new D.Arbiter({ corroborationWindowMs: 500 });
    a.offer({ key: 'k', action: 'CLOSE', path: 'direct', at: 1000 });
    assert.strictEqual(a.offer({ key: 'k', action: 'CLOSE', path: 'central', at: 2000 }).role, 'first');
  });
});

/* ========================================================== actuator */
group('Boom actuator and fail-safe', () => {
  // A fake clock makes the whole state machine deterministic: `advance(ms)`
  // moves time and ticks the actuator in 50 ms steps, as the real node does.
  const harness = (opts = {}) => {
    let t = 1000000;
    const b = new D.BoomActuator({
      travelMs: 800, reopenHoldMs: 200, watchdogMs: 400, now: () => t, ...opts
    });
    return {
      b,
      advance(ms, { feed = null } = {}) {
        const steps = Math.ceil(ms / 50);
        for (let i = 0; i < steps; i++) {
          t += 50;
          if (feed) feed(b);
          b.tick(50);
        }
      },
      at: () => t
    };
  };

  it('travels open -> closed in the boom travel time', () => {
    const h = harness();
    h.b.reserve('T1', {});
    h.advance(400);
    assert.strictEqual(h.b.state, 'CLOSING');
    assert.ok(h.b.position > 0.4 && h.b.position < 0.6, 'half way down');
    h.advance(400, { feed: (b) => b.touch() });
    assert.strictEqual(h.b.state, 'CLOSED');
    assert.strictEqual(h.b.position, 1);
  });

  it('reopens after the hold, and only then', () => {
    const h = harness();
    h.b.reserve('T1', {});
    h.advance(900, { feed: (b) => b.touch() });
    h.b.release('T1', {});
    h.advance(150);
    assert.strictEqual(h.b.state, 'CLOSED', 'still inside the reopen hold');
    h.advance(100);
    assert.strictEqual(h.b.state, 'OPENING');
    h.advance(900);
    assert.strictEqual(h.b.state, 'OPEN');
    assert.strictEqual(h.b.position, 0);
  });

  it('stays down while any one of several trains still holds a reservation', () => {
    const h = harness();
    h.b.reserve('T1', {}); h.b.reserve('T2', {});
    h.advance(900, { feed: (b) => b.touch() });
    assert.strictEqual(h.b.state, 'CLOSED');
    h.b.release('T1', {});
    h.advance(600, { feed: (b) => b.touch() });
    assert.strictEqual(h.b.state, 'CLOSED', 'T2 still holds it');
    h.b.release('T2', {});
    h.advance(1300);
    assert.strictEqual(h.b.state, 'OPEN');
  });

  it('drives to FAILSAFE_CLOSED when input dies with a reservation live', () => {
    const h = harness();
    h.b.reserve('T1', {});
    h.advance(900, { feed: (b) => b.touch() });
    assert.strictEqual(h.b.state, 'CLOSED');
    h.advance(500);                              // no touch: all input silent
    assert.strictEqual(h.b.state, 'FAILSAFE_CLOSED');
    assert.strictEqual(h.b.failsafeCount, 1);
  });

  it('engages the fail-safe before the road clearance time elapses', () => {
    // The watchdog must fire well inside the required clearance window,
    // otherwise a signal loss during an approach could expose the crossing.
    assert.ok(CFG.TIMING.watchdogMs / 1000 < CFG.TIMING.requiredClearanceSec,
      'watchdog must be shorter than the clearance requirement');
  });

  it('recovers from fail-safe when input returns', () => {
    const h = harness();
    h.b.reserve('T1', {});
    h.advance(900, { feed: (b) => b.touch() });
    h.advance(500);
    assert.strictEqual(h.b.state, 'FAILSAFE_CLOSED');
    h.b.reserve('T1', {});                       // fresh input
    h.advance(50);
    assert.strictEqual(h.b.state, 'CLOSED');
  });

  it('never opens while a fail-safe is latched, even with no reservations', () => {
    const h = harness();
    h.b.reserve('T1', {});
    h.advance(900, { feed: (b) => b.touch() });
    h.advance(500);
    assert.strictEqual(h.b.state, 'FAILSAFE_CLOSED');
    h.b.reservations.clear();                    // reservation lost, never released
    h.advance(2000);
    assert.strictEqual(h.b.state, 'FAILSAFE_CLOSED');
    assert.strictEqual(h.b.position, 1, 'boom stays down');
  });

  it('records every state transition for forensic reconstruction', () => {
    const h = harness();
    h.b.reserve('T1', {});
    h.advance(900, { feed: (b) => b.touch() });
    h.b.release('T1', {});
    h.advance(1400);
    const seq = h.b.history.map((r) => r.to);
    assert.deepStrictEqual(seq, ['CLOSING', 'CLOSED', 'OPENING', 'OPEN']);
    assert.ok(h.b.history.every((r) => typeof r.at === 'number'));
  });
});

/* ========================================================== envelope */
group('Message envelope', () => {
  const key = CFG.SECURITY.psk['T-7001'];
  const mk = () => ({ v: 1, type: 'telemetry', trainId: 'T-7001', seq: 10, ts: Date.now(),
    lat: 23.75, lon: 90.41, chainage: 1234.5, speedMps: 18.3, direction: 1 });

  it('accepts a correctly signed message', () => {
    const m = ENV.sign(mk(), key);
    assert.ok(ENV.verify(m, { profile: 'hardened', keyFor: () => key }).ok);
  });
  it('rejects a message whose speed was altered after signing', () => {
    const m = ENV.sign(mk(), key);
    m.speedMps = 0.5;
    assert.strictEqual(ENV.verify(m, { profile: 'hardened', keyFor: () => key }).reason, 'bad_signature');
  });
  it('rejects a message signed with the wrong key', () => {
    const m = ENV.sign(mk(), CFG.SECURITY.psk['T-7002']);
    assert.strictEqual(ENV.verify(m, { profile: 'hardened', keyFor: () => key }).reason, 'bad_signature');
  });
  it('rejects an unsigned message when hardened', () => {
    assert.strictEqual(ENV.verify(mk(), { profile: 'hardened', keyFor: () => key }).reason, 'missing_signature');
  });
  it('rejects a stale message and one from the future', () => {
    const old = ENV.sign({ ...mk(), ts: Date.now() - 9000 }, key);
    assert.strictEqual(ENV.verify(old, { profile: 'hardened', keyFor: () => key }).reason, 'stale');
    const fut = ENV.sign({ ...mk(), ts: Date.now() + 9000 }, key);
    assert.strictEqual(ENV.verify(fut, { profile: 'hardened', keyFor: () => key }).reason, 'future_timestamp');
  });
  it('rejects a verbatim replay via the nonce cache', () => {
    const rg = new ENV.ReplayGuard({});
    const m = ENV.sign(mk(), key);
    const o = { profile: 'hardened', keyFor: () => key, replayGuard: rg };
    assert.ok(ENV.verify(m, o).ok);
    assert.strictEqual(ENV.verify(m, o).reason, 'nonce_replay');
  });
  it('rejects an out-of-order sequence number', () => {
    const rg = new ENV.ReplayGuard({});
    const o = { profile: 'hardened', keyFor: () => key, replayGuard: rg };
    assert.ok(ENV.verify(ENV.sign({ ...mk(), seq: 20 }, key), o).ok);
    assert.strictEqual(ENV.verify(ENV.sign({ ...mk(), seq: 19 }, key), o).reason, 'stale_sequence');
  });
  it('passes unsigned traffic under the baseline profile', () => {
    assert.ok(ENV.verify(mk(), { profile: 'baseline' }).ok);
  });
  it('canonical form is order-independent', () => {
    const a = { v: 1, type: 't', trainId: 'X', ts: 5, speedMps: 1 };
    const b = { speedMps: 1, ts: 5, trainId: 'X', type: 't', v: 1 };
    assert.strictEqual(ENV.canonical(a), ENV.canonical(b));
  });
});

/* ============================================================== run */
(async () => {
  console.log('\n\x1b[1mRailCop test suite\x1b[0m');
  for (const [name, fn] of groups) { console.log('\n\x1b[36m' + name + '\x1b[0m'); fn(); }
  console.log(`\n\x1b[1m${pass} passed, ${fail} failed\x1b[0m\n`);
  process.exit(fail ? 1 : 0);
})();
