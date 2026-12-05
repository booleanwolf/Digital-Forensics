#!/usr/bin/env node
/*
 * Dataset generator -- Threat B (rogue command injection / broker abuse).
 * ======================================================================
 * The MQTT intrusion detector works on the broker's control-plane: for each
 * client it summarises a short activity WINDOW into behavioural features and
 * classifies the window benign/attack. The subtle part is that the legitimate
 * control centre ALSO publishes barrier commands -- so "publishes to a cmd
 * topic" cannot by itself be the signal. The detector must separate the OCC's
 * full behavioural signature (subscribes to the whole telemetry plane, then
 * emits commands in proportion) from an attacker that only sprays commands.
 *
 * Roles / attack variants are drawn with realistic parameter spread. Each
 * produces a per-window feature vector; everything derives from --seed.
 *
 * Output: security/datasets/threatB_{train,val,test}.jsonl
 */
'use strict';
const fs = require('fs');
const path = require('path');
const K = require('./kinematics.js');

const argv = process.argv.slice(2);
const arg = (n, d) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : d; };
const SEED = Number(arg('--seed', 20260601));
const OUT = path.join(__dirname, 'datasets');
fs.mkdirSync(OUT, { recursive: true });

const NC = 10;                       // crossings
const WINDOW_S = 5;                  // feature window length

const FEATURE_NAMES = [
  'connectsPerMin', 'publishRate', 'subscribeCount', 'distinctPubTopics',
  'distinctSubTopics', 'cmdPubFrac', 'statePubFrac', 'topicEntropy',
  'pubSubRatio', 'fanout', 'wildcardSubFrac', 'avgPayloadB'
];

function entropy(counts) {
  const tot = counts.reduce((a, b) => a + b, 0);
  if (!tot) return 0;
  let h = 0;
  for (const c of counts) { if (c > 0) { const p = c / tot; h -= p * Math.log2(p); } }
  return h;
}

/* ---- behavioural profiles. Each returns window-level raw counters. ---- */
const PROFILES = {
  // ---------- benign roles ----------
  train(r) {
    const hz = 4;
    const pubs = Math.round(hz * WINDOW_S * (0.85 + r() * 0.3));
    return { role: 'train', label: 0, connects: r() < 0.03 ? 1 : 0, pubs,
      pubTopicCounts: [pubs], subs: 2, subTopics: 2, cmdPubs: 0, statePubs: 0,
      fanout: 0, wildcardSubs: 0, payload: 180 + r() * 60 };
  },
  barrier(r) {
    const pubs = Math.round(4 * WINDOW_S * (0.85 + r() * 0.3)) + (r() < 0.2 ? 1 : 0);
    const statePubs = pubs;
    return { role: 'barrier', label: 0, connects: r() < 0.03 ? 1 : 0, pubs,
      pubTopicCounts: [statePubs, r() < 0.15 ? 1 : 0], subs: 3, subTopics: 3,
      cmdPubs: 0, statePubs, fanout: 1, wildcardSubs: 1, payload: 320 + r() * 120 };
  },
  occ(r) {
    // subscribes to the whole telemetry plane, emits commands in proportion to
    // the trains it is tracking -- spread across a FEW active crossings.
    const activeCrossings = 1 + Math.floor(r() * 4);
    const cmdPubs = Math.round(activeCrossings * 4 * WINDOW_S * (0.6 + r() * 0.6));
    const counts = Array.from({ length: activeCrossings }, () => Math.round(cmdPubs / activeCrossings));
    return { role: 'occ', label: 0, connects: r() < 0.02 ? 1 : 0, pubs: cmdPubs,
      pubTopicCounts: counts, subs: 4, subTopics: 4, cmdPubs, statePubs: 0,
      fanout: activeCrossings, wildcardSubs: 2, payload: 240 + r() * 80 };
  },
  dashboard(r) {
    return { role: 'dashboard', label: 0, connects: r() < 0.05 ? 1 : 0, pubs: 0,
      pubTopicCounts: [], subs: 2, subTopics: 2, cmdPubs: 0, statePubs: 0,
      fanout: 0, wildcardSubs: 2, payload: 0 };
  },

  // ---------- attacks ----------
  'cmd-release'(r) {
    // fire RELEASE at ONE crossing, no supporting subscriptions, bursty
    const rate = 3 + r() * 8;
    const cmdPubs = Math.round(rate * WINDOW_S);
    return { role: 'attacker', label: 1, attack: 'cmd-release', connects: 1, pubs: cmdPubs,
      pubTopicCounts: [cmdPubs], subs: r() < 0.3 ? 1 : 0, subTopics: r() < 0.3 ? 1 : 0,
      cmdPubs, statePubs: 0, fanout: 1, wildcardSubs: 0, payload: 200 + r() * 60 };
  },
  'cmd-flood'(r) {
    const rate = 4 + r() * 10;
    const cmdPubs = Math.round(rate * WINDOW_S * NC);
    const counts = Array.from({ length: NC }, () => Math.round(cmdPubs / NC));
    return { role: 'attacker', label: 1, attack: 'cmd-flood', connects: 1, pubs: cmdPubs,
      pubTopicCounts: counts, subs: 0, subTopics: 0, cmdPubs, statePubs: 0,
      fanout: NC, wildcardSubs: 0, payload: 200 + r() * 60 };
  },
  recon(r) {
    return { role: 'attacker', label: 1, attack: 'recon', connects: 1, pubs: 0,
      pubTopicCounts: [], subs: 2, subTopics: 2, cmdPubs: 0, statePubs: 0,
      fanout: 0, wildcardSubs: 2, payload: 0 };   // subscribes railcop/# and $SYS/#
  },
  hijack(r) {
    // repeated reconnects under an existing id
    const connects = 2 + Math.floor(r() * 5);
    return { role: 'attacker', label: 1, attack: 'hijack', connects, pubs: r() < 0.3 ? 1 : 0,
      pubTopicCounts: r() < 0.3 ? [1] : [], subs: r() < 0.3 ? 1 : 0, subTopics: r() < 0.3 ? 1 : 0,
      cmdPubs: 0, statePubs: 0, fanout: 0, wildcardSubs: 0, payload: 50 + r() * 50 };
  },
  'state-forge'(r) {
    const rate = 2 + r() * 6;
    const statePubs = Math.round(rate * WINDOW_S);
    return { role: 'attacker', label: 1, attack: 'state-forge', connects: 1, pubs: statePubs,
      pubTopicCounts: [statePubs], subs: 0, subTopics: 0, cmdPubs: 0, statePubs,
      fanout: 1, wildcardSubs: 0, payload: 150 + r() * 60 };
  },
  enum(r) {
    const connects = 5 + Math.floor(r() * 15);   // CONNECT storm
    return { role: 'attacker', label: 1, attack: 'enum', connects, pubs: 0,
      pubTopicCounts: [], subs: 0, subTopics: 0, cmdPubs: 0, statePubs: 0,
      fanout: 0, wildcardSubs: 0, payload: 0 };
  }
};

function toFeatures(w, r) {
  const noise = () => 1 + (r() - 0.5) * 0.12;
  const pubRate = w.pubs / WINDOW_S;
  const cmdFrac = w.pubs ? w.cmdPubs / w.pubs : 0;
  const stateFrac = w.pubs ? w.statePubs / w.pubs : 0;
  const h = entropy(w.pubTopicCounts.length ? w.pubTopicCounts : [1]);
  const pubSub = (w.pubs + 1) / (w.subs + 1);
  const avgIa = w.pubs ? (WINDOW_S * 1000) / w.pubs : WINDOW_S * 1000;
  return [
    +(w.connects / (WINDOW_S / 60) * noise()).toFixed(3),   // connectsPerMin
    +(pubRate * noise()).toFixed(3),                        // publishRate
    w.subs,                                                 // subscribeCount
    w.pubTopicCounts.filter((c) => c > 0).length,           // distinctPubTopics
    w.subTopics,                                            // distinctSubTopics
    +cmdFrac.toFixed(3),                                    // cmdPubFrac
    +stateFrac.toFixed(3),                                  // statePubFrac
    +h.toFixed(3),                                          // topicEntropy
    +pubSub.toFixed(3),                                     // pubSubRatio
    w.fanout,                                               // fanout
    +(w.wildcardSubs / Math.max(1, w.subs)).toFixed(3),     // wildcardSubFrac
    Math.round(w.payload)                                   // avgPayloadB
  ];
}

function buildSplit(name, nEach, seed) {
  const r = K.rng(seed);
  const stream = fs.createWriteStream(path.join(OUT, `threatB_${name}.jsonl`));
  const benignRoles = ['train', 'barrier', 'occ', 'dashboard'];
  const attacks = ['cmd-release', 'cmd-flood', 'recon', 'hijack', 'state-forge', 'enum'];
  let pos = 0, neg = 0;
  // class balance: benign windows are the common case in reality
  for (const role of benignRoles) {
    const n = role === 'occ' ? nEach * 2 : nEach * 3;   // more benign
    for (let i = 0; i < n; i++) {
      const w = PROFILES[role](r); const x = toFeatures(w, r);
      stream.write(JSON.stringify({ label: 0, kind: role, attack: 'benign', x }) + '\n'); neg++;
    }
  }
  for (const atk of attacks) {
    for (let i = 0; i < nEach; i++) {
      const w = PROFILES[atk](r); const x = toFeatures(w, r);
      stream.write(JSON.stringify({ label: 1, kind: 'attacker', attack: atk, x }) + '\n'); pos++;
    }
  }
  stream.end();
  return { name, pos, neg };
}

(async () => {
  console.log('Generating Threat B dataset (seed ' + SEED + ') …');
  for (const [name, n, s] of [['train', 220, SEED], ['val', 50, SEED + 1], ['test', 80, SEED + 2]]) {
    const r = buildSplit(name, n, s);
    await new Promise((res) => setTimeout(res, 30));
    console.log(`  ${r.name.padEnd(6)} benign=${r.neg} attack=${r.pos}`);
  }
  console.log('features:', FEATURE_NAMES.join(', '));
  fs.writeFileSync(path.join(OUT, 'threatB_features.json'), JSON.stringify({ FEATURE_NAMES, WINDOW_S }, null, 2));
})();
