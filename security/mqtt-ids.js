/*
 * RailCop security -- MQTT control-plane intrusion detector (Threat B).
 * ====================================================================
 * Loaded by the broker. It watches each client's behaviour over a sliding
 * window and scores the window with the MLP trained offline
 * (security/models/threatB_mlp.json), run here in pure JS. It needs no
 * identity or credentials: it separates the control centre's full behavioural
 * signature (subscribes to the whole telemetry plane, then emits commands in
 * proportion) from a rogue client that merely sprays commands, floods, probes
 * or hijacks.
 *
 * It is a SECOND line behind the broker's authentication and ACL: in the
 * hardened profile the ACL already blocks these publishes, and the IDS becomes
 * a forensic monitor; in the baseline profile it is the only behavioural
 * defence. On detection it raises a security event and (optionally) asks the
 * broker to drop the connection.
 */
'use strict';

const fs = require('fs');
const path = require('path');
let MLPInfer = null;
try { ({ MLPInfer } = require('./infer.js')); } catch (_) {}

const MODEL_PATH = path.join(__dirname, 'models', 'threatB_mlp.json');
const WINDOW_MS = 5000;

function entropy(map) {
  const counts = [...map.values()];
  const tot = counts.reduce((a, b) => a + b, 0);
  if (!tot) return 0;
  let h = 0;
  for (const c of counts) if (c > 0) { const p = c / tot; h -= p * Math.log2(p); }
  return h;
}
const isCmd = (t) => /^railcop\/barrier\/[^/]+\/cmd$/.test(t);
const isState = (t) => /^railcop\/barrier\/[^/]+\/state$/.test(t);
const crossingOf = (t) => { const m = /^railcop\/barrier\/([^/]+)\//.exec(t); return m ? m[1] : null; };

class ClientWindow {
  constructor() { this.reset(); }
  reset() {
    this.connects = 0; this.pubs = 0; this.subs = 0;
    this.pubTopics = new Map(); this.subTopics = new Set();
    this.cmdPubs = 0; this.statePubs = 0; this.fanout = new Set();
    this.wildcardSubs = 0; this.payloadSum = 0; this.payloadN = 0;
    this.events = [];   // {ts, kind}
  }
  prune(now) { while (this.events.length && now - this.events[0].ts > WINDOW_MS) this.events.shift(); }
}

function createMqttIds(opts = {}) {
  let model = null;
  if (MLPInfer) { try { model = new MLPInfer(JSON.parse(fs.readFileSync(MODEL_PATH, 'utf8'))); } catch (_) {} }
  const onDetect = opts.onDetect || (() => {});
  const threshold = (model && model.threshold) || 0.5;
  const clients = new Map();          // clientId -> ClientWindow
  const flagged = new Map();          // clientId -> last score

  const get = (id) => { let w = clients.get(id); if (!w) { w = new ClientWindow(); clients.set(id, w); } return w; };

  function features(w, now) {
    w.prune(now);
    const pubs = w.events.filter((e) => e.kind === 'pub').length;
    const subs = w.events.filter((e) => e.kind === 'sub').length;
    const conn = w.events.filter((e) => e.kind === 'conn').length;
    const pubTopicCounts = new Map();
    let cmd = 0, state = 0, payloadSum = 0, payloadN = 0;
    const fan = new Set(); const subTopics = new Set(); let wild = 0;
    for (const e of w.events) {
      if (e.kind === 'pub') {
        pubTopicCounts.set(e.topic, (pubTopicCounts.get(e.topic) || 0) + 1);
        if (isCmd(e.topic)) { cmd++; fan.add(crossingOf(e.topic)); }
        if (isState(e.topic)) { state++; fan.add(crossingOf(e.topic)); }
        if (e.len != null) { payloadSum += e.len; payloadN++; }
      } else if (e.kind === 'sub') {
        subTopics.add(e.topic);
        if (e.topic.includes('#') || e.topic.includes('+')) wild++;
      }
    }
    return [
      +(conn / (WINDOW_MS / 60000)).toFixed(3),              // connectsPerMin
      +(pubs / (WINDOW_MS / 1000)).toFixed(3),               // publishRate
      subs,                                                  // subscribeCount
      pubTopicCounts.size,                                   // distinctPubTopics
      subTopics.size,                                        // distinctSubTopics
      +(pubs ? cmd / pubs : 0).toFixed(3),                   // cmdPubFrac
      +(pubs ? state / pubs : 0).toFixed(3),                 // statePubFrac
      +entropy(pubTopicCounts).toFixed(3),                   // topicEntropy
      +((pubs + 1) / (subs + 1)).toFixed(3),                 // pubSubRatio
      fan.size,                                              // fanout
      +(subs ? wild / subs : 0).toFixed(3),                  // wildcardSubFrac
      Math.round(payloadN ? payloadSum / payloadN : 0)       // avgPayloadB
    ];
  }

  const api = {
    enabled: !!model,
    name: model ? 'mqtt-mlp (DL)' : 'disabled',
    onConnect(id) { get(id).events.push({ ts: Date.now(), kind: 'conn' }); },
    onPublish(id, topic, len) { get(id).events.push({ ts: Date.now(), kind: 'pub', topic, len }); },
    onSubscribe(id, filter) { get(id).events.push({ ts: Date.now(), kind: 'sub', topic: filter }); },
    onDisconnect(id) { clients.delete(id); flagged.delete(id); },

    /** Evaluate every active client; returns the list of current detections. */
    evaluate() {
      if (!model) return [];
      const now = Date.now();
      const dets = [];
      for (const [id, w] of clients) {
        w.prune(now);
        if (!w.events.length) continue;
        const x = features(w, now);
        const score = model.score(x);
        if (score >= threshold) {
          const prev = flagged.get(id) || 0;
          flagged.set(id, score);
          const det = { clientId: id, score: +score.toFixed(4), features: x, firstFlag: prev < threshold };
          dets.push(det);
          if (det.firstFlag) onDetect(det);
        } else {
          flagged.delete(id);
        }
      }
      return dets;
    },

    snapshot() {
      return { enabled: !!model, threshold,
        flagged: [...flagged.entries()].map(([id, s]) => ({ clientId: id, score: +s.toFixed(3) })),
        tracked: clients.size };
    }
  };
  return api;
}

module.exports = { createMqttIds, WINDOW_MS };
