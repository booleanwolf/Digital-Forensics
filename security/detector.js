/*
 * RailCop security -- inline detection layer (loaded by barrier.js and server.js).
 * ==============================================================================
 * Threat A, falsified / spoofed train position. For each telemetry sample it:
 *
 *   1. extracts physical-consistency features (security/features.js -- the same
 *      code used to train the model, so there is no train/serve skew);
 *   2. scores a sliding window with the GRU sequence classifier trained offline
 *      (security/models/threatA_gru.json), run here in pure JS;
 *   3. applies interpretable HARD physics guards as a second, independent line
 *      (defence in depth) that reject gross violations regardless of the model;
 *   4. returns a verdict AND the last trusted kinematics, so the caller can
 *      COAST ON THE LAST TRUSTED STATE and bias toward a closed crossing rather
 *      than simply dropping the message -- dropping a "I'm slow / I'm cleared"
 *      spoof would otherwise leave the boom up in front of a real train.
 *
 * If the model file is absent the layer degrades to rule-only operation.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const F = require('./features.js');
let GRUInfer = null;
try { ({ GRUInfer } = require('./infer.js')); } catch (_) {}

const MODEL_PATH = path.join(__dirname, 'models', 'threatA_gru.json');

function loadModel() {
  try {
    const m = JSON.parse(fs.readFileSync(MODEL_PATH, 'utf8'));
    return new GRUInfer(m);
  } catch (_) { return null; }
}

/*
 * Hard physics guards. These fire only on violations no real train can produce,
 * so their false-positive rate is ~0 by construction. They are the safety net
 * if the learned model is ever wrong, and they make a rejection explainable.
 */
function hardGuards(raw) {
  // Only violations no real train on this corridor can produce, so the
  // false-positive rate is ~0. The noisy second derivative (impliedAccel) is
  // deliberately NOT a hard guard -- it is left to the learned model.
  const v = [];
  if (raw.corridorOffset > 150) v.push('off_corridor');                     // >150 m off the rail
  if (raw.chainageGnssResidual > 200) v.push('position_internally_inconsistent');
  if (raw.overSpeed > 10) v.push('over_line_speed');                        // >36 km/h above max
  if (raw.posJump > 500) v.push('teleport');                                // >500 m in one 0.25 s step
  return v;
}

/**
 * @param {{crossingId?:string, chainage?:number, nodeId?:string, log?:object}} ctx
 */
function createDetector(ctx = {}) {
  const model = GRUInfer ? loadModel() : null;
  const window = model ? model.W : 8;
  const rejectThr = model ? model.threshold : 0.5;
  const flagThr = rejectThr * 0.5;

  // per-train rolling state
  const trains = new Map();   // trainId -> { fstate, win:[], lastTrusted, consecBad }

  return {
    name: model ? 'gru-physio (DL)' : 'rule-physio',
    hasModel: !!model,
    window,

    /**
     * @param {object} derived  processed telemetry (chainage/speed/dir/ts/...)
     * @param {object} opts      { raw: original message, previous, path }
     * @returns {{action:'accept'|'flag'|'reject', label:string, score:number,
     *            reasons:string[], lastTrusted:object|null, trust:number}}
     */
    inspect(derived, opts = {}) {
      const raw = opts.raw || derived;
      const id = derived.trainId || raw.trainId;
      let st = trains.get(id);
      if (!st) { st = { fstate: new F.TrainFeatureState(), win: [], lastTrusted: null, consecBad: 0 }; trains.set(id, st); }

      // Build the sample the feature extractor expects.
      const sample = {
        trainId: id, ts: raw.ts || derived.ts || Date.now(),
        chainage: raw.chainage != null ? raw.chainage : derived.chainage,
        speedMps: raw.speedMps != null ? raw.speedMps : derived.speedMps,
        accelMps2: raw.accelMps2 != null ? raw.accelMps2 : (derived.accelMps2 || 0),
        lat: raw.lat != null ? raw.lat : (derived.lat != null ? derived.lat : F.track.positionAt(derived.chainage || 0).lat),
        lon: raw.lon != null ? raw.lon : (derived.lon != null ? derived.lon : F.track.positionAt(derived.chainage || 0).lon),
        headingDeg: raw.headingDeg != null ? raw.headingDeg : derived.headingDeg,
        direction: raw.direction != null ? raw.direction : derived.direction
      };

      const { vector, raw: rawFeat } = st.fstate.feed(sample);
      st.win.push(vector);
      if (st.win.length > window) st.win.shift();

      // ---- hard physics guards ----
      const reasons = hardGuards(rawFeat);

      // ---- learned score over the window (left-padded) ----
      let score = 0;
      if (model) {
        const w = st.win.slice();
        while (w.length < window) w.unshift(w[0]);
        score = model.score(w);
      } else {
        // rule-only fallback: normalised max violation
        score = Math.min(1, Math.max(
          rawFeat.speedResidual / 5, rawFeat.gnssImuResidual / 2,
          rawFeat.corridorOffset / 60, rawFeat.impliedAccel / 3,
          rawFeat.chainageGnssResidual / 40, rawFeat.posJump / 60,
          rawFeat.dirConsistency < 0 ? 1 : 0));
      }

      let action = 'accept';
      let label = null;
      if (reasons.length) { action = 'reject'; label = reasons[0]; score = Math.max(score, 0.99); }
      else if (score >= rejectThr) { action = 'reject'; label = 'behavioural_anomaly'; }
      else if (score >= flagThr) { action = 'flag'; label = 'borderline'; }

      if (action === 'reject') st.consecBad++;
      else { st.consecBad = 0; st.lastTrusted = { ...derived, _trustTs: Date.now() }; }

      return {
        action, label, score: +score.toFixed(4), reasons,
        lastTrusted: st.lastTrusted,
        consecBad: st.consecBad,
        trust: +(1 - score).toFixed(4)
      };
    },

    stats() {
      return { trains: trains.size,
        perTrain: [...trains.entries()].map(([id, s]) => ({ id, consecBad: s.consecBad })) };
    }
  };
}

module.exports = { createDetector, hardGuards };
