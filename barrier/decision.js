/*
 * RailCop barrier -- pure decision logic (no I/O, fully unit-testable).
 *
 * Three pieces:
 *   computeIntent  -- turn one telemetry sample into CLOSE / RELEASE / IGNORE
 *   Arbiter        -- the redundancy core: two independent paths deliver the
 *                     same intent, the barrier acts on whichever lands first
 *   BoomActuator   -- the physical boom state machine with fail-safe bias
 */
'use strict';

const ACTION = { CLOSE: 'CLOSE', RELEASE: 'RELEASE', IGNORE: 'IGNORE' };
const STATE = {
  OPEN: 'OPEN', CLOSING: 'CLOSING', CLOSED: 'CLOSED',
  OPENING: 'OPENING', FAILSAFE_CLOSED: 'FAILSAFE_CLOSED'
};
const PATH = { DIRECT: 'direct', CENTRAL: 'central' };

/**
 * Earliest possible arrival time, in seconds, for a train `d` metres short of a
 * crossing, currently at `v0`, able to accelerate at `aMax` up to `vMax`.
 *
 * Using d/v alone is wrong in two directions: it says a stationary train will
 * never arrive (so a train waiting 50 m short of a crossing would leave the
 * road open) and it ignores that an accelerating train arrives sooner than its
 * present speed implies. Bounding the approach by the traction envelope gives
 * the worst case the crossing must protect against.
 */
function earliestArrivalSec(d, v0, aMax, vMax) {
  if (d <= 0) return 0;
  v0 = Math.max(0, v0);
  if (vMax <= 0) return Infinity;
  // Distance consumed while accelerating from v0 to vMax.
  const tAcc = Math.max(0, (vMax - v0) / aMax);
  const dAcc = v0 * tAcc + 0.5 * aMax * tAcc * tAcc;
  if (d <= dAcc) {
    // Still accelerating on arrival: solve 0.5*a*t^2 + v0*t - d = 0.
    return (-v0 + Math.sqrt(v0 * v0 + 2 * aMax * d)) / aMax;
  }
  return tAcc + (d - dAcc) / vMax;
}

/**
 * Decide what a crossing must do about one train, from one telemetry sample.
 *
 * @param {number} crossingChainage  position of this crossing along the corridor (m)
 * @param {object} t   telemetry: {chainage, speedMps, direction (+1/-1), lengthM, maxSpeedMps}
 * @param {object} timing  CFG.TIMING
 */
function computeIntent(crossingChainage, t, timing) {
  const dir = t.direction >= 0 ? 1 : -1;
  // Signed distance from the train nose to the crossing, along travel direction.
  const ahead = (crossingChainage - t.chainage) * dir;
  const speed = Math.max(0, t.speedMps || 0);
  const trainLen = t.lengthM || 200;

  // Tail of the train relative to the crossing (negative once fully past).
  const tailBehind = -ahead - trainLen;

  if (ahead < 0) {
    // Nose is past the crossing. Release only once the whole train plus the
    // clearance margin has gone by -- never while the consist is on the island.
    if (tailBehind >= timing.passedClearanceM) {
      return { action: ACTION.RELEASE, etaSec: null, aheadM: ahead, reason: 'train_cleared' };
    }
    return { action: ACTION.CLOSE, etaSec: 0, aheadM: ahead, reason: 'occupying_crossing' };
  }

  if (ahead > timing.approachZoneM) {
    return { action: ACTION.IGNORE, etaSec: null, aheadM: ahead, reason: 'outside_approach_zone' };
  }

  // Inside the approach zone and still short of the crossing. The crossing must
  // be protected against the earliest arrival the traction envelope allows, not
  // against the arrival implied by the present speed alone.
  const aMax = timing.assumedTractionMps2 || 0.8;
  const vMax = Math.min(t.maxSpeedMps || timing.lineSpeedMps || 22, timing.lineSpeedMps || 22);
  const etaSec = earliestArrivalSec(ahead, speed, aMax, vMax);
  const nominalEtaSec = speed > 0.5 ? ahead / speed : null;

  if (etaSec <= timing.closeTriggerEtaSec) {
    return {
      action: ACTION.CLOSE, etaSec, nominalEtaSec, aheadM: ahead,
      reason: speed < 0.5 ? 'stationary_within_reach' : 'eta_within_trigger'
    };
  }
  return { action: ACTION.IGNORE, etaSec, nominalEtaSec, aheadM: ahead, reason: 'eta_beyond_trigger' };
}

/**
 * Dual-path arbiter.
 *
 * The same operational intent reaches the barrier twice: once straight from the
 * train (direct path) and once via the broker and the control centre (central
 * path). Whichever arrives first is acted on; the later twin becomes a
 * confirmation and contributes a latency sample. If the twins disagree the
 * arbiter escalates and the most restrictive outcome wins.
 */
class Arbiter {
  constructor({ corroborationWindowMs = 2500, onEscalate = () => {} } = {}) {
    this.window = corroborationWindowMs;
    this.onEscalate = onEscalate;
    this.firstSeen = new Map();     // key -> {path, action, at}
    this.stats = {
      decisions: 0,
      firstBy: { direct: 0, central: 0 },
      corroborated: 0,
      singlePath: 0,
      disagreements: 0,
      latencySamples: []            // ms by which the winner beat the loser
    };
  }

  /**
   * @returns {{act: boolean, role: 'first'|'confirm'|'conflict', deltaMs: number|null}}
   */
  offer({ key, action, path, at = Date.now() }) {
    const prev = this.firstSeen.get(key);
    if (!prev || at - prev.at > this.window) {
      this.firstSeen.set(key, { path, action, at });
      this.stats.decisions++;
      this.stats.firstBy[path] = (this.stats.firstBy[path] || 0) + 1;
      this.stats.singlePath++;
      return { act: true, role: 'first', deltaMs: null, winner: path };
    }
    if (prev.path === path) {
      // Same path repeating itself: refresh liveness, do not re-actuate.
      prev.at = at;
      return { act: false, role: 'repeat', deltaMs: null, winner: prev.path };
    }
    const deltaMs = at - prev.at;
    if (prev.action !== action) {
      this.stats.disagreements++;
      this.onEscalate({ key, firstPath: prev.path, firstAction: prev.action, secondPath: path, secondAction: action, deltaMs });
      // Most restrictive wins: CLOSE beats RELEASE.
      const resolved = (prev.action === ACTION.CLOSE || action === ACTION.CLOSE) ? ACTION.CLOSE : prev.action;
      return { act: resolved !== prev.action, role: 'conflict', deltaMs, resolved, winner: prev.path };
    }
    this.stats.singlePath--;
    this.stats.corroborated++;
    this.stats.latencySamples.push(deltaMs);
    if (this.stats.latencySamples.length > 2000) this.stats.latencySamples.shift();
    return { act: false, role: 'confirm', deltaMs, winner: prev.path };
  }

  summary() {
    const s = this.stats.latencySamples;
    const sorted = [...s].sort((a, b) => a - b);
    const pct = (p) => (sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))] : null);
    return {
      decisions: this.stats.decisions,
      firstBy: this.stats.firstBy,
      corroborated: this.stats.corroborated,
      disagreements: this.stats.disagreements,
      redundancyGainMs: { p50: pct(0.5), p90: pct(0.9), max: sorted.length ? sorted[sorted.length - 1] : null },
      meanGainMs: s.length ? +(s.reduce((a, b) => a + b, 0) / s.length).toFixed(1) : null
    };
  }
}

/**
 * Boom actuator. Holds a set of train reservations; the boom is down while any
 * reservation stands. Loss of all input while a reservation is live drives the
 * crossing to FAILSAFE_CLOSED -- in railway signalling the safe side is a
 * closed road, never an open one.
 */
class BoomActuator {
  /**
   * @param {object} o
   * @param {function} [o.now] injectable clock -- a safety-critical state
   *        machine has to be exercisable deterministically, so the actuator
   *        never reads the wall clock directly.
   */
  constructor({ travelMs, reopenHoldMs, watchdogMs, onChange = () => {}, now = Date.now }) {
    this.travelMs = travelMs;
    this.reopenHoldMs = reopenHoldMs;
    this.watchdogMs = watchdogMs;
    this.onChange = onChange;
    this.now = now;
    this.state = STATE.OPEN;
    this.position = 0;                // 0 = fully raised, 1 = fully lowered
    this.reservations = new Map();     // trainId -> {at, reason, path}
    this.lastInputAt = now();
    this.releaseAt = null;
    this.history = [];
    this.failsafeCount = 0;
  }

  reserve(trainId, meta) {
    const fresh = !this.reservations.has(trainId);
    this.reservations.set(trainId, { at: this.now(), ...meta });
    this.lastInputAt = this.now();
    this.releaseAt = null;
    if (this.state === STATE.FAILSAFE_CLOSED) this.state = STATE.CLOSED;   // input restored
    if (this.state === STATE.OPEN || this.state === STATE.OPENING) this._enter(STATE.CLOSING, { trainId, ...meta });
    return fresh;
  }

  release(trainId, meta) {
    const had = this.reservations.delete(trainId);
    this.lastInputAt = this.now();
    if (had && this.reservations.size === 0) {
      this.releaseAt = this.now() + this.reopenHoldMs;
      this._enter(STATE.CLOSED, { trainId, ...meta, note: 'awaiting reopen hold' });
    }
    return had;
  }

  touch() { this.lastInputAt = this.now(); }

  /** Advance the physical simulation. Call at ~20 Hz. */
  tick(dtMs) {
    const step = dtMs / this.travelMs;
    const now = this.now();

    // Watchdog: a live reservation with no refreshed input is an integrity loss.
    if (this.reservations.size > 0 && now - this.lastInputAt > this.watchdogMs &&
        this.state !== STATE.FAILSAFE_CLOSED) {
      this.failsafeCount++;
      this._enter(STATE.FAILSAFE_CLOSED, { reason: 'input_timeout', silentMs: now - this.lastInputAt });
    }

    const wantDown = this.reservations.size > 0 || this.state === STATE.FAILSAFE_CLOSED ||
                     (this.releaseAt !== null && now < this.releaseAt);

    if (wantDown) {
      this.position = Math.min(1, this.position + step);
      if (this.position >= 1 && this.state === STATE.CLOSING) this._enter(STATE.CLOSED, {});
      if (this.position >= 1 && this.state === STATE.OPENING) this._enter(STATE.CLOSED, {});
    } else {
      if (this.state === STATE.CLOSED || this.state === STATE.CLOSING) this._enter(STATE.OPENING, {});
      this.position = Math.max(0, this.position - step);
      if (this.position <= 0 && this.state === STATE.OPENING) { this.releaseAt = null; this._enter(STATE.OPEN, {}); }
    }
    return this.state;
  }

  _enter(state, meta) {
    if (this.state === state) return;
    const prev = this.state;
    this.state = state;
    const rec = { at: this.now(), from: prev, to: state, ...meta };
    this.history.push(rec);
    if (this.history.length > 500) this.history.shift();
    this.onChange(rec);
  }

  snapshot() {
    return {
      state: this.state,
      position: +this.position.toFixed(3),
      reservations: [...this.reservations.keys()],
      lastInputAgeMs: this.now() - this.lastInputAt,
      failsafeCount: this.failsafeCount
    };
  }
}

module.exports = { ACTION, STATE, PATH, computeIntent, earliestArrivalSec, Arbiter, BoomActuator };
