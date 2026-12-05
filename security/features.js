/*
 * RailCop security -- physical-consistency feature extractor (Threat A).
 * =====================================================================
 * SINGLE SOURCE OF TRUTH for features, used both to train the model (offline,
 * via extract-features.js) and to run it inline at a barrier/OCC (detector.js).
 * This guarantees there is no train/serve feature skew.
 *
 * The extractor is stateful per train: each incoming telemetry sample is turned
 * into a fixed feature vector describing how physically self-consistent and
 * plausible it is, given the recent history. The features encode the invariants
 * a genuine train must obey and that a falsified/ spoofed stream tends to break:
 *
 *   speedResidual        reported speed vs speed implied by position change
 *   gnssImuResidual      IMU acceleration vs acceleration implied by GNSS speed
 *   chainageGnssResidual reported chainage vs chainage of reported lat/lon
 *   corridorOffset       lateral distance of reported position from the rail
 *   impliedAccel         acceleration implied by the position stream
 *   jerk                 rate of change of acceleration
 *   dirConsistency       does motion direction match the reported direction
 *   headingResidual      heading vs the corridor bearing it should follow
 *   overSpeed            speed above the rolling-stock maximum
 *   posJump              raw position step between samples
 *
 * All features are made dimensionless / bounded so one fixed normalisation
 * serves every corridor.
 */
'use strict';

(function (root, factory) {
  const isNode = typeof require === 'function' && typeof module !== 'undefined';
  const mod = factory(
    isNode ? require('../common/geo.js') : root.RailGeo,
    isNode ? require('../common/config.js') : root.RailConfig
  );
  if (isNode) module.exports = mod; else root.RailFeatures = mod;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (GEO, CFG) {

  const track = new GEO.Track(CFG.TRACK_WAYPOINTS);
  const TRACTION = CFG.TIMING.assumedTractionMps2 || 0.8;
  const LINE_SPEED = CFG.TIMING.lineSpeedMps || 23;
  const maxSpeedOf = (id) => {
    const t = CFG.TRAINS.find((x) => x.id === id);
    return t ? t.maxSpeedMps : LINE_SPEED;
  };

  // Ordered feature names -- the vector layout the model is trained on.
  const FEATURE_NAMES = [
    'speedResidual', 'gnssImuResidual', 'chainageGnssResidual', 'corridorOffset',
    'impliedAccel', 'jerk', 'dirConsistency', 'headingResidual',
    'overSpeed', 'posJump', 'reportedSpeedN', 'reportedAccelN'
  ];
  const N_FEATURES = FEATURE_NAMES.length;

  const wrap180 = (deg) => { let d = ((deg + 180) % 360 + 360) % 360 - 180; return Math.abs(d); };
  const clip = (x, lo, hi) => Math.max(lo, Math.min(hi, x));

  /**
   * Least-squares slope of y against t (both arrays), robust to GNSS noise.
   * Returns 0 when under-determined.
   */
  function slope(ts, ys) {
    const n = ts.length;
    if (n < 2) return 0;
    let mt = 0, my = 0;
    for (let i = 0; i < n; i++) { mt += ts[i]; my += ys[i]; }
    mt /= n; my /= n;
    let num = 0, den = 0;
    for (let i = 0; i < n; i++) { const d = ts[i] - mt; num += d * (ys[i] - my); den += d * d; }
    return den === 0 ? 0 : num / den;
  }
  const median = (a) => { const b = [...a].sort((x, y) => x - y); const m = b.length >> 1; return b.length % 2 ? b[m] : (b[m - 1] + b[m]) / 2; };

  /**
   * Per-train stateful extractor. feed(sample) -> { vector, raw }.
   *
   * Velocity and acceleration implied by the GNSS position stream are estimated
   * as the least-squares SLOPE over a short history buffer, not as a one-step
   * finite difference -- differentiating raw 4 Hz GNSS per sample amplifies the
   * ~2 m position noise into ~10 m/s of phantom speed and drowns the signal.
   * Sudden-jump features (posJump, chainageGnssResidual) stay instantaneous so a
   * single-sample teleport is still caught.
   */
  class TrainFeatureState {
    constructor(hist = 8) {
      this.H = hist;
      this.ts = []; this.ch = []; this.sp = []; this.ac = [];
      this.prev = null; this.prevDerivedSpeed = 0; this.prevDerivedAccel = 0;
    }

    feed(s) {
      const prev = this.prev;
      const raw = {};
      const tSec = s.ts / 1000;
      let dt = prev ? clip(tSec - prev.ts / 1000, 0.02, 5) : 0.25;

      // push into history
      this.ts.push(tSec); this.ch.push(s.chainage); this.sp.push(s.speedMps); this.ac.push(s.accelMps2);
      if (this.ts.length > this.H) { this.ts.shift(); this.ch.shift(); this.sp.shift(); this.ac.shift(); }

      // robust slopes over the buffer
      const t0 = this.ts[0];
      const tRel = this.ts.map((t) => t - t0);
      const derivedSpeed = Math.abs(slope(tRel, this.ch));          // |d chainage / dt|
      const derivedAccel = slope(tRel, this.sp);                    // d (reported speed)/dt
      const impliedAccel = (derivedSpeed - this.prevDerivedSpeed) / dt;

      // instantaneous single-step jump (teleport)
      let posJump = 0, dirConsistency = 1;
      if (prev) {
        const dChain = s.chainage - prev.chainage;
        posJump = Math.abs(dChain);
        if (derivedSpeed > 0.8) dirConsistency = Math.sign(derivedSpeed === 0 ? 0 : (this.ch[this.ch.length - 1] - this.ch[0])) === Math.sign(s.direction) ? 1 : -1;
      }

      // internal GNSS<->chainage consistency, and corridor adherence
      const proj = track.project(s.lat, s.lon);
      raw.corridorOffset = proj.offset;
      raw.chainageGnssResidual = Math.abs(s.chainage - proj.chainage);

      // residuals use robust derived quantities vs the reported values
      raw.speedResidual = Math.abs(s.speedMps - derivedSpeed);
      raw.gnssImuResidual = Math.abs(median(this.ac) - derivedAccel);
      raw.impliedAccel = Math.abs(impliedAccel);
      raw.jerk = Math.abs(derivedAccel - this.prevDerivedAccel) / dt;
      this.prevDerivedSpeed = derivedSpeed; this.prevDerivedAccel = derivedAccel;

      const corr = track.positionAt(clip(s.chainage, 0, track.length));
      const wantHeading = s.direction > 0 ? corr.bearing : (corr.bearing + 180) % 360;
      raw.headingResidual = wrap180((s.headingDeg != null ? s.headingDeg : wantHeading) - wantHeading);
      raw.overSpeed = Math.max(0, s.speedMps - maxSpeedOf(s.trainId));
      raw.dirConsistency = dirConsistency;
      raw.posJump = posJump;
      raw.reportedSpeed = s.speedMps;
      raw.reportedAccel = s.accelMps2;
      raw.derivedSpeed = derivedSpeed;

      const vector = [
        clip(raw.speedResidual / 4, 0, 4),
        clip(raw.gnssImuResidual / 1.5, 0, 4),
        clip(raw.chainageGnssResidual / 15, 0, 4),
        clip(raw.corridorOffset / 25, 0, 4),
        clip(raw.impliedAccel / 2, 0, 6),
        clip(raw.jerk / 3, 0, 6),
        raw.dirConsistency,
        clip(raw.headingResidual / 60, 0, 3),
        clip(raw.overSpeed / 5, 0, 4),
        clip(raw.posJump / 15, 0, 8),
        clip(raw.reportedSpeed / LINE_SPEED, 0, 3),
        clip((raw.reportedAccel + 3) / 6, -1, 2)
      ];
      this.prev = s;
      return { vector, raw, dt };
    }
  }

  return { FEATURE_NAMES, N_FEATURES, TrainFeatureState, track, maxSpeedOf, TRACTION, LINE_SPEED };
});
