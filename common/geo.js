/*
 * RailCop -- geodesy and rail-corridor geometry.
 * Portable: used by Node services and by the browser train app.
 */
'use strict';

(function (root, factory) {
  const mod = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = mod;
  else root.RailGeo = mod;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {

  const R_EARTH = 6371008.8;                    // mean Earth radius, metres
  const toRad = (d) => (d * Math.PI) / 180;
  const toDeg = (r) => (r * 180) / Math.PI;

  /** Great-circle distance in metres. */
  function haversine(lat1, lon1, lat2, lon2) {
    const dLat = toRad(lat2 - lat1), dLon = toRad(lon2 - lon1);
    const a = Math.sin(dLat / 2) ** 2 +
      Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
    return 2 * R_EARTH * Math.asin(Math.min(1, Math.sqrt(a)));
  }

  /** Initial bearing in degrees (0..360) from point 1 to point 2. */
  function bearing(lat1, lon1, lat2, lon2) {
    const p1 = toRad(lat1), p2 = toRad(lat2), dl = toRad(lon2 - lon1);
    const y = Math.sin(dl) * Math.cos(p2);
    const x = Math.cos(p1) * Math.sin(p2) - Math.sin(p1) * Math.cos(p2) * Math.cos(dl);
    return (toDeg(Math.atan2(y, x)) + 360) % 360;
  }

  /** Move `dist` metres from a point along `brg` degrees. */
  function destination(lat, lon, brg, dist) {
    const d = dist / R_EARTH, b = toRad(brg), p1 = toRad(lat), l1 = toRad(lon);
    const p2 = Math.asin(Math.sin(p1) * Math.cos(d) + Math.cos(p1) * Math.sin(d) * Math.cos(b));
    const l2 = l1 + Math.atan2(Math.sin(b) * Math.sin(d) * Math.cos(p1),
      Math.cos(d) - Math.sin(p1) * Math.sin(p2));
    return { lat: toDeg(p2), lon: ((toDeg(l2) + 540) % 360) - 180 };
  }

  /**
   * A rail corridor modelled as a polyline, parameterised by chainage
   * (distance in metres from the first waypoint). This is the single source of
   * truth that lets every node reason about "how far is the train from me"
   * in one dimension instead of in raw lat/lon.
   */
  class Track {
    constructor(waypoints) {
      this.pts = waypoints.map((w) => ({ lat: w[0], lon: w[1] }));
      this.cum = [0];
      this.brg = [];
      for (let i = 1; i < this.pts.length; i++) {
        const a = this.pts[i - 1], b = this.pts[i];
        this.cum.push(this.cum[i - 1] + haversine(a.lat, a.lon, b.lat, b.lon));
        this.brg.push(bearing(a.lat, a.lon, b.lat, b.lon));
      }
      this.brg.push(this.brg[this.brg.length - 1]);
    }
    get length() { return this.cum[this.cum.length - 1]; }

    /** Chainage (m) -> {lat, lon, bearing} on the corridor. */
    positionAt(s) {
      s = Math.max(0, Math.min(this.length, s));
      let i = 1;
      while (i < this.cum.length - 1 && this.cum[i] < s) i++;
      const segStart = this.cum[i - 1], segLen = this.cum[i] - segStart || 1;
      const t = (s - segStart) / segLen;
      const a = this.pts[i - 1], b = this.pts[i];
      return {
        lat: a.lat + (b.lat - a.lat) * t,
        lon: a.lon + (b.lon - a.lon) * t,
        bearing: this.brg[i - 1]
      };
    }

    /** Project a lat/lon onto the corridor -> {chainage, offset} (offset = lateral error, m). */
    project(lat, lon) {
      let best = { chainage: 0, offset: Infinity };
      for (let i = 1; i < this.pts.length; i++) {
        const a = this.pts[i - 1], b = this.pts[i];
        // Local planar approximation is accurate enough over a few km.
        const mLat = 111320, mLon = 111320 * Math.cos(toRad(a.lat));
        const ax = 0, ay = 0;
        const bx = (b.lon - a.lon) * mLon, by = (b.lat - a.lat) * mLat;
        const px = (lon - a.lon) * mLon, py = (lat - a.lat) * mLat;
        const dx = bx - ax, dy = by - ay;
        const segLen2 = dx * dx + dy * dy || 1;
        let t = (px * dx + py * dy) / segLen2;
        t = Math.max(0, Math.min(1, t));
        const cx = t * dx, cy = t * dy;
        const off = Math.hypot(px - cx, py - cy);
        if (off < best.offset) {
          best = { chainage: this.cum[i - 1] + t * Math.sqrt(segLen2), offset: off };
        }
      }
      return best;
    }
  }

  return { R_EARTH, toRad, toDeg, haversine, bearing, destination, Track };
});
