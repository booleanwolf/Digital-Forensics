/*
 * RailCop Trainborne Unit (TBU)
 * =============================
 * Runs in a phone browser in the cab, and unchanged in a desktop browser.
 *
 *  - On a phone it takes position from the Geolocation API and longitudinal
 *    acceleration from DeviceMotion.
 *  - On a desktop, where no such sensors exist, it runs a kinematic simulator
 *    over the same corridor geometry the trackside nodes use, so the data is
 *    dimensionally and physically identical to a real run.
 *
 * Every sample is transmitted twice, over two independent paths:
 *    Path A  direct WebSocket to each crossing inside the approach zone
 *    Path B  MQTT publish to the broker, for the control centre to relay
 */
'use strict';

const $ = (id) => document.getElementById(id);

const S = {
  cfg: null,
  track: null,
  trainId: null,
  trainSpec: null,
  mode: 'auto',              // auto | gps | sim
  effectiveSrc: null,        // 'phone-gps' | 'pc-sim' | 'phone-sim'
  running: false,
  seq: 0,
  // kinematics
  chainage: 0, speedMps: 0, accelMps2: 0, headingDeg: 0, direction: 1,
  targetMps: 60 / 3.6,
  dwellUntil: 0,
  // sensor-derived
  gpsFix: null, imuAccel: 0, lastGps: null,
  // links
  mqtt: null, direct: new Map(),        // crossingId -> {ws, state, lastSentAt, rtt}
  enableDirect: true, enableCentral: true,
  counts: { direct: 0, central: 0 },
  lastAck: { direct: 0, central: 0 },
  barriers: new Map(),                  // crossingId -> last state message
  noise: true, stations: true
};

const STATION_CHAINAGES = [0, 3400, 7200, 11800, 16400, 20200];
const KMH = (mps) => mps * 3.6;

/* ======================================================= bootstrapping */

async function boot() {
  try {
    S.cfg = await (await fetch('/api/config')).json();
  } catch (e) {
    return fatal('Cannot reach the control server at /api/config — is server/server.js running?');
  }
  S.track = new RailGeo.Track(S.cfg.waypoints);
  $('corridorLen').textContent = `${(S.track.length / 1000).toFixed(1)} km · ${S.cfg.crossings.length} crossings`;
  $('profileTag').textContent = 'profile ' + S.cfg.profile;
  $('profileTag').className = 'badge ' + (S.cfg.profile === 'hardened' ? 'live' : '');

  const sel = $('trainSelect');
  sel.innerHTML = S.cfg.trains.map((t) => `<option value="${t.id}">${t.id} · ${t.name}</option>`).join('');
  sel.onchange = () => selectTrain(sel.value);
  selectTrain(S.cfg.trains[0].id);

  $('startPos').max = Math.round(S.track.length);
  $('startPos').value = 0;
  wireControls();
  decideSource();
  requestAnimationFrame(renderLoop);
  setInterval(physicsTick, 50);
  setInterval(transmit, Math.round(1000 / S.cfg.timing.telemetryHz));
  setInterval(linkHousekeeping, 1000);
  setInterval(() => { $('clock').textContent = new Date().toTimeString().slice(0, 8); }, 500);

  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  logLine('in', `TBU ready · corridor ${(S.track.length / 1000).toFixed(1)} km · profile ${S.cfg.profile}`);
}

function selectTrain(id) {
  S.trainId = id;
  S.trainSpec = S.cfg.trains.find((t) => t.id === id);
  S.psk = S.cfg.psk ? S.cfg.psk[id] : null;
  S.mqttCred = S.cfg.mqttCreds ? S.cfg.mqttCreds[id] : null;
  logLine('in', `identity set to ${id} (${S.trainSpec.name}, ${S.trainSpec.lengthM} m)`);
}

function fatal(msg) {
  document.body.innerHTML = `<div style="padding:40px;font-family:ui-monospace;color:#ff4d5e">${msg}</div>`;
}

/* ====================================================== source selection */

function decideSource() {
  const hasGeo = 'geolocation' in navigator;
  const coarseTouch = matchMedia('(pointer:coarse)').matches;
  if (S.mode === 'gps' || (S.mode === 'auto' && hasGeo && coarseTouch)) {
    startGps();
  } else {
    S.effectiveSrc = coarseTouch ? 'phone-sim' : 'pc-sim';
    stopGps();
    badge('sim', S.effectiveSrc === 'pc-sim' ? 'PC · simulated' : 'phone · simulated');
    $('simControls').style.display = '';
  }
}

function badge(cls, text) {
  const b = $('srcBadge');
  b.className = 'badge ' + cls;
  b.textContent = text;
}

function startGps() {
  if (!('geolocation' in navigator)) {
    logLine('er', 'no Geolocation API in this browser, falling back to simulation');
    S.mode = 'sim'; return decideSource();
  }
  S.effectiveSrc = 'phone-gps';
  badge('live', 'phone · live GNSS');
  $('simControls').style.display = 'none';
  S.geoWatch = navigator.geolocation.watchPosition(onGpsFix, (err) => {
    logLine('er', 'GNSS error: ' + err.message + ' — falling back to simulation');
    S.mode = 'sim'; decideSource();
  }, { enableHighAccuracy: true, maximumAge: 500, timeout: 10000 });

  // Longitudinal acceleration from the IMU. iOS needs an explicit grant.
  const attach = () => window.addEventListener('devicemotion', onMotion);
  if (typeof DeviceMotionEvent !== 'undefined' && DeviceMotionEvent.requestPermission) {
    DeviceMotionEvent.requestPermission().then((r) => { if (r === 'granted') attach(); })
      .catch(() => logLine('wn', 'motion sensor permission denied; acceleration will read 0'));
  } else attach();
  logLine('ok', 'live GNSS + IMU acquisition started');
}

function stopGps() {
  if (S.geoWatch != null) { navigator.geolocation.clearWatch(S.geoWatch); S.geoWatch = null; }
  window.removeEventListener('devicemotion', onMotion);
}

function onGpsFix(pos) {
  const c = pos.coords;
  const proj = S.track.project(c.latitude, c.longitude);
  const now = pos.timestamp || Date.now();
  if (S.lastGps) {
    const dt = (now - S.lastGps.t) / 1000;
    if (dt > 0.05) {
      const ds = proj.chainage - S.lastGps.chainage;
      S.direction = Math.abs(ds) < 0.3 ? S.direction : (ds > 0 ? 1 : -1);
    }
  }
  S.lastGps = { t: now, chainage: proj.chainage };
  S.chainage = proj.chainage;
  S.offsetM = proj.offset;
  // Prefer the GNSS Doppler speed when the receiver provides it.
  S.speedMps = (c.speed != null && !Number.isNaN(c.speed)) ? Math.max(0, c.speed) : S.speedMps;
  if (c.heading != null && !Number.isNaN(c.heading)) S.headingDeg = c.heading;
  S.gpsFix = { accuracy: c.accuracy, lat: c.latitude, lon: c.longitude };
  S.running = true;
}

function onMotion(ev) {
  const a = ev.acceleration || ev.accelerationIncludingGravity;
  if (!a) return;
  // Low-pass the dominant horizontal component; the cab axis is not calibrated,
  // so magnitude along the larger horizontal axis is the practical estimate.
  const mag = Math.abs(Math.abs(a.y || 0) > Math.abs(a.x || 0) ? (a.y || 0) : (a.x || 0));
  S.imuAccel = S.imuAccel * 0.8 + mag * 0.2;
}

/* ========================================================== simulator */

let lastPhysics = Date.now();

function physicsTick() {
  const now = Date.now();
  const dt = Math.min(0.25, (now - lastPhysics) / 1000);
  lastPhysics = now;
  if (S.effectiveSrc === 'phone-gps') {
    S.accelMps2 = S.imuAccel;
    return;
  }
  if (!S.running) { S.accelMps2 = 0; return; }

  if (now < S.dwellUntil) {                       // station dwell
    S.speedMps = Math.max(0, S.speedMps - 1.4 * dt);
    S.accelMps2 = -1.4;
  } else {
    // Brake toward a station stop if one is close ahead.
    let target = S.targetMps;
    if (S.stations) {
      const ahead = STATION_CHAINAGES
        .map((s) => (s - S.chainage) * S.direction)
        .filter((d) => d > 1)
        .sort((a, b) => a - b)[0];
      if (ahead != null) {
        const vLimit = Math.sqrt(2 * 0.9 * ahead);  // v² = 2as braking curve
        target = Math.min(target, vLimit);
      }
    }
    const dv = target - S.speedMps;
    S.accelMps2 = Math.abs(dv) < 0.15 ? 0 : (dv > 0 ? 0.75 : -1.15);
    S.speedMps = Math.max(0, Math.min(S.trainSpec.maxSpeedMps, S.speedMps + S.accelMps2 * dt));
  }

  S.chainage += S.speedMps * S.direction * dt;

  // Station arrival. `dwelledAt` prevents the train re-triggering the same stop
  // the moment its dwell expires; it has to leave the platform first.
  if (S.stations && now >= S.dwellUntil) {
    const at = STATION_CHAINAGES.find((s) => Math.abs(s - S.chainage) < 60);
    if (S.dwelledAt != null && (at == null || at !== S.dwelledAt)) S.dwelledAt = null;
    if (at != null && S.speedMps < 0.4 && S.dwelledAt !== at) {
      S.dwellUntil = now + 12000;
      S.dwelledAt = at;
      logLine('in', `station dwell at ${Math.round(S.chainage)} m`);
    }
  }
  // Run-around at the corridor ends.
  if (S.chainage >= S.track.length - 5) { S.chainage = S.track.length - 5; S.direction = -1; S.dwellUntil = now + 8000; S.dwelledAt = null; logLine('in', 'end of corridor, reversing'); }
  if (S.chainage <= 5) { S.chainage = 5; S.direction = 1; S.dwelledAt = null; if (S.speedMps < 0.5) S.dwellUntil = now + 8000; }

  const p = S.track.positionAt(S.chainage);
  S.headingDeg = S.direction > 0 ? p.bearing : (p.bearing + 180) % 360;
  S.simLat = p.lat; S.simLon = p.lon;
}

/* ========================================================= transmission */

function currentSample() {
  let lat, lon;
  if (S.effectiveSrc === 'phone-gps' && S.gpsFix) { lat = S.gpsFix.lat; lon = S.gpsFix.lon; }
  else { const p = S.track.positionAt(S.chainage); lat = p.lat; lon = p.lon; }

  let chainage = S.chainage, speed = S.speedMps, accel = S.accelMps2;
  if (S.noise && S.effectiveSrc !== 'phone-gps') {
    // Receiver-grade noise so the trackside logic sees a realistic signal.
    const g = () => (Math.random() + Math.random() + Math.random() + Math.random() - 2) * 1.4;
    const dlat = g() * 2.2 / 111320;
    const dlon = g() * 2.2 / (111320 * Math.cos(lat * Math.PI / 180));
    lat += dlat; lon += dlon;
    chainage += g() * 1.8;
    speed = Math.max(0, speed + g() * 0.15);
    accel = accel + g() * 0.06;
  }

  return {
    v: 1, type: 'telemetry',
    trainId: S.trainId,
    seq: ++S.seq,
    ts: Date.now(),
    lat: +lat.toFixed(7), lon: +lon.toFixed(7),
    chainage: +chainage.toFixed(2),
    speedMps: +speed.toFixed(3),
    accelMps2: +accel.toFixed(3),
    headingDeg: +S.headingDeg.toFixed(1),
    direction: S.direction,
    lengthM: S.trainSpec.lengthM,
    src: S.effectiveSrc
  };
}

async function transmit() {
  if (!S.trainId) return;
  if (S.effectiveSrc !== 'phone-gps' && !S.running) return;

  const msg = currentSample();
  if (S.cfg.profile === 'hardened' && S.psk) {
    try { await RailEnvelope.signAsync(msg, S.psk); }
    catch (e) { logLine('er', 'signing failed: ' + e.message); }
  }
  const body = JSON.stringify(msg);

  // ---- Path A: straight to every crossing inside the approach zone ----
  if (S.enableDirect) {
    for (const [cid, link] of S.direct) {
      if (link.ws && link.ws.readyState === 1) {
        link.ws.send(body);
        link.lastSentAt = Date.now();
        S.counts.direct++; S.lastAck.direct = Date.now();
      }
    }
  }
  // ---- Path B: to the broker, for the control centre to relay ----
  if (S.enableCentral && S.mqtt && S.mqtt.connected) {
    S.mqtt.publish(`railcop/train/${S.trainId}/telemetry`, body, { qos: 0 });
    S.counts.central++; S.lastAck.central = Date.now();
  }
}

/* ============================================================== links */

function crossingsOfInterest() {
  // Every crossing ahead within the approach zone, plus the next one beyond it
  // so the direct link is already established before it matters.
  const zone = S.cfg.timing.approachZoneM;
  const ahead = S.cfg.crossings
    .map((c) => ({ c, ahead: (c.chainage - S.chainage) * S.direction }))
    .filter((x) => x.ahead > -400)
    .sort((a, b) => a.ahead - b.ahead);
  const want = ahead.filter((x) => x.ahead <= zone).map((x) => x.c);
  const nextBeyond = ahead.find((x) => x.ahead > zone);
  if (nextBeyond) want.push(nextBeyond.c);
  return want.slice(0, 4);
}

function connectDirect(c) {
  if (S.direct.has(c.id)) return;
  const url = `ws://${location.hostname}:${c.directPort}${S.cfg.barrierDirectPath}?train=${encodeURIComponent(S.trainId)}`;
  const entry = { ws: null, state: 'connecting', url, since: Date.now() };
  S.direct.set(c.id, entry);
  let ws;
  try { ws = new WebSocket(url); } catch (e) { entry.state = 'error'; return; }
  entry.ws = ws;
  ws.onopen = () => { entry.state = 'open'; logLine('ok', `Path A up → ${c.id} ${c.name}`); };
  ws.onmessage = (ev) => {
    try {
      const m = JSON.parse(ev.data);
      if (m.type === 'hello') entry.hello = m;
    } catch (_) {}
  };
  ws.onclose = () => { entry.state = 'closed'; S.direct.delete(c.id); };
  ws.onerror = () => { entry.state = 'error'; };
}

function linkHousekeeping() {
  if (!S.cfg) return;
  if (S.enableDirect) {
    const want = new Set(crossingsOfInterest().map((c) => c.id));
    for (const c of crossingsOfInterest()) connectDirect(c);
    for (const [cid, link] of [...S.direct]) {
      if (!want.has(cid)) {
        if (link.ws) try { link.ws.close(); } catch (_) {}
        S.direct.delete(cid);
      }
    }
  } else {
    for (const [, link] of S.direct) if (link.ws) try { link.ws.close(); } catch (_) {}
    S.direct.clear();
  }
}

function connectCentral() {
  if (S.mqtt) { try { S.mqtt.end(); } catch (_) {} }
  const url = S.cfg.broker.wsUrl.replace('ws://0.0.0.0', 'ws://' + location.hostname);
  // The MQTT client id must be unique on the bus. The train *identity* lives in
  // the payload and in the username; the client id only names this connection,
  // so a cab display and a trackside test rig for the same train can coexist
  // instead of endlessly evicting each other's session.
  S.clientId = S.clientId || `${S.trainId}-tbu-${Math.random().toString(16).slice(2, 7)}`;
  S.mqtt = new MQTTClient.MqttClient(url, {
    clientId: S.clientId,
    keepAlive: 20,
    username: S.mqttCred ? S.mqttCred.username : undefined,
    password: S.mqttCred ? S.mqttCred.password : undefined,
    logger: { debug() {}, info: (m) => logLine('ok', m), warn: (m) => logLine('wn', m), error: (m) => logLine('er', m) }
  });
  S.mqtt.subscribe('railcop/barrier/+/state', (topic, text) => {
    try { const st = JSON.parse(text); S.barriers.set(st.crossingId, st); } catch (_) {}
  }, 0);
  S.mqtt.connect().then(() => logLine('ok', 'Path B up → MQTT broker')).catch((e) => logLine('er', 'Path B failed: ' + e.message));
}

/* ============================================================== render */

function nextCrossing() {
  let best = null;
  for (const c of S.cfg.crossings) {
    const ahead = (c.chainage - S.chainage) * S.direction;
    if (ahead < -50) continue;
    if (!best || ahead < best.ahead) best = { c, ahead };
  }
  return best;
}

function renderLoop() {
  if (S.cfg) { drawDial(); drawMap(); updateText(); }
  requestAnimationFrame(renderLoop);
}

function updateText() {
  $('speedKmh').textContent = Math.round(KMH(S.speedMps));
  $('kChain').textContent = Math.round(S.chainage).toLocaleString() + ' m';
  $('kAcc').textContent = S.accelMps2.toFixed(2) + ' m/s²';
  $('kHdg').textContent = S.headingDeg ? Math.round(S.headingDeg) + '°' : '—';
  $('kSeq').textContent = S.seq;

  const nx = nextCrossing();
  if (nx) {
    $('nextId').textContent = nx.c.id;
    $('nextName').textContent = nx.c.name;
    $('nextDist').textContent = nx.ahead < 1000 ? Math.round(nx.ahead) + ' m' : (nx.ahead / 1000).toFixed(2) + ' km';
    const eta = (S.speedMps > 0.5 && nx.ahead > 0) ? nx.ahead / S.speedMps : null;
    $('nextEta').textContent = nx.ahead <= 0 ? 'on crossing'
      : eta == null ? '—'
      : eta < 100 ? eta.toFixed(1) + ' s' : Math.round(eta / 60) + ' min';
    const st = S.barriers.get(nx.c.id);
    const boomEl = $('nextBoom');
    boomEl.textContent = st ? st.state.replace('FAILSAFE_CLOSED', 'FAILSAFE') : '—';
    boomEl.className = 'boom ' + (st ? st.state : '');
    $('boomFill').style.width = ((st ? st.position : 0) * 100) + '%';
  }

  // path indicators
  const now = Date.now();
  const openDirect = [...S.direct.values()].filter((l) => l.state === 'open');
  setPath('pathDirect', !S.enableDirect ? 'off' : openDirect.length ? (now - S.lastAck.direct < 1200 ? 'up' : 'warn') : 'down',
    !S.enableDirect ? 'disabled' :
    openDirect.length ? `${openDirect.length} link(s): ${[...S.direct.entries()].filter(([, l]) => l.state === 'open').map(([k]) => k).join(' ')}`
      : 'no barrier in range');
  $('directCount').textContent = S.counts.direct;

  setPath('pathCentral', !S.enableCentral ? 'off' : (S.mqtt && S.mqtt.connected) ? (now - S.lastAck.central < 1200 ? 'up' : 'warn') : 'down',
    !S.enableCentral ? 'disabled' : (S.mqtt && S.mqtt.connected) ? `broker ${S.cfg.broker.wsUrl.replace('ws://', '')}` : 'not connected');
  $('centralCount').textContent = S.counts.central;
}

function setPath(id, cls, info) {
  const el = $(id);
  el.className = 'pathRow ' + cls;
  el.querySelector('small').textContent = info;
}

/* --------------------------------------------------------------- dial */

function drawDial() {
  const cv = $('dial'), ctx = cv.getContext('2d');
  const W = cv.width, H = cv.height;
  ctx.clearRect(0, 0, W, H);
  const cx = W / 2, cy = H * 0.84, R = Math.min(W * 0.42, H * 0.74);
  const A0 = Math.PI, A1 = Math.PI * 2;               // clean 180-degree sweep
  const maxK = 100;

  ctx.lineWidth = 14; ctx.lineCap = 'round';
  ctx.strokeStyle = '#1b212d';
  ctx.beginPath(); ctx.arc(cx, cy, R, A0, A1); ctx.stroke();

  const k = Math.min(maxK, KMH(S.speedMps));
  const a = A0 + (A1 - A0) * (k / maxK);
  const grad = ctx.createLinearGradient(cx - R, 0, cx + R, 0);
  grad.addColorStop(0, '#2bd99f'); grad.addColorStop(0.6, '#ffb627'); grad.addColorStop(1, '#ff4d5e');
  ctx.strokeStyle = grad;
  ctx.beginPath(); ctx.arc(cx, cy, R, A0, Math.max(A0 + 0.001, a)); ctx.stroke();

  // ticks and labels
  ctx.font = '600 10px ui-monospace, monospace';
  ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
  for (let t = 0; t <= maxK; t += 10) {
    const ta = A0 + (A1 - A0) * (t / maxK);
    const inner = R - 24, outer = R - (t % 20 === 0 ? 32 : 28);
    ctx.strokeStyle = '#3a455a'; ctx.lineWidth = t % 20 === 0 ? 2 : 1;
    ctx.beginPath();
    ctx.moveTo(cx + Math.cos(ta) * inner, cy + Math.sin(ta) * inner);
    ctx.lineTo(cx + Math.cos(ta) * outer, cy + Math.sin(ta) * outer);
    ctx.stroke();
    if (t % 20 === 0) {
      ctx.fillStyle = '#5d6b82';
      ctx.fillText(String(t), cx + Math.cos(ta) * (R - 46), cy + Math.sin(ta) * (R - 46));
    }
  }
  // needle
  ctx.strokeStyle = '#e8edf6'; ctx.lineWidth = 2.5; ctx.lineCap = 'round';
  ctx.beginPath(); ctx.moveTo(cx, cy);
  ctx.lineTo(cx + Math.cos(a) * (R - 18), cy + Math.sin(a) * (R - 18)); ctx.stroke();
  ctx.fillStyle = '#e8edf6'; ctx.beginPath(); ctx.arc(cx, cy, 4.5, 0, 7); ctx.fill();
}

/* ---------------------------------------------------------------- map */

function drawMap() {
  const cv = $('map'), ctx = cv.getContext('2d');
  const W = cv.width, H = cv.height;
  ctx.clearRect(0, 0, W, H);
  const pad = 34, usable = W - pad * 2;
  const x = (ch) => pad + (ch / S.track.length) * usable;
  const yTrack = H * 0.56;

  // corridor
  ctx.strokeStyle = '#2b3545'; ctx.lineWidth = 7; ctx.lineCap = 'round';
  ctx.beginPath(); ctx.moveTo(pad, yTrack); ctx.lineTo(W - pad, yTrack); ctx.stroke();
  ctx.strokeStyle = '#1a2130'; ctx.lineWidth = 2;
  for (let s = 0; s < S.track.length; s += 250) {
    ctx.beginPath(); ctx.moveTo(x(s), yTrack - 7); ctx.lineTo(x(s), yTrack + 7); ctx.stroke();
  }

  // approach zone of the next crossing
  const nx = nextCrossing();
  if (nx && nx.ahead <= S.cfg.timing.approachZoneM) {
    const from = x(Math.min(S.chainage, nx.c.chainage)), to = x(Math.max(S.chainage, nx.c.chainage));
    ctx.fillStyle = 'rgba(255,182,39,0.12)';
    ctx.fillRect(from, yTrack - 26, to - from, 52);
  }

  // stations
  ctx.fillStyle = '#39455a';
  for (const s of STATION_CHAINAGES) { ctx.beginPath(); ctx.arc(x(s), yTrack, 3.5, 0, 7); ctx.fill(); }

  // crossings
  ctx.font = '600 10px ui-monospace, monospace'; ctx.textAlign = 'center';
  for (const c of S.cfg.crossings) {
    const st = S.barriers.get(c.id);
    const state = st ? st.state : null;
    const color = state === 'OPEN' ? '#2bd99f'
      : (state === 'CLOSED' || state === 'FAILSAFE_CLOSED') ? '#ff4d5e'
      : state ? '#ffb627' : '#4b5568';
    const px = x(c.chainage);
    // boom pictogram: rotates with the reported position
    const pos = st ? st.position : 0;
    ctx.save();
    ctx.translate(px, yTrack - 20);
    ctx.strokeStyle = color; ctx.lineWidth = 2.4; ctx.lineCap = 'round';
    ctx.beginPath(); ctx.moveTo(0, 0); ctx.lineTo(0, 20); ctx.stroke();          // post
    ctx.rotate(-Math.PI / 2 + pos * Math.PI / 2);
    ctx.beginPath(); ctx.moveTo(0, 0); ctx.lineTo(17, 0); ctx.stroke();           // boom
    ctx.restore();
    ctx.fillStyle = state === 'FAILSAFE_CLOSED' ? '#ff4d5e' : '#5d6b82';
    ctx.fillText(c.id.replace('LC-', ''), px, H - 10);
    if (state === 'FAILSAFE_CLOSED') { ctx.fillStyle = '#ff4d5e'; ctx.fillText('!', px, yTrack + 26); }
  }

  // own train
  const tx = x(Math.max(0, Math.min(S.track.length, S.chainage)));
  const lenPx = Math.max(6, (S.trainSpec.lengthM / S.track.length) * usable);
  ctx.fillStyle = '#ffb627';
  const tailX = tx - S.direction * lenPx;
  ctx.fillRect(Math.min(tx, tailX), yTrack - 5, Math.abs(lenPx), 10);
  ctx.beginPath();
  ctx.moveTo(tx + S.direction * 9, yTrack);
  ctx.lineTo(tx, yTrack - 6); ctx.lineTo(tx, yTrack + 6); ctx.closePath(); ctx.fill();
  ctx.fillStyle = '#ffb627'; ctx.font = '700 10px ui-monospace, monospace';
  ctx.fillText(S.trainId, tx, yTrack - 32);
}

/* ============================================================== log */

function logLine(cls, msg) {
  const el = $('log');
  const d = document.createElement('div');
  d.innerHTML = `<time>${new Date().toTimeString().slice(0, 8)}</time><span class="m ${cls}">${msg}</span>`;
  el.prepend(d);
  while (el.children.length > 120) el.lastChild.remove();
}

/* ============================================================ controls */

function wireControls() {
  for (const b of $('modeSeg').children) {
    b.onclick = () => {
      for (const s of $('modeSeg').children) s.classList.remove('on');
      b.classList.add('on');
      S.mode = b.dataset.mode;
      decideSource();
      logLine('in', 'source mode: ' + S.mode);
    };
  }
  $('btnRun').onclick = () => {
    S.running = !S.running;
    $('btnRun').textContent = S.running ? 'Pause run' : 'Start run';
    if (S.running && S.chainage === 0) S.chainage = Number($('startPos').value);
    logLine('in', S.running ? 'run started' : 'run paused');
  };
  $('btnDir').onclick = () => { S.direction *= -1; logLine('in', 'direction ' + (S.direction > 0 ? 'up-line' : 'down-line')); };
  $('btnHalt').onclick = () => { S.targetMps = 0; $('tgtSpeed').value = 0; $('tgtVal').textContent = '0'; logLine('wn', 'brake applied'); };
  $('tgtSpeed').oninput = (e) => { S.targetMps = Number(e.target.value) / 3.6; $('tgtVal').textContent = e.target.value; };
  $('startPos').oninput = (e) => { $('startVal').textContent = e.target.value; if (!S.running) S.chainage = Number(e.target.value); };
  $('chkStations').onchange = (e) => { S.stations = e.target.checked; };
  $('chkNoise').onchange = (e) => { S.noise = e.target.checked; };
  $('chkDirect').onchange = (e) => { S.enableDirect = e.target.checked; linkHousekeeping(); logLine('wn', 'Path A ' + (e.target.checked ? 'enabled' : 'DISABLED')); };
  $('chkCentral').onchange = (e) => {
    S.enableCentral = e.target.checked;
    logLine('wn', 'Path B ' + (e.target.checked ? 'enabled' : 'DISABLED'));
    if (e.target.checked) connectCentral(); else if (S.mqtt) { S.mqtt.end(); S.mqtt = null; }
  };
  $('btnConnect').onclick = () => { connectCentral(); linkHousekeeping(); };
  $('btnDisc').onclick = () => {
    if (S.mqtt) { S.mqtt.end(); S.mqtt = null; }
    for (const [, l] of S.direct) if (l.ws) try { l.ws.close(); } catch (_) {}
    S.direct.clear();
    logLine('wn', 'all links torn down');
  };
}

boot();
