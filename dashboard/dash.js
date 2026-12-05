/*
 * RailCop Operations Control Centre -- live wall display.
 * Receives a full system snapshot from the OCC server over ws://host:8080/live
 * at 5 Hz and renders four views: corridor overview, per-crossing detail,
 * redundancy analytics, and the security event stream.
 */
'use strict';

const $ = (id) => document.getElementById(id);
let SNAP = null;
let ws = null;
let reconnectDelay = 500;

/* ------------------------------------------------------------- transport */

function connect() {
  ws = new WebSocket(`ws://${location.host}/live`);
  ws.onopen = () => { setPill('pLink', 'live · ws', 'ok'); reconnectDelay = 500; };
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.kind === 'snapshot') { SNAP = m; render(); }
    else if (m.kind === 'security') { /* snapshot carries the ring buffer */ }
  };
  ws.onclose = () => {
    setPill('pLink', 'disconnected', 'bad');
    setTimeout(connect, reconnectDelay);
    reconnectDelay = Math.min(reconnectDelay * 1.7, 8000);
  };
  ws.onerror = () => {};
}

function setPill(id, text, cls) { const e = $(id); e.textContent = text; e.className = 'pill ' + (cls || ''); }

/* ------------------------------------------------------------------ tabs */

for (const b of $('tabs').children) {
  b.onclick = () => {
    for (const s of $('tabs').children) s.classList.remove('on');
    b.classList.add('on');
    for (const v of document.querySelectorAll('.view')) v.classList.remove('on');
    $('view-' + b.dataset.view).classList.add('on');
    render();
  };
}
setInterval(() => { $('clock').textContent = new Date().toTimeString().slice(0, 8); }, 500);

/* ================================================================ render */

function render() {
  if (!SNAP) return;
  setPill('pProfile', 'profile ' + SNAP.profile, SNAP.profile === 'hardened' ? 'ok' : 'warn');
  setPill('pDetector', SNAP.detector ? 'detector: ' + SNAP.detector : 'no detector', SNAP.detector ? 'ok' : '');
  const active = document.querySelector('.view.on').id;
  renderKpis();
  if (active === 'view-overview') { drawGeo(); drawStrip(); renderTrainTable(); }
  if (active === 'view-crossings') renderCrossings();
  if (active === 'view-redundancy') { renderRedundancy(); drawRaceChart(); renderHealthTable(); }
  if (active === 'view-security') { renderSecurity(); drawRejChart(); }
}

const fmtM = (m) => (Math.abs(m) >= 1000 ? (m / 1000).toFixed(2) + ' km' : Math.round(m) + ' m');
const kmh = (mps) => (mps * 3.6).toFixed(1);
const sum = (o) => Object.values(o || {}).reduce((a, b) => a + b, 0);

function nextCrossingFor(t) {
  let best = null;
  for (const c of SNAP.crossings) {
    const ahead = (c.chainage - t.chainage) * t.direction;
    if (ahead < -50) continue;
    if (!best || ahead < best.ahead) best = { c, ahead };
  }
  return best;
}

/* ----------------------------------------------------------------- KPIs */

function renderKpis() {
  const closedStates = ['CLOSED', 'CLOSING', 'FAILSAFE_CLOSED'];
  const closed = SNAP.crossings.filter((c) => c.live && closedStates.includes(c.live.state)).length;
  $('kTrains').textContent = SNAP.trains.length;
  $('kTrainsSub').textContent = SNAP.trains.filter((t) => t.stale).length + ' stale';
  $('kClosed').textContent = closed;
  $('kClosedSub').textContent = 'of ' + SNAP.crossings.length;
  $('kTel').textContent = SNAP.server.telemetryIn.toLocaleString();
  $('kCmd').textContent = SNAP.server.commandsOut.toLocaleString();
  $('kCmdSub').textContent = SNAP.server.commandLatencyMs
    ? `p50 ${SNAP.server.commandLatencyMs.p50} ms · p95 ${SNAP.server.commandLatencyMs.p95} ms` : '—';

  const serverRej = sum(SNAP.server.rejected);
  const barrierRej = SNAP.crossings.reduce((a, c) => a + (c.live ? sum(c.live.rejected) : 0), 0);
  const total = serverRej + barrierRej;
  $('kRej').textContent = total.toLocaleString();
  $('kRejSub').textContent = `${serverRej} at OCC · ${barrierRej} trackside`;
  $('kRejCard').classList.toggle('hot', total > 0);

  $('kBroker').textContent = SNAP.broker ? SNAP.broker.clients : '—';
  $('kBrokerSub').textContent = SNAP.broker
    ? `${SNAP.broker.subscriptions} subs · ${(SNAP.broker.messagesSent / 1000).toFixed(1)}k out` : 'offline';
}

/* ------------------------------------------------------------- geo map */

function drawGeo() {
  const cv = $('geo'), ctx = cv.getContext('2d');
  const W = cv.width, H = cv.height;
  ctx.clearRect(0, 0, W, H);
  const wp = SNAP.corridor.waypoints;
  const lats = wp.map((p) => p[0]), lons = wp.map((p) => p[1]);
  const pad = 46;
  const minLat = Math.min(...lats), maxLat = Math.max(...lats);
  const minLon = Math.min(...lons), maxLon = Math.max(...lons);
  const latMid = (minLat + maxLat) / 2;
  // Equirectangular with a cos(lat) correction, then fit to the canvas.
  const kx = Math.cos(latMid * Math.PI / 180);
  const spanX = (maxLon - minLon) * kx, spanY = (maxLat - minLat);
  const scale = Math.min((W - pad * 2) / (spanX || 1e-9), (H - pad * 2) / (spanY || 1e-9));
  const ox = (W - spanX * scale) / 2, oy = (H - spanY * scale) / 2;
  const X = (lon) => ox + (lon - minLon) * kx * scale;
  const Y = (lat) => H - oy - (lat - minLat) * scale;

  // graticule
  ctx.strokeStyle = '#111823'; ctx.lineWidth = 1;
  for (let i = 0; i <= 10; i++) {
    const x = pad + (W - pad * 2) * i / 10, y = pad + (H - pad * 2) * i / 10;
    ctx.beginPath(); ctx.moveTo(x, pad); ctx.lineTo(x, H - pad); ctx.stroke();
    ctx.beginPath(); ctx.moveTo(pad, y); ctx.lineTo(W - pad, y); ctx.stroke();
  }

  // corridor: ballast then rail
  ctx.lineJoin = 'round'; ctx.lineCap = 'round';
  ctx.strokeStyle = '#1e2635'; ctx.lineWidth = 11;
  ctx.beginPath(); wp.forEach((p, i) => i ? ctx.lineTo(X(p[1]), Y(p[0])) : ctx.moveTo(X(p[1]), Y(p[0]))); ctx.stroke();
  ctx.strokeStyle = '#38445a'; ctx.lineWidth = 3;
  ctx.beginPath(); wp.forEach((p, i) => i ? ctx.lineTo(X(p[1]), Y(p[0])) : ctx.moveTo(X(p[1]), Y(p[0]))); ctx.stroke();

  // crossings
  ctx.font = '600 10px ui-monospace, monospace';
  for (const c of SNAP.crossings) {
    const x = X(c.lon), y = Y(c.lat);
    const st = c.live ? c.live.state : null;
    const col = st === 'OPEN' ? '#2bd99f'
      : (st === 'CLOSED' || st === 'FAILSAFE_CLOSED') ? '#ff4d5e'
      : st ? '#ffb627' : '#4b5568';
    if (st && st !== 'OPEN') {
      ctx.fillStyle = st === 'FAILSAFE_CLOSED' ? 'rgba(255,77,94,.17)' : 'rgba(255,182,39,.12)';
      ctx.beginPath(); ctx.arc(x, y, 18, 0, 7); ctx.fill();
    }
    ctx.fillStyle = col;
    ctx.beginPath(); ctx.arc(x, y, 5.5, 0, 7); ctx.fill();
    ctx.strokeStyle = '#080b10'; ctx.lineWidth = 1.5; ctx.stroke();
    ctx.fillStyle = '#7b8aa3';
    ctx.textAlign = 'left';
    ctx.fillText(c.id + ' ' + c.name, x + 10, y + 3.5);
  }

  // trains
  for (const t of SNAP.trains) {
    const x = X(t.lon), y = Y(t.lat);
    const bad = t.quarantined || (t.verdict && t.verdict.action === 'reject');
    ctx.fillStyle = bad ? '#ff4d5e' : t.stale ? '#56637a' : '#ffb627';
    ctx.beginPath(); ctx.arc(x, y, 7, 0, 7); ctx.fill();
    ctx.strokeStyle = '#080b10'; ctx.lineWidth = 2; ctx.stroke();
    // heading flag
    const a = (t.headingDeg || 0) * Math.PI / 180;
    ctx.strokeStyle = ctx.fillStyle; ctx.lineWidth = 2;
    ctx.beginPath(); ctx.moveTo(x, y); ctx.lineTo(x + Math.sin(a) * 19, y - Math.cos(a) * 19); ctx.stroke();
    ctx.fillStyle = '#e6ecf7'; ctx.font = '700 11px ui-monospace, monospace'; ctx.textAlign = 'center';
    ctx.fillText(t.trainId, x, y - 14);
    ctx.fillStyle = '#8c9ab0'; ctx.font = '600 10px ui-monospace, monospace';
    ctx.fillText(kmh(t.speedMps) + ' km/h', x, y + 22);
  }

  // scale bar
  const metresPerPx = 111320 / scale;
  const barM = 2000, barPx = barM / metresPerPx;
  ctx.strokeStyle = '#56637a'; ctx.lineWidth = 2; ctx.textAlign = 'left';
  ctx.beginPath(); ctx.moveTo(pad, H - 18); ctx.lineTo(pad + barPx, H - 18); ctx.stroke();
  ctx.fillStyle = '#56637a'; ctx.font = '600 10px ui-monospace, monospace';
  ctx.fillText('2 km', pad + barPx + 7, H - 14);
  $('corridorMeta').textContent = `${(SNAP.corridor.lengthM / 1000).toFixed(1)} km · ${SNAP.crossings.length} level crossings · ${SNAP.trains.length} consists`;
}

/* ----------------------------------------------------------- strip view */

function drawStrip() {
  const cv = $('strip'), ctx = cv.getContext('2d');
  const W = cv.width, H = cv.height;
  ctx.clearRect(0, 0, W, H);
  const pad = 40, usable = W - pad * 2, L = SNAP.corridor.lengthM;
  const X = (ch) => pad + (ch / L) * usable;
  const y = H * 0.55;

  // approach zones
  for (const t of SNAP.trains) {
    for (const c of SNAP.crossings) {
      const ahead = (c.chainage - t.chainage) * t.direction;
      if (ahead > 0 && ahead < 3000) {
        const a = X(Math.min(t.chainage, c.chainage)), b = X(Math.max(t.chainage, c.chainage));
        ctx.fillStyle = 'rgba(255,182,39,0.10)';
        ctx.fillRect(a, y - 34, b - a, 68);
      }
    }
  }

  ctx.strokeStyle = '#2b3545'; ctx.lineWidth = 6; ctx.lineCap = 'round';
  ctx.beginPath(); ctx.moveTo(pad, y); ctx.lineTo(W - pad, y); ctx.stroke();
  ctx.strokeStyle = '#19202d'; ctx.lineWidth = 1.5;
  for (let s = 0; s <= L; s += 500) { ctx.beginPath(); ctx.moveTo(X(s), y - 6); ctx.lineTo(X(s), y + 6); ctx.stroke(); }
  ctx.fillStyle = '#394459'; ctx.font = '600 9px ui-monospace, monospace'; ctx.textAlign = 'center';
  for (let s = 0; s <= L; s += 2000) ctx.fillText((s / 1000) + 'k', X(s), H - 6);

  // crossings with animated booms
  for (const c of SNAP.crossings) {
    const st = c.live ? c.live.state : null;
    const pos = c.live ? c.live.position : 0;
    const col = st === 'OPEN' ? '#2bd99f'
      : (st === 'CLOSED' || st === 'FAILSAFE_CLOSED') ? '#ff4d5e'
      : st ? '#ffb627' : '#4b5568';
    const px = X(c.chainage);
    ctx.save();
    ctx.translate(px, y - 24);
    ctx.strokeStyle = col; ctx.lineWidth = 2.4; ctx.lineCap = 'round';
    ctx.beginPath(); ctx.moveTo(0, 0); ctx.lineTo(0, 24); ctx.stroke();
    ctx.rotate(-Math.PI / 2 + pos * Math.PI / 2);
    ctx.beginPath(); ctx.moveTo(0, 0); ctx.lineTo(20, 0); ctx.stroke();
    ctx.restore();
    ctx.fillStyle = st === 'FAILSAFE_CLOSED' ? '#ff4d5e' : '#56637a';
    ctx.font = '600 9px ui-monospace, monospace';
    ctx.fillText(c.id.replace('LC-', ''), px, y - 32);
  }

  // consists
  for (const t of SNAP.trains) {
    const nose = X(t.chainage);
    const lenPx = Math.max(5, (t.lengthM / L) * usable);
    const tail = nose - t.direction * lenPx;
    const bad = t.quarantined;
    ctx.fillStyle = bad ? '#ff4d5e' : t.stale ? '#56637a' : '#ffb627';
    ctx.fillRect(Math.min(nose, tail), y - 5, Math.abs(lenPx), 10);
    ctx.beginPath();
    ctx.moveTo(nose + t.direction * 8, y);
    ctx.lineTo(nose, y - 6); ctx.lineTo(nose, y + 6); ctx.closePath(); ctx.fill();
    ctx.fillStyle = '#e6ecf7'; ctx.font = '700 10px ui-monospace, monospace';
    ctx.fillText(t.trainId, nose, y + 24);
  }
}

/* -------------------------------------------------------- train table */

function renderTrainTable() {
  const tb = $('trainTable').querySelector('tbody');
  if (!SNAP.trains.length) { tb.innerHTML = '<tr><td colspan="11" class="d">no trains transmitting</td></tr>'; return; }
  tb.innerHTML = SNAP.trains.map((t) => {
    const nx = nextCrossingFor(t);
    const eta = nx && t.speedMps > 0.5 && nx.ahead > 0 ? (nx.ahead / t.speedMps) : null;
    const ageCls = t.stale ? 'r' : t.ageMs > 1200 ? 'a' : 'g';
    const trust = t.trust == null ? '—' : t.trust.toFixed(3);
    const trustCls = t.trust == null ? 'd' : t.quarantined ? 'r' : t.trust > 0.6 ? 'a' : 'g';
    return `<tr>
      <td class="b">${t.trainId}${t.quarantined ? ' ⛔' : ''}</td>
      <td class="d">${t.src}</td>
      <td>${fmtM(t.chainage)}</td>
      <td>${kmh(t.speedMps)} km/h</td>
      <td>${(t.accelMps2 ?? 0).toFixed(2)}</td>
      <td class="d">${t.direction > 0 ? 'up' : 'down'}</td>
      <td class="${(t.offsetM || 0) > 25 ? 'a' : 'd'}">${(t.offsetM || 0).toFixed(1)} m</td>
      <td class="${ageCls}">${t.ageMs} ms</td>
      <td>${nx ? nx.c.id + ' ' + nx.c.name : '—'}</td>
      <td class="${eta != null && eta < 32 ? 'a' : ''}">${nx && nx.ahead <= 0 ? 'on crossing' : eta == null ? '—' : eta.toFixed(1) + ' s'}</td>
      <td class="${trustCls}">${trust}</td>
    </tr>`;
  }).join('');
}

/* ---------------------------------------------------------- crossings */

function renderCrossings() {
  $('crossGrid').innerHTML = SNAP.crossings.map((c) => {
    const l = c.live;
    const st = l ? l.state : 'OFFLINE';
    const cls = st === 'FAILSAFE_CLOSED' ? 'failsafe'
      : st === 'CLOSED' ? 'closed'
      : (st === 'CLOSING' || st === 'OPENING') ? 'moving' : '';
    const ph = l && l.pathHealth ? l.pathHealth : { direct: 'never', central: 'never' };
    const arb = l && l.arbiter ? l.arbiter : null;
    const pos = l ? l.position : 0;
    const angle = -90 + pos * 90;        // -90 = raised, 0 = lowered across the road
    const boomColour = st === 'OPEN' ? '#2bd99f'
      : String(st).includes('CLOSED') ? '#ff4d5e'
      : st === 'OFFLINE' ? '#56637a' : '#ffb627';
    return `<div class="xcard ${cls}">
      <div class="xhead"><span class="xid">${c.id}</span><span class="xstate ${st}">${st}</span></div>
      <div class="xname">${c.name}</div>
      <div class="boomViz">
        <svg viewBox="0 0 150 86" width="100%" height="86" preserveAspectRatio="xMinYMid meet">
          <line x1="0" y1="80" x2="150" y2="80" stroke="#232d3d" stroke-width="2"/>
          <rect x="20" y="22" width="4" height="58" fill="#56637a"/>
          <g transform="translate(22,24) rotate(${angle})">
            <rect x="0" y="-2.5" width="68" height="5" rx="2.5" fill="${boomColour}"/>
            <rect x="12" y="-2.5" width="11" height="5" fill="#0a0e14" opacity=".55"/>
            <rect x="34" y="-2.5" width="11" height="5" fill="#0a0e14" opacity=".55"/>
            <rect x="56" y="-2.5" width="11" height="5" fill="#0a0e14" opacity=".55"/>
          </g>
          <circle cx="22" cy="17" r="3.4" fill="${st === 'OPEN' ? '#1d3b31' : '#ff4d5e'}"/>
        </svg>
      </div>
      <div class="pathChips">
        <div class="chipP ${ph.direct}">A · DIRECT ${ph.direct.toUpperCase()}</div>
        <div class="chipP ${ph.central}">B · CENTRAL ${ph.central.toUpperCase()}</div>
      </div>
      <div class="xrow"><span>chainage</span><b>${fmtM(c.chainage)}</b></div>
      <div class="xrow"><span>boom position</span><b>${(pos * 100).toFixed(0)} %</b></div>
      <div class="xrow"><span>reservations</span><b>${l && l.reservations.length ? l.reservations.join(', ') : 'none'}</b></div>
      <div class="xrow"><span>received A / B</span><b>${l ? l.rx.direct : 0} / ${l ? l.rx.central : 0}</b></div>
      <div class="xrow"><span>first-arrival A / B</span><b>${arb ? (arb.firstBy.direct || 0) : 0} / ${arb ? (arb.firstBy.central || 0) : 0}</b></div>
      <div class="xrow"><span>head start p50</span><b>${arb && arb.redundancyGainMs.p50 != null ? arb.redundancyGainMs.p50 + ' ms' : '—'}</b></div>
      <div class="xrow"><span>rejected</span><b>${l ? sum(l.rejected) : 0}</b></div>
      <div class="xrow"><span>fail-safe events</span><b class="${l && l.failsafeCount ? '' : ''}">${l ? l.failsafeCount : 0}</b></div>
    </div>`;
  }).join('');
}

/* --------------------------------------------------------- redundancy */

function aggArbiter() {
  let dec = 0, direct = 0, central = 0, corr = 0, dis = 0;
  const gains = [];
  for (const c of SNAP.crossings) {
    const a = c.live && c.live.arbiter; if (!a) continue;
    dec += a.decisions; direct += a.firstBy.direct || 0; central += a.firstBy.central || 0;
    corr += a.corroborated; dis += a.disagreements;
    if (a.redundancyGainMs.p50 != null) gains.push(a.redundancyGainMs.p50);
  }
  gains.sort((x, y) => x - y);
  return { dec, direct, central, corr, dis, medianGain: gains.length ? gains[Math.floor(gains.length / 2)] : null };
}

function renderRedundancy() {
  const a = aggArbiter();
  const tot = a.direct + a.central || 1;
  $('rDec').textContent = a.dec;
  $('rDirect').textContent = a.direct;
  $('rDirectPct').textContent = ((a.direct / tot) * 100).toFixed(1) + ' %';
  $('rCentral').textContent = a.central;
  $('rCentralPct').textContent = ((a.central / tot) * 100).toFixed(1) + ' %';
  $('rCorr').textContent = a.corr;
  $('rDis').textContent = a.dis;
  $('rDisCard').classList.toggle('hot', a.dis > 0);
  $('rGain').textContent = a.medianGain != null ? a.medianGain + ' ms' : '—';
}

function drawRaceChart() {
  const cv = $('raceChart'), ctx = cv.getContext('2d');
  const W = cv.width, H = cv.height;
  ctx.clearRect(0, 0, W, H);
  const pad = { l: 58, r: 20, t: 18, b: 42 };
  const rows = SNAP.crossings.map((c) => {
    const a = c.live && c.live.arbiter;
    return { id: c.id, direct: a ? (a.firstBy.direct || 0) : 0, central: a ? (a.firstBy.central || 0) : 0 };
  });
  const max = Math.max(1, ...rows.map((r) => r.direct + r.central));
  const bw = (W - pad.l - pad.r) / rows.length;
  const h = H - pad.t - pad.b;

  ctx.strokeStyle = '#1b2330'; ctx.lineWidth = 1;
  ctx.fillStyle = '#56637a'; ctx.font = '600 10px ui-monospace, monospace'; ctx.textAlign = 'right';
  for (let i = 0; i <= 4; i++) {
    const v = Math.round(max * i / 4), y = pad.t + h - (h * i / 4);
    ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(W - pad.r, y); ctx.stroke();
    ctx.fillText(String(v), pad.l - 8, y + 3.5);
  }
  rows.forEach((r, i) => {
    const x = pad.l + i * bw + bw * 0.18, w = bw * 0.64;
    const hd = (r.direct / max) * h, hc = (r.central / max) * h;
    ctx.fillStyle = '#4da8ff';
    ctx.fillRect(x, pad.t + h - hd, w, hd);
    ctx.fillStyle = '#b47bff';
    ctx.fillRect(x, pad.t + h - hd - hc, w, hc);
    ctx.fillStyle = '#56637a'; ctx.textAlign = 'center'; ctx.font = '600 10px ui-monospace, monospace';
    ctx.fillText(r.id.replace('LC-', ''), x + w / 2, H - 24);
  });
  // legend
  ctx.textAlign = 'left';
  ctx.fillStyle = '#4da8ff'; ctx.fillRect(pad.l, H - 14, 11, 9);
  ctx.fillStyle = '#8c9ab0'; ctx.fillText('direct path first', pad.l + 17, H - 6);
  ctx.fillStyle = '#b47bff'; ctx.fillRect(pad.l + 140, H - 14, 11, 9);
  ctx.fillStyle = '#8c9ab0'; ctx.fillText('central path first', pad.l + 157, H - 6);
}

function renderHealthTable() {
  const tb = $('healthTable').querySelector('tbody');
  tb.innerHTML = SNAP.crossings.map((c) => {
    const l = c.live;
    const ph = l && l.pathHealth ? l.pathHealth : { direct: 'never', central: 'never' };
    const cell = (v) => `<td class="${v === 'up' ? 'g' : v === 'degraded' ? 'a' : 'r'}">${v}</td>`;
    const a = l && l.arbiter;
    return `<tr>
      <td class="b">${c.id} ${c.name}</td>
      ${cell(ph.direct)}${cell(ph.central)}
      <td class="${l && l.state === 'OPEN' ? 'g' : l && String(l.state).includes('CLOSED') ? 'r' : 'a'}">${l ? l.state : 'OFFLINE'}</td>
      <td>${l && l.reservations.length ? l.reservations.join(',') : '—'}</td>
      <td>${l ? l.rx.direct : 0}</td>
      <td>${l ? l.rx.central : 0}</td>
      <td class="${l && l.failsafeCount ? 'r' : 'd'}">${l ? l.failsafeCount : 0}</td>
      <td>${a && a.redundancyGainMs.p50 != null ? a.redundancyGainMs.p50 + ' ms' : '—'}</td>
    </tr>`;
  }).join('');
}

/* ----------------------------------------------------------- security */

function renderSecurity() {
  $('sProfile').textContent = SNAP.profile;
  $('sProfileSub').textContent = SNAP.profile === 'hardened' ? 'auth + ACL + signatures' : 'no authentication';
  $('sDetector').textContent = SNAP.detector || 'none';
  const recent = SNAP.securityEvents.filter((e) => Date.now() - e.at < 600000);
  $('sEvents').textContent = recent.length;
  $('sEventsCard').classList.toggle('hot', recent.length > 0);
  $('sAuth').textContent = SNAP.broker ? SNAP.broker.authFailures : '—';
  $('sAcl').textContent = SNAP.broker ? SNAP.broker.aclDenials : '—';
  $('sRate').textContent = SNAP.broker ? SNAP.broker.rateLimited : '—';

  const feed = $('secFeed');
  if (!SNAP.securityEvents.length) { feed.innerHTML = '<div class="empty">no security events recorded</div>'; return; }
  feed.innerHTML = [...SNAP.securityEvents].reverse().map((e) => `<div class="ev">
    <time>${new Date(e.at).toTimeString().slice(0, 8)}</time>
    <span class="node">${e.node || '—'}</span>
    <span class="kind ${e.kind}">${e.kind}</span>
    <span class="detail">${escapeHtml(JSON.stringify(e.detail || {}))}</span>
  </div>`).join('');
  $('secMeta').textContent = SNAP.securityEvents.length + ' events buffered';
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}

function drawRejChart() {
  const cv = $('rejChart'), ctx = cv.getContext('2d');
  const W = cv.width, H = cv.height;
  ctx.clearRect(0, 0, W, H);
  const tally = {};
  const add = (o) => { for (const [k, v] of Object.entries(o || {})) tally[k] = (tally[k] || 0) + v; };
  add(SNAP.server.rejected);
  for (const c of SNAP.crossings) if (c.live) add(c.live.rejected);
  const rows = Object.entries(tally).sort((a, b) => b[1] - a[1]).slice(0, 10);
  if (!rows.length) {
    ctx.fillStyle = '#56637a'; ctx.font = '600 12px ui-monospace, monospace'; ctx.textAlign = 'center';
    ctx.fillText('no messages rejected', W / 2, H / 2);
    return;
  }
  const pad = { l: 230, r: 60, t: 14, b: 14 };
  const max = Math.max(...rows.map((r) => r[1]));
  const bh = (H - pad.t - pad.b) / rows.length;
  rows.forEach(([k, v], i) => {
    const y = pad.t + i * bh;
    const w = ((W - pad.l - pad.r) * v) / max;
    const colour = k.startsWith('detector') ? '#ff4d5e' : /sig|replay|sequence/.test(k) ? '#b47bff' : '#ffb627';
    ctx.fillStyle = colour;
    ctx.fillRect(pad.l, y + bh * 0.2, Math.max(2, w), bh * 0.6);
    ctx.fillStyle = '#8c9ab0'; ctx.font = '600 11px ui-monospace, monospace'; ctx.textAlign = 'right';
    ctx.fillText(k.length > 34 ? k.slice(0, 33) + '…' : k, pad.l - 10, y + bh * 0.62);
    ctx.fillStyle = '#e6ecf7'; ctx.textAlign = 'left';
    ctx.fillText(String(v), pad.l + Math.max(2, w) + 8, y + bh * 0.62);
  });
}

connect();
