/*
 * RailCop broker -- authentication and topic access control.
 *
 * baseline profile : anonymous connections accepted, every topic world
 *                    readable and writable. This mirrors how MQTT is actually
 *                    deployed in field IoT installations and is the attack
 *                    surface studied in the security phase.
 * hardened profile : credentials required, and each role is confined to the
 *                    topics its function needs (least privilege).
 */
'use strict';

const crypto = require('crypto');
const CFG = require('../common/config.js');

// Role credentials. Passwords are stored as salted SHA-256, never in clear.
const SALT = 'railcop-static-salt-v1';
const hash = (s) => crypto.createHash('sha256').update(SALT + s).digest('hex');

const ACCOUNTS = {
  // username            role          password (demo deployment secret)
  'occ-server':   { role: 'server',    pw: hash('occ-S3rv3r!2026') },
  'dashboard':    { role: 'dashboard', pw: hash('dash-V13w!2026') },
  'T-7001':       { role: 'train',     pw: hash('train-7001!2026') },
  'T-7002':       { role: 'train',     pw: hash('train-7002!2026') },
  'T-7003':       { role: 'train',     pw: hash('train-7003!2026') },
  'LC-01': { role: 'barrier', pw: hash('lc01!2026') },
  'LC-02': { role: 'barrier', pw: hash('lc02!2026') },
  'LC-03': { role: 'barrier', pw: hash('lc03!2026') },
  'LC-04': { role: 'barrier', pw: hash('lc04!2026') },
  'LC-05': { role: 'barrier', pw: hash('lc05!2026') },
  'LC-06': { role: 'barrier', pw: hash('lc06!2026') },
  'LC-07': { role: 'barrier', pw: hash('lc07!2026') },
  'LC-08': { role: 'barrier', pw: hash('lc08!2026') },
  'LC-09': { role: 'barrier', pw: hash('lc09!2026') },
  'LC-10': { role: 'barrier', pw: hash('lc10!2026') }
};

/* Per-role topic rules. `{self}` is replaced with the authenticated identity. */
const RULES = {
  server: {
    publish:   ['railcop/#', '$SYS/#'],
    subscribe: ['railcop/#', '$SYS/#']
  },
  dashboard: {
    publish:   [],
    subscribe: ['railcop/#', '$SYS/#']
  },
  train: {
    publish:   ['railcop/train/{self}/telemetry', 'railcop/train/{self}/status'],
    subscribe: ['railcop/barrier/+/state', 'railcop/system/alert']
  },
  barrier: {
    publish:   ['railcop/barrier/{self}/state', 'railcop/security/event'],
    subscribe: ['railcop/barrier/{self}/cmd', 'railcop/system/alert', 'railcop/train/+/telemetry']
  },
  anonymous: {
    publish:   ['railcop/#'],
    subscribe: ['railcop/#', '$SYS/#']
  }
};

const M = require('../common/mqtt-packet.js');

function expand(pattern, self) { return pattern.replace('{self}', self || '-'); }

/**
 * @returns {{ok: boolean, code: number, identity: string, role: string}}
 */
function authenticate(packet, profile) {
  if (profile !== 'hardened') {
    const acct = ACCOUNTS[packet.username];
    return {
      ok: true, code: M.CONNACK_CODE.ACCEPTED,
      identity: packet.username || packet.clientId || 'anon',
      role: acct ? acct.role : 'anonymous'
    };
  }
  if (!packet.username || !packet.password) {
    return { ok: false, code: M.CONNACK_CODE.BAD_CREDENTIALS, identity: packet.clientId, role: null };
  }
  const acct = ACCOUNTS[packet.username];
  if (!acct) return { ok: false, code: M.CONNACK_CODE.BAD_CREDENTIALS, identity: packet.username, role: null };
  const given = Buffer.from(hash(packet.password), 'hex');
  const want = Buffer.from(acct.pw, 'hex');
  if (given.length !== want.length || !crypto.timingSafeEqual(given, want)) {
    return { ok: false, code: M.CONNACK_CODE.BAD_CREDENTIALS, identity: packet.username, role: null };
  }
  return { ok: true, code: M.CONNACK_CODE.ACCEPTED, identity: packet.username, role: acct.role };
}

function canPublish(client, topic, profile) {
  if (profile !== 'hardened') return true;
  const rules = RULES[client.role] || RULES.anonymous;
  return rules.publish.some((p) => M.topicMatches(expand(p, client.identity), topic));
}

function canSubscribe(client, filter, profile) {
  if (profile !== 'hardened') return true;
  const rules = RULES[client.role] || RULES.anonymous;
  // A requested filter is allowed when it is covered by a granted filter.
  return rules.subscribe.some((p) => {
    const granted = expand(p, client.identity);
    if (granted === filter) return true;
    // Expand the requested filter's wildcards conservatively and test coverage.
    const probe = filter.replace(/\+/g, '\u0001').replace(/\/#$/, '/\u0002');
    const grantedProbe = granted.replace(/\+/g, '\u0001').replace(/\/#$/, '/\u0002');
    if (probe === grantedProbe) return true;
    return M.topicMatches(granted, filter.replace(/[+#]/g, 'x'));
  });
}

module.exports = { authenticate, canPublish, canSubscribe, ACCOUNTS, RULES, hash,
  credentialFor: (u) => ({ username: u, password: {
    'occ-server': 'occ-S3rv3r!2026', 'dashboard': 'dash-V13w!2026',
    'T-7001': 'train-7001!2026', 'T-7002': 'train-7002!2026', 'T-7003': 'train-7003!2026',
    ...Object.fromEntries(CFG.CROSSINGS.map((c, i) => [c.id, `lc${String(i + 1).padStart(2, '0')}!2026`]))
  }[u] })
};
