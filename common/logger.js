/* RailCop -- tiny structured logger with per-node colour tags and JSONL sink. */
'use strict';
const fs = require('fs');
const path = require('path');

const C = {
  reset: '\x1b[0m', dim: '\x1b[2m', bold: '\x1b[1m',
  red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m',
  blue: '\x1b[34m', magenta: '\x1b[35m', cyan: '\x1b[36m', grey: '\x1b[90m'
};
const LEVEL_COLOR = { debug: C.grey, info: C.green, warn: C.yellow, error: C.red, sec: C.magenta };
const LEVEL_RANK = { debug: 10, info: 20, warn: 30, error: 40, sec: 35 };

function createLogger(tag, opts = {}) {
  const minRank = LEVEL_RANK[process.env.RAILCOP_LOG_LEVEL || opts.level || 'info'] || 20;
  const tagColor = opts.color || C.cyan;
  let sink = null;
  if (opts.file) {
    fs.mkdirSync(path.dirname(opts.file), { recursive: true });
    sink = fs.createWriteStream(opts.file, { flags: 'a' });
  }
  const emit = (level, msg, fields) => {
    const rec = { ts: new Date().toISOString(), level, tag, msg, ...(fields || {}) };
    if (sink) sink.write(JSON.stringify(rec) + '\n');
    if (LEVEL_RANK[level] < minRank) return;
    const t = rec.ts.slice(11, 23);
    const extra = fields && Object.keys(fields).length
      ? C.dim + ' ' + Object.entries(fields).map(([k, v]) =>
        `${k}=${typeof v === 'object' ? JSON.stringify(v) : v}`).join(' ') + C.reset
      : '';
    process.stdout.write(
      `${C.grey}${t}${C.reset} ${tagColor}${tag.padEnd(12)}${C.reset} ` +
      `${LEVEL_COLOR[level] || ''}${level.toUpperCase().padEnd(5)}${C.reset} ${msg}${extra}\n`);
  };
  return {
    debug: (m, f) => emit('debug', m, f),
    info: (m, f) => emit('info', m, f),
    warn: (m, f) => emit('warn', m, f),
    error: (m, f) => emit('error', m, f),
    sec: (m, f) => emit('sec', m, f),
    colors: C
  };
}
module.exports = { createLogger, C };
