/* RailCop -- minimal static file server (no dependencies). */
'use strict';
const fs = require('fs');
const path = require('path');

const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json',
  '.woff2': 'font/woff2', '.map': 'application/json'
};

/**
 * @param {Array<{prefix: string, dir: string}>} mounts  longest prefix wins
 */
function createStaticHandler(mounts) {
  const ordered = [...mounts].sort((a, b) => b.prefix.length - a.prefix.length);
  return function serve(req, res, urlPath) {
    for (const m of ordered) {
      if (!urlPath.startsWith(m.prefix)) continue;
      let rel = urlPath.slice(m.prefix.length) || '/';
      if (rel.endsWith('/')) rel += 'index.html';
      // Path traversal guard: resolve, then confirm containment.
      const abs = path.resolve(m.dir, '.' + path.posix.normalize('/' + rel));
      if (!abs.startsWith(path.resolve(m.dir))) { res.writeHead(403); return res.end('forbidden'), true; }
      if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
      const ext = path.extname(abs).toLowerCase();
      const body = fs.readFileSync(abs);
      res.writeHead(200, {
        'content-type': MIME[ext] || 'application/octet-stream',
        'content-length': body.length,
        'cache-control': 'no-cache'
      });
      res.end(body);
      return true;
    }
    return false;
  };
}
module.exports = { createStaticHandler, MIME };
