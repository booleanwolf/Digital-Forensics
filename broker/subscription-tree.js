/*
 * RailCop broker -- topic subscription trie.
 * Levels are trie edges; '+' and '#' are stored as literal edges and expanded
 * during matching. This gives O(levels) lookup instead of scanning every
 * subscription on every PUBLISH.
 */
'use strict';

class Node {
  constructor() { this.children = new Map(); this.subs = new Map(); } // subs: clientId -> qos
}

class SubscriptionTree {
  constructor() { this.root = new Node(); this.count = 0; }

  subscribe(filter, clientId, qos) {
    let n = this.root;
    for (const lvl of filter.split('/')) {
      if (!n.children.has(lvl)) n.children.set(lvl, new Node());
      n = n.children.get(lvl);
    }
    if (!n.subs.has(clientId)) this.count++;
    n.subs.set(clientId, qos);
  }

  unsubscribe(filter, clientId) {
    const path = filter.split('/');
    const walk = (n, i) => {
      if (i === path.length) {
        if (n.subs.delete(clientId)) this.count--;
        return n.subs.size === 0 && n.children.size === 0;
      }
      const child = n.children.get(path[i]);
      if (!child) return false;
      if (walk(child, i + 1)) n.children.delete(path[i]);
      return n.subs.size === 0 && n.children.size === 0;
    };
    walk(this.root, 0);
  }

  /** Remove every subscription belonging to one client. */
  removeClient(clientId) {
    const walk = (n) => {
      if (n.subs.delete(clientId)) this.count--;
      for (const [k, c] of n.children) { if (walk(c)) n.children.delete(k); }
      return n.subs.size === 0 && n.children.size === 0;
    };
    walk(this.root);
  }

  /** All matching subscribers for a concrete topic name -> Map<clientId, maxQos>. */
  match(topic) {
    const levels = topic.split('/');
    const out = new Map();
    const collect = (node) => {
      for (const [cid, qos] of node.subs) {
        const prev = out.get(cid);
        if (prev === undefined || qos > prev) out.set(cid, qos);
      }
    };
    const walk = (node, i) => {
      if (i === levels.length) {
        collect(node);
        // 'sport/#' also matches the parent topic 'sport' per spec.
        const hash = node.children.get('#');
        if (hash) collect(hash);
        return;
      }
      const lvl = levels[i];
      const dollar = i === 0 && lvl.startsWith('$');     // wildcards skip $SYS
      const exact = node.children.get(lvl);
      if (exact) walk(exact, i + 1);
      if (!dollar) {
        const plus = node.children.get('+');
        if (plus) walk(plus, i + 1);
        const hash = node.children.get('#');
        if (hash) collect(hash);                          // '#' swallows the rest
      }
    };
    walk(this.root, 0);
    return out;
  }

  /** Every filter a client is subscribed to (for diagnostics). */
  filtersOf(clientId) {
    const out = [];
    const walk = (n, parts) => {
      if (n.subs.has(clientId)) out.push(parts.join('/'));
      for (const [k, c] of n.children) walk(c, parts.concat(k));
    };
    walk(this.root, []);
    return out;
  }
}

module.exports = { SubscriptionTree };
