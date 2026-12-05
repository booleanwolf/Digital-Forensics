#!/usr/bin/env node
/*
 * Run the (single source of truth) feature extractor over the Threat A raw
 * telemetry datasets and emit per-sample feature vectors, preserving run
 * grouping and order so the trainer can build per-run sequence windows.
 *
 *   security/datasets/threatA_{split}.jsonl  ->  threatA_{split}_feat.jsonl
 */
'use strict';
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const F = require('./features.js');

const DIR = path.join(__dirname, 'datasets');

async function process_(split) {
  const inPath = path.join(DIR, `threatA_${split}.jsonl`);
  const outPath = path.join(DIR, `threatA_${split}_feat.jsonl`);
  const rl = readline.createInterface({ input: fs.createReadStream(inPath), crlfDelay: Infinity });
  const out = fs.createWriteStream(outPath);
  const states = new Map();          // runId -> {state}
  let rows = 0, pos = 0, neg = 0;
  for await (const line of rl) {
    if (!line.trim()) continue;
    const r = JSON.parse(line);
    let st = states.get(r.runId);
    if (!st) { st = new F.TrainFeatureState(); states.set(r.runId, st); }
    const { vector, raw } = st.feed(r);
    out.write(JSON.stringify({
      runId: r.runId, seq: r.seq, label: r.label, attack: r.attack, family: r.family,
      x: vector.map((v) => +v.toFixed(5))
    }) + '\n');
    rows++; r.label ? pos++ : neg++;
  }
  out.end();
  return { split, rows, pos, neg, runs: states.size };
}

(async () => {
  for (const split of ['train', 'val', 'test']) {
    const r = await process_(split);
    console.log(`${r.split.padEnd(6)} rows=${r.rows}  benign=${r.neg}  attack=${r.pos}  runs=${r.runs}`);
  }
  console.log('feature dim:', F.N_FEATURES, '->', F.FEATURE_NAMES.join(','));
})();
