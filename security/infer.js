/*
 * RailCop security -- pure-JS inference for the exported detectors.
 * ================================================================
 * Runs the models trained in PyTorch/scikit-learn with no Python at serve time
 * and no third-party packages: the forward passes are reimplemented from the
 * weights exported to JSON. This keeps the whole runtime dependency-free and
 * lets the detection layer run inline inside the barrier and OCC processes.
 *
 *   GRUInfer  -- GRU sequence classifier   (Threat A, falsified position)
 *   MLPInfer  -- 2-hidden-layer MLP         (Threat B, MQTT control-plane)
 */
'use strict';

const sigmoid = (x) => 1 / (1 + Math.exp(-x));
const tanh = Math.tanh;
const relu = (x) => (x > 0 ? x : 0);

/* --------------------------------------------------------------- GRU (A) */
/*
 * PyTorch GRU, single layer, batch_first. Concatenated gate order is [r,z,n].
 *   r = σ(W_ir x + b_ir + W_hr h + b_hr)
 *   z = σ(W_iz x + b_iz + W_hz h + b_hz)
 *   n = tanh(W_in x + b_in + r ⊙ (W_hn h + b_hn))
 *   h'= (1-z) ⊙ n + z ⊙ h
 */
class GRUInfer {
  constructor(model) {
    this.W = model.W;
    this.nf = model.nf;
    this.h = model.hidden;
    this.mean = model.mean; this.std = model.std;
    this.threshold = model.threshold;
    const w = model.weights;
    this.Wih = w['gru.weight_ih_l0'];      // [3h][nf]
    this.Whh = w['gru.weight_hh_l0'];      // [3h][h]
    this.bih = w['gru.bias_ih_l0'];        // [3h]
    this.bhh = w['gru.bias_hh_l0'];        // [3h]
    this.H0w = w['head.0.weight']; this.H0b = w['head.0.bias']; // [16][h],[16]
    this.H2w = w['head.2.weight']; this.H2b = w['head.2.bias']; // [1][16],[1]
  }

  _cell(x, h) {
    const H = this.h;
    // input part carries ONLY b_ih; hidden part carries W_hh.h with b_hh kept
    // separate, because for the new-gate b_hh is gated by the reset gate.
    const gi = new Array(3 * H);
    for (let k = 0; k < 3 * H; k++) {
      let s = this.bih[k];
      const wi = this.Wih[k];
      for (let j = 0; j < this.nf; j++) s += wi[j] * x[j];
      gi[k] = s;
    }
    const gh = new Array(3 * H);
    for (let k = 0; k < 3 * H; k++) {
      let s = 0; const wh = this.Whh[k];
      for (let j = 0; j < H; j++) s += wh[j] * h[j];
      gh[k] = s;
    }
    const hn = new Array(H);
    for (let i = 0; i < H; i++) {
      const r = sigmoid(gi[i]         + gh[i]         + this.bhh[i]);            // reset
      const z = sigmoid(gi[H + i]     + gh[H + i]     + this.bhh[H + i]);        // update
      const n = tanh(   gi[2*H + i] + r * (gh[2*H + i] + this.bhh[2*H + i]));    // new
      hn[i] = (1 - z) * n + z * h[i];
    }
    return hn;
  }

  /** @param {number[][]} window  W x nf feature matrix (un-normalised) */
  score(window) {
    const H = this.h;
    let h = new Array(H).fill(0);
    for (let t = 0; t < window.length; t++) {
      const x = new Array(this.nf);
      for (let j = 0; j < this.nf; j++) x[j] = (window[t][j] - this.mean[j]) / this.std[j];
      h = this._cell(x, h);
    }
    // head: Linear(h,16) -> ReLU -> Linear(16,1)
    const a = new Array(16);
    for (let i = 0; i < 16; i++) {
      let s = this.H0b[i]; const wi = this.H0w[i];
      for (let j = 0; j < H; j++) s += wi[j] * h[j];
      a[i] = relu(s);
    }
    let o = this.H2b[0];
    for (let j = 0; j < 16; j++) o += this.H2w[0][j] * a[j];
    return sigmoid(o);
  }
}

/* --------------------------------------------------------------- MLP (B) */
class MLPInfer {
  constructor(m) {
    this.mean = m.mean; this.std = m.std; this.threshold = m.threshold;
    this.W1 = m.W1; this.b1 = m.b1; this.W2 = m.W2; this.b2 = m.b2; this.W3 = m.W3; this.b3 = m.b3;
  }
  // scikit-learn MLPClassifier: weights are [in][out]; layers relu, output logistic.
  _layer(x, W, b, act) {
    const out = new Array(b.length);
    for (let o = 0; o < b.length; o++) {
      let s = b[o];
      for (let i = 0; i < x.length; i++) s += x[i] * W[i][o];
      out[o] = act ? relu(s) : s;
    }
    return out;
  }
  score(x) {
    const xn = x.map((v, j) => (v - this.mean[j]) / this.std[j]);
    const h1 = this._layer(xn, this.W1, this.b1, true);
    const h2 = this._layer(h1, this.W2, this.b2, true);
    const o = this._layer(h2, this.W3, this.b3, false);
    return sigmoid(o[0]);
  }
}

module.exports = { GRUInfer, MLPInfer };
