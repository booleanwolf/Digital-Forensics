#!/usr/bin/env python3
"""
Threat A -- train and evaluate the falsified-position detector.

Models
------
DL (deployed):
  * GRU sequence classifier   (supervised)   -- window of W feature vectors -> P(attack)
  * GRU autoencoder           (unsupervised) -- trained on benign windows; high
                                                reconstruction error => anomaly
Literature baselines:
  * Rule-based physics thresholds  (unsupervised, no training)
  * Logistic Regression            (supervised, per-sample)
  * Random Forest                  (supervised, per-sample)
  * MLP                            (supervised, per-sample)
  * One-Class SVM                  (unsupervised, benign-only)
  * Isolation Forest               (unsupervised, benign-only)

Everything is evaluated at the PER-SAMPLE level on the held-out test split, so
sequence and per-sample models are compared on the same footing. We also report
per-attack-variant recall, benign false-positive rate, and detection latency
(seconds from attack onset to first alarm).
"""
import json, os, sys, time, math
import numpy as np

SEED = 1234
np.random.seed(SEED)
HERE = os.path.dirname(os.path.abspath(__file__))
DS = os.path.join(HERE, 'datasets')
MODELS = os.path.join(HERE, 'models')
FIGS = os.path.join(HERE, 'figures')
os.makedirs(MODELS, exist_ok=True); os.makedirs(FIGS, exist_ok=True)

W = 8  # sequence window (2 s at 4 Hz)
FEATURE_NAMES = ["speedResidual","gnssImuResidual","chainageGnssResidual","corridorOffset",
    "impliedAccel","jerk","dirConsistency","headingResidual","overSpeed","posJump",
    "reportedSpeedN","reportedAccelN"]
NF = len(FEATURE_NAMES)

# ----------------------------------------------------------------- load data
def load(split):
    runs = {}   # runId -> list of rows in order
    with open(os.path.join(DS, f'threatA_{split}_feat.jsonl')) as f:
        for line in f:
            r = json.loads(line)
            runs.setdefault(r['runId'], []).append(r)
    X, y, atk, fam, run_ids, onset_idx = [], [], [], [], [], []
    seqs = []  # per-sample GRU window
    for rid, rows in runs.items():
        rows.sort(key=lambda z: z['seq'])
        feats = [row['x'] for row in rows]
        for i, row in enumerate(rows):
            lo = max(0, i - W + 1)
            win = feats[lo:i+1]
            while len(win) < W:   # left-pad with the first available sample
                win = [win[0]] + win
            seqs.append(win)
            X.append(row['x']); y.append(row['label'])
            atk.append(row['attack']); fam.append(row['family']); run_ids.append(rid)
    return (np.array(X, dtype=np.float32), np.array(y, dtype=np.int64),
            np.array(seqs, dtype=np.float32), np.array(atk), np.array(fam), np.array(run_ids), runs)

Xtr, ytr, Str, atr, ftr, rtr, runs_tr = load('train')
Xva, yva, Sva, ava, fva, rva, runs_va = load('val')
Xte, yte, Ste, ate, fte, rte, runs_te = load('test')

# A stationary GNSS-hold ("freeze") is physically indistinguishable from a
# legitimate signal/station stop using one train's kinematics alone, so training
# on it only teaches the model the unsafe shortcut "stopped => attack" (which
# false-positives on real stops). We therefore EXCLUDE freeze from training and
# validation and let the model specialise on the kinematically-inconsistent
# attacks; freeze is kept in the TEST set to report per-train recall honestly,
# and is mitigated instead by the dual-path cross-check and the security
# hold-down (see barrier/barrier.js).
def drop_attack(X,y,S,a,f,r,name):
    m = a != name
    return X[m],y[m],S[m],a[m],f[m],r[m]
Xtr,ytr,Str,atr,ftr,rtr = drop_attack(Xtr,ytr,Str,atr,ftr,rtr,'freeze')
Xva,yva,Sva,ava,fva,rva = drop_attack(Xva,yva,Sva,ava,fva,rva,'freeze')
runs_tr = {k:v for k,v in runs_tr.items() if v[0]['attack']!='freeze'}
runs_va = {k:v for k,v in runs_va.items() if v[0]['attack']!='freeze'}
print(f"train {len(ytr)} (atk {ytr.sum()})  val {len(yva)}  test {len(yte)} (atk {yte.sum()})", flush=True)

# ----------------------------------------------------------------- metrics
def metrics(y, score, thr):
    pred = (score >= thr).astype(int)
    tp = int(((pred==1)&(y==1)).sum()); fp = int(((pred==1)&(y==0)).sum())
    tn = int(((pred==0)&(y==0)).sum()); fn = int(((pred==0)&(y==1)).sum())
    prec = tp/(tp+fp) if tp+fp else 0.0
    rec  = tp/(tp+fn) if tp+fn else 0.0
    f1 = 2*prec*rec/(prec+rec) if prec+rec else 0.0
    fpr = fp/(fp+tn) if fp+tn else 0.0
    acc = (tp+tn)/len(y)
    return dict(precision=prec, recall=rec, f1=f1, fpr=fpr, accuracy=acc, tp=tp, fp=fp, tn=tn, fn=fn)

def roc_auc(y, score):
    # rank-based AUC
    order = np.argsort(score)
    ranks = np.empty(len(score)); ranks[order] = np.arange(1, len(score)+1)
    npos = y.sum(); nneg = len(y)-npos
    if npos==0 or nneg==0: return 0.5
    return (ranks[y==1].sum() - npos*(npos+1)/2) / (npos*nneg)

def pr_auc(y, score):
    order = np.argsort(-score); ys = y[order]
    tp=0; fp=0; npos=y.sum(); prev_r=0.0; area=0.0
    for yi in ys:
        if yi==1: tp+=1
        else: fp+=1
        prec = tp/(tp+fp); rec = tp/npos if npos else 0
        area += prec*(rec-prev_r); prev_r=rec
    return area

def choose_threshold(y, score):
    # threshold maximising F1 on validation
    ts = np.unique(score)
    if len(ts) > 400: ts = np.quantile(score, np.linspace(0,1,400))
    best=(0.5,-1)
    for t in ts:
        m = metrics(y, score, t)
        if m['f1'] > best[1]: best=(float(t), m['f1'])
    return best[0]

def per_attack_recall(y, score, thr, atk):
    pred = (score>=thr).astype(int)
    out={}
    for a in sorted(set(atk)):
        if a=='benign': continue
        mask = atk==a
        out[a] = float(pred[mask].mean()) if mask.sum() else 0.0
    return out

def detection_latency(runs, scorer, thr, hz=4):
    """Seconds from attack onset (sample 0 of an attack run) to first alarm."""
    lats=[]; missed=0
    for rid, rows in runs.items():
        if rows[0]['label']==0: continue
        rows=sorted(rows,key=lambda z:z['seq'])
        feats=[row['x'] for row in rows]
        fired=None
        for i in range(len(rows)):
            lo=max(0,i-W+1); win=feats[lo:i+1]
            while len(win)<W: win=[win[0]]+win
            sc=scorer(np.array(win,dtype=np.float32)[None,...], np.array(rows[i]['x'],dtype=np.float32)[None,...])
            if float(sc[0])>=thr: fired=i; break
        if fired is None: missed+=1
        else: lats.append(fired/hz)
    return dict(median_s=float(np.median(lats)) if lats else None,
                mean_s=float(np.mean(lats)) if lats else None,
                p90_s=float(np.quantile(lats,0.9)) if lats else None,
                detected_runs=len(lats), missed_runs=missed)

RESULTS={}

def curve_points(y, score, n=60):
    # ROC and PR curve points, subsampled to n thresholds
    order=np.argsort(-score); ys=y[order]
    P=y.sum(); N=len(y)-P
    tp=np.cumsum(ys); fp=np.cumsum(1-ys)
    tpr=(tp/P).tolist(); fpr=(fp/N).tolist()
    prec=(tp/np.maximum(1,(tp+fp))).tolist(); rec=(tp/P).tolist()
    idx=np.linspace(0,len(ys)-1,n).astype(int)
    return dict(fpr=[round(fpr[i],4) for i in idx], tpr=[round(tpr[i],4) for i in idx],
                precision=[round(prec[i],4) for i in idx], recall=[round(rec[i],4) for i in idx])

CURVES={}

# ================================================================= RULE BASED
# Domain thresholds on the raw (normalised) features -- no learning. An alarm if
# any single physical invariant is grossly violated. This is the "engineer's
# first line" and the honest baseline the ML must beat.
def rule_score(Xwin, Xsample):
    x = Xsample
    # weighted max of violations; already normalised so ~1 == at threshold
    sr=x[:,0]; gi=x[:,1]; cg=x[:,2]; co=x[:,3]; ia=x[:,4]; jk=x[:,5]
    dirc=x[:,6]; hd=x[:,7]; ov=x[:,8]; pj=x[:,9]
    viol = np.maximum.reduce([
        sr/1.2, gi/1.2, cg/1.2, co/1.2, ia/1.5, jk/1.5, hd/1.2, ov/1.0, pj/2.0,
        (dirc<0).astype(np.float32)*2.0
    ])
    return viol
rule_thr = choose_threshold(yva, rule_score(None, Xva))
rule_sc_te = rule_score(None, Xte)
m = metrics(yte, rule_sc_te, rule_thr)
m.update(roc_auc=roc_auc(yte, rule_sc_te), pr_auc=pr_auc(yte, rule_sc_te),
         per_attack=per_attack_recall(yte, rule_sc_te, rule_thr, ate),
         latency=detection_latency(runs_te, lambda w,s: rule_score(w,s), rule_thr),
         threshold=rule_thr, kind='rule', trained_on='none')
RESULTS['rule_based']=m
CURVES['rule_based']=curve_points(yte, rule_sc_te)
print(f"rule-based        F1={m['f1']:.3f} rec={m['recall']:.3f} prec={m['precision']:.3f} fpr={m['fpr']:.3f} auc={m['roc_auc']:.3f}", flush=True)
np.save(os.path.join(MODELS,'_Xte.npy'), Xte)  # for reuse
print("checkpoint: rule-based done", flush=True)

# ================================================================= SKLEARN
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.neural_network import MLPClassifier
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler

scaler = StandardScaler().fit(Xtr)
Xtr_s, Xva_s, Xte_s = scaler.transform(Xtr), scaler.transform(Xva), scaler.transform(Xte)

def eval_persample(name, score_te, kind, trained_on, scorer_for_latency):
    thr = choose_threshold(yva, scorer_va)
    m = metrics(yte, score_te, thr)
    m.update(roc_auc=roc_auc(yte, score_te), pr_auc=pr_auc(yte, score_te),
             per_attack=per_attack_recall(yte, score_te, thr, ate),
             latency=detection_latency(runs_te, scorer_for_latency, thr),
             threshold=float(thr), kind=kind, trained_on=trained_on)
    RESULTS[name]=m
    print(f"{name:17s} F1={m['f1']:.3f} rec={m['recall']:.3f} prec={m['precision']:.3f} fpr={m['fpr']:.3f} auc={m['roc_auc']:.3f} prauc={m['pr_auc']:.3f}", flush=True)
    return m

# --- Logistic Regression (supervised) ---
lr = LogisticRegression(max_iter=2000, class_weight='balanced', random_state=SEED).fit(Xtr_s, ytr)
scorer_va = lr.predict_proba(Xva_s)[:,1]
eval_persample('logreg', lr.predict_proba(Xte_s)[:,1], 'supervised', 'benign+attack',
               lambda w,x: lr.predict_proba(scaler.transform(x))[:,1])

# --- Random Forest (supervised) ---
rf = RandomForestClassifier(n_estimators=200, max_depth=12, class_weight='balanced',
                            n_jobs=-1, random_state=SEED).fit(Xtr_s, ytr)
scorer_va = rf.predict_proba(Xva_s)[:,1]
mrf = eval_persample('random_forest', rf.predict_proba(Xte_s)[:,1], 'supervised', 'benign+attack',
               lambda w,x: rf.predict_proba(scaler.transform(x))[:,1])
# feature importances for the report
RESULTS['random_forest']['feature_importance'] = {FEATURE_NAMES[i]: float(rf.feature_importances_[i]) for i in range(NF)}
CURVES['random_forest']=curve_points(yte, rf.predict_proba(Xte_s)[:,1])

# --- MLP (supervised) ---
mlp = MLPClassifier(hidden_layer_sizes=(32,16), max_iter=600, random_state=SEED).fit(Xtr_s, ytr)
scorer_va = mlp.predict_proba(Xva_s)[:,1]
eval_persample('mlp', mlp.predict_proba(Xte_s)[:,1], 'supervised', 'benign+attack',
               lambda w,x: mlp.predict_proba(scaler.transform(x))[:,1])

# --- One-Class SVM (unsupervised, benign only) ---
Xben = Xtr_s[ytr==0]
sub = Xben[np.random.choice(len(Xben), min(4000,len(Xben)), replace=False)]
ocsvm = OneClassSVM(nu=0.1, gamma='scale').fit(sub)
scorer_va = -ocsvm.decision_function(Xva_s)   # higher = more anomalous
eval_persample('ocsvm', -ocsvm.decision_function(Xte_s), 'unsupervised', 'benign-only',
               lambda w,x: -ocsvm.decision_function(scaler.transform(x)))

# --- Isolation Forest (unsupervised, benign only) ---
iso = IsolationForest(n_estimators=200, contamination=0.1, random_state=SEED, n_jobs=-1).fit(Xben)
scorer_va = -iso.score_samples(Xva_s)
eval_persample('isolation_forest', -iso.score_samples(Xte_s), 'unsupervised', 'benign-only',
               lambda w,x: -iso.score_samples(scaler.transform(x)))

print("checkpoint: sklearn baselines done", flush=True)

# ================================================================= TORCH GRU
import torch, torch.nn as nn
torch.manual_seed(SEED)
dev = 'cpu'

# normalise sequences with the same scaler (per feature)
mu = torch.tensor(scaler.mean_, dtype=torch.float32)
sd = torch.tensor(np.sqrt(scaler.var_)+1e-6, dtype=torch.float32)
def norm(S): return (torch.tensor(S) - mu) / sd

Str_t, Sva_t, Ste_t = norm(Str), norm(Sva), norm(Ste)
ytr_t = torch.tensor(ytr, dtype=torch.float32)

class GRUClf(nn.Module):
    def __init__(self, nf=NF, h=24):
        super().__init__()
        self.gru = nn.GRU(nf, h, batch_first=True)
        self.head = nn.Sequential(nn.Linear(h,16), nn.ReLU(), nn.Linear(16,1))
    def forward(self, x):
        o,_ = self.gru(x)
        return self.head(o[:,-1,:]).squeeze(-1)

clf = GRUClf().to(dev)
opt = torch.optim.Adam(clf.parameters(), lr=3e-3, weight_decay=1e-5)
posw = torch.tensor([(ytr==0).sum()/(ytr==1).sum()], dtype=torch.float32)
lossf = nn.BCEWithLogitsLoss(pos_weight=posw)
idx = np.arange(len(ytr_t)); bs=256; best_f1=-1; best_state=None
for ep in range(14):
    clf.train(); np.random.shuffle(idx)
    for b in range(0,len(idx),bs):
        bi = idx[b:b+bs]
        xb = Str_t[bi].to(dev); yb = ytr_t[bi].to(dev)
        opt.zero_grad(); out = clf(xb); loss = lossf(out, yb); loss.backward(); opt.step()
    clf.eval()
    with torch.no_grad(): sv = torch.sigmoid(clf(Sva_t)).numpy()
    thr = choose_threshold(yva, sv); f1 = metrics(yva, sv, thr)['f1']
    if f1>best_f1: best_f1=f1; best_state={k:v.clone() for k,v in clf.state_dict().items()}
    print(f"  gru epoch {ep+1:2d} val_f1={f1:.3f}", flush=True)
clf.load_state_dict(best_state); clf.eval()
with torch.no_grad():
    scorer_va = torch.sigmoid(clf(Sva_t)).numpy()
    sc_te = torch.sigmoid(clf(Ste_t)).numpy()
def gru_scorer(win, x):
    with torch.no_grad():
        return torch.sigmoid(clf(norm(win))).numpy()
m = metrics(yte, sc_te, choose_threshold(yva, scorer_va))
thr=choose_threshold(yva, scorer_va)
m = metrics(yte, sc_te, thr)
m.update(roc_auc=roc_auc(yte,sc_te), pr_auc=pr_auc(yte,sc_te),
         per_attack=per_attack_recall(yte,sc_te,thr,ate),
         latency=detection_latency(runs_te, gru_scorer, thr),
         threshold=float(thr), kind='supervised (DL)', trained_on='benign+attack')
RESULTS['gru_classifier']=m
CURVES['gru_classifier']=curve_points(yte, sc_te)
print(f"{'gru_classifier':17s} F1={m['f1']:.3f} rec={m['recall']:.3f} prec={m['precision']:.3f} fpr={m['fpr']:.3f} auc={m['roc_auc']:.3f} prauc={m['pr_auc']:.3f}", flush=True)

# --- GRU autoencoder (unsupervised, benign windows only) ---
class GRUAE(nn.Module):
    def __init__(self, nf=NF, h=20):
        super().__init__()
        self.enc = nn.GRU(nf, h, batch_first=True)
        self.dec = nn.GRU(h, h, batch_first=True)
        self.out = nn.Linear(h, nf)
    def forward(self, x):
        _,hn = self.enc(x)
        z = hn[-1].unsqueeze(1).repeat(1, x.size(1), 1)
        d,_ = self.dec(z)
        return self.out(d)

Sben = Str_t[ytr==0]
ae = GRUAE().to(dev)
opt = torch.optim.Adam(ae.parameters(), lr=3e-3)
mse = nn.MSELoss()
bidx = np.arange(len(Sben))
for ep in range(14):
    ae.train(); np.random.shuffle(bidx)
    for b in range(0,len(bidx),bs):
        xb = Sben[bidx[b:b+bs]]
        opt.zero_grad(); rec = ae(xb); loss = mse(rec, xb); loss.backward(); opt.step()
    if (ep+1)%4==0: print(f"  ae epoch {ep+1:2d} train_mse={loss.item():.4f}", flush=True)
ae.eval()
def ae_err(S):
    with torch.no_grad():
        rec = ae(S); return ((rec-S)**2).mean(dim=(1,2)).numpy()
scorer_va = ae_err(Sva_t); sc_te = ae_err(Ste_t)
def ae_scorer(win,x):
    return ae_err(norm(win))
thr = choose_threshold(yva, scorer_va)
m = metrics(yte, sc_te, thr)
m.update(roc_auc=roc_auc(yte,sc_te), pr_auc=pr_auc(yte,sc_te),
         per_attack=per_attack_recall(yte,sc_te,thr,ate),
         latency=detection_latency(runs_te, ae_scorer, thr),
         threshold=float(thr), kind='unsupervised (DL)', trained_on='benign-only')
RESULTS['gru_autoencoder']=m
CURVES['gru_autoencoder']=curve_points(yte, sc_te)
print(f"{'gru_autoencoder':17s} F1={m['f1']:.3f} rec={m['recall']:.3f} prec={m['precision']:.3f} fpr={m['fpr']:.3f} auc={m['roc_auc']:.3f} prauc={m['pr_auc']:.3f}", flush=True)

# ----------------------------------------------------------- save everything
# ---- targeted-attack metrics: exclude the architecturally-handled freeze case,
# so the headline reflects the attacks the learned detector actually targets ----
def targeted_metrics(name, score_te, thr):
    keep = (ate != 'freeze')
    y = yte[keep]; sc = score_te[keep]
    m = metrics(y, sc, thr)
    return dict(f1=m['f1'], recall=m['recall'], precision=m['precision'], fpr=m['fpr'], roc_auc=roc_auc(y, sc))

# recompute each model's test score once more for the targeted view
_scores = {
  'rule_based': rule_sc_te,
  'logreg': lr.predict_proba(Xte_s)[:,1],
  'random_forest': rf.predict_proba(Xte_s)[:,1],
  'mlp': mlp.predict_proba(Xte_s)[:,1],
  'ocsvm': -ocsvm.decision_function(Xte_s),
  'isolation_forest': -iso.score_samples(Xte_s),
  'gru_classifier': torch.sigmoid(clf(Ste_t)).detach().numpy(),
  'gru_autoencoder': ae_err(Ste_t),
}
for name, scte in _scores.items():
    RESULTS[name]['targeted'] = targeted_metrics(name, scte, RESULTS[name]['threshold'])

with open(os.path.join(MODELS,'threatA_results.json'),'w') as f:
    json.dump(RESULTS, f, indent=2)
with open(os.path.join(MODELS,'threatA_curves.json'),'w') as f:
    json.dump(CURVES, f)

# export GRU classifier weights to JSON for the inline JS detector
sd_np = {k: v.cpu().numpy().tolist() for k,v in clf.state_dict().items()}
export = dict(W=W, nf=NF, hidden=24, feature_names=FEATURE_NAMES,
    mean=scaler.mean_.tolist(), std=(np.sqrt(scaler.var_)+1e-6).tolist(),
    threshold=RESULTS['gru_classifier']['threshold'], weights=sd_np)
with open(os.path.join(MODELS,'threatA_gru.json'),'w') as f:
    json.dump(export, f)
print("saved threatA_results.json and threatA_gru.json", flush=True)
print("\nSUMMARY (test, by F1):", flush=True)
for name,m in sorted(RESULTS.items(), key=lambda kv:-kv[1]['f1']):
    print(f"  {name:17s} F1={m['f1']:.3f} AUC={m['roc_auc']:.3f} rec={m['recall']:.3f} fpr={m['fpr']:.3f} lat={m['latency']['median_s']}s [{m['kind']}]", flush=True)
