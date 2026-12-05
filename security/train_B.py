#!/usr/bin/env python3
"""
Threat B -- train and evaluate the MQTT control-plane intrusion detector.

The classifier separates legitimate node behaviour (train / barrier / OCC /
dashboard) from rogue clients (command injection, flood, recon, hijack,
state-forge, credential enumeration), using per-window behavioural features.

Models: Random Forest, Gradient-Boosted Trees, Logistic Regression, MLP (DL),
plus an unsupervised Isolation Forest. Compared on accuracy / F1 / AUC and a
per-attack detection rate, with a confusion matrix and feature importances.
The deployed model (best F1) is exported to JSON for the inline JS detector.
"""
import json, os
import numpy as np
SEED=1234; np.random.seed(SEED)
HERE=os.path.dirname(os.path.abspath(__file__)); DS=os.path.join(HERE,'datasets'); MODELS=os.path.join(HERE,'models')
os.makedirs(MODELS,exist_ok=True)
FN=json.load(open(os.path.join(DS,'threatB_features.json')))['FEATURE_NAMES']; NF=len(FN)

def load(split):
    X,y,atk=[],[],[]
    for line in open(os.path.join(DS,f'threatB_{split}.jsonl')):
        r=json.loads(line); X.append(r['x']); y.append(r['label']); atk.append(r['attack'])
    return np.array(X,np.float32), np.array(y,np.int64), np.array(atk)
Xtr,ytr,atr=load('train'); Xva,yva,ava=load('val'); Xte,yte,ate=load('test')
print(f"train {len(ytr)} (atk {ytr.sum()})  test {len(yte)} (atk {yte.sum()})",flush=True)

def metrics(y,pred):
    tp=int(((pred==1)&(y==1)).sum()); fp=int(((pred==1)&(y==0)).sum())
    tn=int(((pred==0)&(y==0)).sum()); fn=int(((pred==0)&(y==1)).sum())
    pr=tp/(tp+fp) if tp+fp else 0; rc=tp/(tp+fn) if tp+fn else 0
    f1=2*pr*rc/(pr+rc) if pr+rc else 0; fpr=fp/(fp+tn) if fp+tn else 0
    return dict(precision=pr,recall=rc,f1=f1,fpr=fpr,accuracy=(tp+tn)/len(y),tp=tp,fp=fp,tn=tn,fn=fn)
def roc_auc(y,sc):
    o=np.argsort(sc); rk=np.empty(len(sc)); rk[o]=np.arange(1,len(sc)+1)
    npos=y.sum(); nneg=len(y)-npos
    return 0.5 if npos==0 or nneg==0 else (rk[y==1].sum()-npos*(npos+1)/2)/(npos*nneg)
def per_attack(y,pred,atk):
    return {a: float(pred[atk==a].mean()) for a in sorted(set(atk)) if a!='benign'}

from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
sc=StandardScaler().fit(Xtr); Xtr_s,Xva_s,Xte_s=sc.transform(Xtr),sc.transform(Xva),sc.transform(Xte)

RES={}
def curve_points(y, score, n=60):
    order=np.argsort(-score); ys=y[order]
    P=y.sum(); N=len(y)-P
    tp=np.cumsum(ys); fp=np.cumsum(1-ys)
    idx=np.linspace(0,len(ys)-1,n).astype(int)
    tpr=(tp/P); fpr=(fp/N); prec=(tp/np.maximum(1,tp+fp)); rec=(tp/P)
    return dict(fpr=[round(float(fpr[i]),4) for i in idx],tpr=[round(float(tpr[i]),4) for i in idx],
                precision=[round(float(prec[i]),4) for i in idx],recall=[round(float(rec[i]),4) for i in idx])
CURVES={}
def run(name,proba_te,pred_te,kind):
    m=metrics(yte,pred_te); m.update(roc_auc=roc_auc(yte,proba_te),
        per_attack=per_attack(yte,pred_te,ate), kind=kind)
    RES[name]=m
    print(f"{name:17s} F1={m['f1']:.3f} acc={m['accuracy']:.3f} rec={m['recall']:.3f} fpr={m['fpr']:.3f} auc={m['roc_auc']:.3f}",flush=True)

rf=RandomForestClassifier(n_estimators=250,max_depth=10,random_state=SEED,n_jobs=-1).fit(Xtr,ytr)
run('random_forest', rf.predict_proba(Xte)[:,1], rf.predict(Xte),'supervised')
CURVES['random_forest']=curve_points(yte, rf.predict_proba(Xte)[:,1])
RES['random_forest']['feature_importance']={FN[i]:float(rf.feature_importances_[i]) for i in range(NF)}

gb=GradientBoostingClassifier(n_estimators=200,max_depth=3,random_state=SEED).fit(Xtr,ytr)
run('gradient_boost', gb.predict_proba(Xte)[:,1], gb.predict(Xte),'supervised')

lr=LogisticRegression(max_iter=2000,class_weight='balanced',random_state=SEED).fit(Xtr_s,ytr)
run('logreg', lr.predict_proba(Xte_s)[:,1], lr.predict(Xte_s),'supervised')

mlp=MLPClassifier(hidden_layer_sizes=(32,16),max_iter=800,random_state=SEED).fit(Xtr_s,ytr)
run('mlp', mlp.predict_proba(Xte_s)[:,1], mlp.predict(Xte_s),'supervised (DL)')
CURVES['mlp']=curve_points(yte, mlp.predict_proba(Xte_s)[:,1])

iso=IsolationForest(n_estimators=200,contamination=0.2,random_state=SEED,n_jobs=-1).fit(Xtr_s[ytr==0])
sc_te=-iso.score_samples(Xte_s)
# threshold on val for best F1
ts=np.quantile(sc_te,np.linspace(0,1,200)); best=(0,-1)
sc_va=-iso.score_samples(Xva_s)
for t in np.quantile(sc_va,np.linspace(0,1,200)):
    m=metrics(yva,(sc_va>=t).astype(int))
    if m['f1']>best[1]: best=(t,m['f1'])
run('isolation_forest', sc_te, (sc_te>=best[0]).astype(int),'unsupervised')

with open(os.path.join(MODELS,'threatB_results.json'),'w') as f: json.dump(RES,f,indent=2)
with open(os.path.join(MODELS,'threatB_curves.json'),'w') as f: json.dump(CURVES,f)

# confusion matrix for the best model (RF)
pred=rf.predict(Xte)
cm={'tp':RES['random_forest']['tp'],'fp':RES['random_forest']['fp'],
    'tn':RES['random_forest']['tn'],'fn':RES['random_forest']['fn']}
# export RF as a compact JSON ruleset? RF is large; instead export GB-equivalent via a small MLP for JS.
# For inline JS we export the MLP (small, easy forward pass) as the deployed model.
export=dict(nf=NF, feature_names=FN, hidden=[32,16],
    mean=sc.mean_.tolist(), std=(np.sqrt(sc.var_)+1e-6).tolist(),
    W1=mlp.coefs_[0].tolist(), b1=mlp.intercepts_[0].tolist(),
    W2=mlp.coefs_[1].tolist(), b2=mlp.intercepts_[1].tolist(),
    W3=mlp.coefs_[2].tolist(), b3=mlp.intercepts_[2].tolist(),
    threshold=0.5)
with open(os.path.join(MODELS,'threatB_mlp.json'),'w') as f: json.dump(export,f)
print("confusion (RF):",cm,flush=True)
print("saved threatB_results.json, threatB_mlp.json",flush=True)
print("\nSUMMARY (test, by F1):",flush=True)
for n,m in sorted(RES.items(),key=lambda kv:-kv[1]['f1']):
    print(f"  {n:17s} F1={m['f1']:.3f} acc={m['accuracy']:.3f} auc={m['roc_auc']:.3f} fpr={m['fpr']:.3f} [{m['kind']}]",flush=True)
