#!/usr/bin/env python3
"""Generate publication-quality evaluation figures for the RailCop security phase."""
import json, os
import numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle

HERE=os.path.dirname(os.path.abspath(__file__)); M=os.path.join(HERE,'models'); F=os.path.join(HERE,'figures')
os.makedirs(F,exist_ok=True)

# ---- theme ----
BG='#0b0e13'; PANEL='#141922'; INK='#e8edf6'; DIM='#8c9ab0'; FAINT='#56637a'
AMBER='#ffb627'; GREEN='#2bd99f'; RED='#ff4d5e'; BLUE='#4da8ff'; VIOLET='#b47bff'; GREY='#4b5568'
plt.rcParams.update({
    'figure.facecolor':BG,'axes.facecolor':PANEL,'savefig.facecolor':BG,
    'text.color':INK,'axes.labelcolor':INK,'xtick.color':DIM,'ytick.color':DIM,
    'axes.edgecolor':'#273040','grid.color':'#1e2634','font.size':11,
    'font.family':'DejaVu Sans','axes.titleweight':'bold','axes.titlesize':13})

rA=json.load(open(f'{M}/threatA_results.json'))
rB=json.load(open(f'{M}/threatB_results.json'))
cA=json.load(open(f'{M}/threatA_curves.json'))
cB=json.load(open(f'{M}/threatB_curves.json'))

def save(fig,name):
    fig.tight_layout(); fig.savefig(os.path.join(F,name),dpi=150,bbox_inches='tight'); plt.close(fig); print('wrote',name)

# ============================================= FIG A1: model comparison
def model_comparison(res, order, title, fname, dlset, sub=None, subtitle=None):
    labels=['F1','ROC-AUC','Recall','Precision','1 - FPR']
    keys=['f1','roc_auc','recall','precision','fpr']
    fig,ax=plt.subplots(figsize=(11,5.2))
    x=np.arange(len(order)); w=0.16
    cols=[AMBER,BLUE,GREEN,VIOLET,'#e8edf6']
    def getv(m,k):
        src=res[m].get(sub,res[m]) if sub else res[m]
        if k not in src: src=res[m]
        return src[k]
    for i,(lab,k) in enumerate(zip(labels,keys)):
        vals=[(1-getv(m,k)) if k=='fpr' else getv(m,k) for m in order]
        ax.bar(x+(i-2)*w, vals, w, label=lab, color=cols[i], edgecolor=BG, linewidth=0.5)
    ax.set_xticks(x)
    names=[m.replace('_',' ') for m in order]
    ax.set_xticklabels([n+('\n(DL)' if m in dlset else '') for n,m in zip(names,order)], fontsize=9)
    for i,m in enumerate(order):
        if m in dlset: ax.get_xticklabels()[i].set_color(AMBER)
    ax.set_ylim(0,1.02); ax.set_ylabel('score'); ax.set_title(title)
    if subtitle: ax.text(0.5,1.015,subtitle,transform=ax.transAxes,ha='center',va='bottom',fontsize=9,color=FAINT)
    ax.legend(ncol=5, loc='lower center', bbox_to_anchor=(0.5,-0.28), frameon=False, fontsize=10)
    ax.grid(axis='y',alpha=0.3); ax.set_axisbelow(True)
    save(fig,fname)

orderA=['gru_classifier','random_forest','mlp','logreg','gru_autoencoder','ocsvm','isolation_forest','rule_based']
model_comparison(rA, orderA, 'Threat A — falsified position: detector comparison', 'figA1_models.png', {'gru_classifier','gru_autoencoder','mlp'}, sub='targeted', subtitle='on the 5 targeted attack families (teleport, drift, slowdown, reverse, ghost); stationary-hold handled architecturally')
orderB=['random_forest','mlp','gradient_boost','logreg','isolation_forest']
model_comparison(rB, orderB, 'Threat B — rogue MQTT commands: detector comparison (test set)', 'figB1_models.png', {'mlp'})

# ============================================= FIG A2: per-attack recall heatmap
def per_attack_heat(res, models, attacks, title, fname, note=None):
    data=np.array([[res[m]['per_attack'].get(a,0) for a in attacks] for m in models])
    fig,ax=plt.subplots(figsize=(1.3*len(attacks)+2.5, 0.6*len(models)+2))
    im=ax.imshow(data, cmap='RdYlGn', vmin=0, vmax=1, aspect='auto')
    ax.set_xticks(range(len(attacks))); ax.set_xticklabels(attacks, rotation=20, ha='right')
    ax.set_yticks(range(len(models))); ax.set_yticklabels([m.replace('_',' ') for m in models])
    for i in range(len(models)):
        for j in range(len(attacks)):
            v=data[i,j]
            ax.text(j,i,f'{v:.2f}',ha='center',va='center',color='#101010' if v>0.45 else INK, fontsize=9, fontweight='bold')
    ax.set_title(title)
    cb=fig.colorbar(im,ax=ax,fraction=0.025); cb.set_label('recall',color=DIM); cb.ax.yaxis.set_tick_params(color=DIM)
    if note: ax.text(0,len(models)+0.1,note,color=FAINT,fontsize=8.5,transform=ax.transData)
    save(fig,fname)

per_attack_heat(rA, ['gru_classifier','random_forest','mlp','gru_autoencoder','ocsvm','isolation_forest','rule_based'],
    ['teleport','drift','slowdown','reverse','ghost','freeze'],
    'Threat A — per-attack recall  (freeze = stationary-hold, handled architecturally)', 'figA2_perattack.png')
per_attack_heat(rB, ['random_forest','mlp','gradient_boost','logreg','isolation_forest'],
    ['cmd-release','cmd-flood','recon','hijack','state-forge','enum'],
    'Threat B — per-attack detection recall', 'figB2_perattack.png')

# ============================================= FIG A3/B3: ROC + PR curves
def roc_pr(curves, order, title, fname, cmap):
    fig,(ax1,ax2)=plt.subplots(1,2,figsize=(12,5))
    for m,c in zip(order,cmap):
        cv=curves[m]
        ax1.plot(cv['fpr'],cv['tpr'],color=c,lw=2,label=f"{m.replace('_',' ')} ({_auc(cv['fpr'],cv['tpr']):.3f})")
        ax2.plot(cv['recall'],cv['precision'],color=c,lw=2,label=m.replace('_',' '))
    ax1.plot([0,1],[0,1],'--',color=FAINT,lw=1)
    ax1.set_xlabel('false positive rate'); ax1.set_ylabel('true positive rate'); ax1.set_title('ROC')
    ax2.set_xlabel('recall'); ax2.set_ylabel('precision'); ax2.set_title('Precision–Recall')
    for a in (ax1,ax2): a.grid(alpha=0.3); a.set_xlim(0,1); a.set_ylim(0,1.02); a.set_axisbelow(True)
    ax1.legend(frameon=False,fontsize=9,loc='lower right')
    fig.suptitle(title,color=INK,fontweight='bold',fontsize=13)
    save(fig,fname)

def _auc(x,y):
    x=np.array(x); y=np.array(y); o=np.argsort(x); return float(np.trapezoid(y[o],x[o]))

roc_pr(cA, ['gru_classifier','random_forest','gru_autoencoder','rule_based'], 'Threat A — detection curves (test set)', 'figA3_curves.png',
    [AMBER,BLUE,VIOLET,RED])
roc_pr(cB, ['random_forest','mlp'], 'Threat B — detection curves (test set)', 'figB3_curves.png', [BLUE,AMBER])

# ============================================= FIG A4: feature importance
fi=rA['random_forest']['feature_importance']
items=sorted(fi.items(),key=lambda kv:kv[1])
fig,ax=plt.subplots(figsize=(9,5))
names=[k for k,_ in items]; vals=[v for _,v in items]
cols=[GREEN if v==max(vals) else BLUE for v in vals]
ax.barh(names,vals,color=cols,edgecolor=BG)
ax.set_title('Threat A — physical-consistency feature importance (Random Forest)')
ax.set_xlabel('importance'); ax.grid(axis='x',alpha=0.3); ax.set_axisbelow(True)
save(fig,'figA4_importance.png')

# ============================================= FIG A5: detection latency
models=['gru_classifier','random_forest','mlp','ocsvm','isolation_forest','rule_based']
fig,ax=plt.subplots(figsize=(9,4.5))
med=[rA[m]['latency']['median_s'] or 0 for m in models]
p90=[rA[m]['latency']['p90_s'] or 0 for m in models]
x=np.arange(len(models))
ax.bar(x-0.2,med,0.4,label='median',color=AMBER,edgecolor=BG)
ax.bar(x+0.2,p90,0.4,label='p90',color=BLUE,edgecolor=BG)
ax.set_xticks(x); ax.set_xticklabels([m.replace('_','\n') for m in models],fontsize=9)
ax.set_ylabel('seconds from attack onset'); ax.set_title('Threat A — detection latency')
ax.legend(frameon=False); ax.grid(axis='y',alpha=0.3); ax.set_axisbelow(True)
save(fig,'figA5_latency.png')

# ============================================= FIG B4: confusion matrix
def confusion(res, title, fname):
    m=res['random_forest']; cm=np.array([[m['tn'],m['fp']],[m['fn'],m['tp']]])
    fig,ax=plt.subplots(figsize=(5,4.5))
    im=ax.imshow(cm,cmap='Blues')
    ax.set_xticks([0,1]); ax.set_xticklabels(['benign','attack'])
    ax.set_yticks([0,1]); ax.set_yticklabels(['benign','attack'])
    ax.set_xlabel('predicted'); ax.set_ylabel('actual'); ax.set_title(title)
    mx=cm.max()
    for i in range(2):
        for j in range(2):
            ax.text(j,i,f'{cm[i,j]}',ha='center',va='center',fontsize=16,fontweight='bold',
                    color=INK if cm[i,j]<mx*0.6 else '#06121f')
    save(fig,fname)
confusion(rB,'Threat B — confusion matrix (Random Forest)','figB4_confusion.png')

# ============================================= FIG: live defence matrix
configs=['off','ml','hardened']
labels={'off':'No defence\n(baseline)','ml':'ML detectors\n(no crypto)','hardened':'Hardened\n(crypto+ACL+ML)'}
scen=['scenarioB','scenarioA']
scenlabel=['B — rogue RELEASE\ninjection','A — GNSS clear-spoof\n(signed when hardened)']
live={}
for c in configs:
    try: live[c]=json.load(open(f'{M}/liveeval_{c}.json'))
    except: live[c]=None
fig,ax=plt.subplots(figsize=(9,4))
ax.set_xlim(0,3); ax.set_ylim(0,2.45); ax.axis('off')
ax.text(1.5,2.4,'Live end-to-end defence — physical outcome at the crossing',ha='center',va='top',fontsize=13,fontweight='bold',color=INK)
for ci,c in enumerate(configs):
    ax.text(ci+0.5,2.04,labels[c],ha='center',va='bottom',fontsize=10,color=INK,fontweight='bold')
    for si,sk in enumerate(scen):
        out = (live[c][sk]['outcome'] if live[c] else '—')
        good = out.startswith('DEFENDED')
        col = GREEN if good else RED
        ax.add_patch(Rectangle((ci+0.06,si+0.06),0.88,0.88,facecolor=col,alpha=0.17,edgecolor=col,lw=2))
        ax.text(ci+0.5,si+0.62,'DEFENDED' if good else 'COMPROMISED',ha='center',va='center',color=col,fontweight='bold',fontsize=11)
        short = out.split('(')[1].rstrip(')') if '(' in out else ''
        ax.text(ci+0.5,si+0.34,short,ha='center',va='center',color=DIM,fontsize=7.2,wrap=True)
for si,lab in enumerate(scenlabel):
    ax.text(-0.04,si+0.5,lab,ha='right',va='center',fontsize=9,color=AMBER,fontweight='bold')
save(fig,'fig_defence_matrix.png')

print('\nAll figures written to', F)
