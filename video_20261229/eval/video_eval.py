"""Read-only evaluation for the video: uses saved results only (no training, no recording)."""
import sys, json, numpy as np, pandas as pd
from pathlib import Path
R = Path(__file__).resolve().parents[2]; A = R / 'recall_analysis_20261227'; D = R / 'dataset_20261225'

def metrics(y, pred):
    y = np.asarray(y); q = np.asarray(pred, bool)
    tp = int((q & (y == 1)).sum()); fp = int((q & (y == 0)).sum())
    fn = int((~q & (y == 1)).sum()); tn = int((~q & (y == 0)).sum())
    P = tp / (tp + fp) if tp + fp else 0.0; Rc = tp / (tp + fn) if tp + fn else 0.0
    F1 = 2 * P * Rc / (P + Rc) if P + Rc else 0.0
    return dict(TN=tn, FP=fp, FN=fn, TP=tp, Acc=(tn + tp) / len(y), Precision=P, Recall=Rc, F1=F1, FPR=fp / (fp + tn))

def show(name, m):
    print(f"{name:<38} TN={m['TN']:>4} FP={m['FP']:>3} FN={m['FN']:>3} TP={m['TP']:>4} | "
          f"Acc={m['Acc']:.4f} P={m['Precision']:.3f} R={m['Recall']:.3f} F1={m['F1']:.3f} FPR={m['FPR']:.4f}")

def eval_mode():
    J = json.load(open(A / 'final_v1_models.json')); E = json.load(open(A / 'final_v1_extra.json'))
    print('== Source 3 (our logs), operating point chosen on validation set ==')
    print('-- test set (1,732 rows), from saved evaluation results --')
    for n, k in (('RF', 'random_forest'), ('GB', 'gradient_boosting')):
        t = J[k]['val_recall95']['test']
        show(f'{n} test', dict(TN=t['TN'], FP=t['FP'], FN=t['FN'], TP=t['TP'], Acc=t['acc'], Precision=t['P'], Recall=t['R'], F1=t['F1'], FPR=t['FPR']))
    print('-- 500 unseen real-world packages, recomputed from saved scores --')
    for n, k in (('RF', 'random_forest'), ('GB', 'gradient_boosting')):
        s = pd.read_csv(A / f'rw_pred_final_v1_{k}.csv'); op = J[k]['val_recall95']['t']
        show(f'{n} real-world 500', metrics(s.label, s.score >= op))
    f = E['author_on_rw500']['frozen_RF']
    print("== Source 2 (author's frozen RF) on the same 500 packages ==")
    show('Author RF real-world 500', dict(TN=f['TN'], FP=f['FP'], FN=f['FN'], TP=f['TP'], Acc=f['acc'], Precision=f['P'], Recall=f['R'], F1=f['F1'], FPR=f['FPR']))

def dataset_mode():
    d = pd.read_csv(D / 'train_vm_12441.csv', usecols=['sample_id', 'label', 'network', 'install_status'])
    c2 = set(pd.read_csv(D / 'raw' / 'c2_hosts.tsv', sep='\t').sample_id)
    lab = {0: 'benign', 1: 'malicious'}
    print(f'recorded rows                 : {len(d):,}')
    off = d.network.eq('none'); print(f'offline (no network) rows     : {off.sum():,}')
    c2m = d.sample_id.isin(c2) & ~off; print(f'C2-attempt rows (fake net)    : {c2m.sum():,}  (C2 rows in all data: {d.sample_id.isin(c2).sum()})')
    print('final training data after removing offline, C2 and real-world overlaps: 11,658 rows (pipeline output)')
    J = json.load(open(A / 'final_v1_models.json'))['sizes']
    tot = sum(int(v) for p in J.values() for v in p.values()); print(f'  train/val/test sum = {tot:,}  ->', {p: {lab[int(k)]: v for k, v in J[p].items()} for p in J})
    k = d[~off & ~d.sample_id.isin(c2)]
    print('install status per class (before overlap removal):')
    print(k.groupby([k.label.map(lab), 'install_status']).size().unstack().to_string())

def c2_mode():
    c = pd.read_csv(D / 'raw' / 'c2_hosts.tsv', sep='\t')
    d = pd.read_csv(D / 'train_vm_12441.csv', usecols=['sample_id']); ids = set(d.sample_id)
    c = c[c.sample_id.isin(ids)]
    def cat(h):
        h = str(h).lower()
        for k, v in (('discord', 'Discord'), ('telegram', 'Telegram'), ('pipedream', 'pipedream'), ('ngrok', 'ngrok'), ('pastebin', 'pastebin')):
            if k in h: return v
        return 'other / custom domain'
    c['category'] = c.host.map(cat)
    print(f'malicious packages that tried external hosts: {c.sample_id.nunique()}')
    print(f'connection attempts logged by fake DNS     : {len(c)}')
    print('packages per destination category:')
    print(c.groupby('category').sample_id.nunique().sort_values(ascending=False).to_string())
    print('note: every lookup was answered by the fake DNS inside the host-only VM; no route to the real internet exists in this setup')

{'eval': eval_mode, 'dataset': dataset_mode, 'c2': c2_mode}[sys.argv[1]]()
