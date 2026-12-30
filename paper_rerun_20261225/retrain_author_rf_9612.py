"""Retrain the author-log random forest (96.12 % on the author's 2,141-row test set) from public data.

Inputs: the six public QUT-DV25 trace CSVs in data/processed, author_rf_9612_split.csv (which rows are
training / test), src/preprocessing.py (the 36-column encoder) and experiments/reference/training_config.json
(which columns are numeric). Training rows: the 11,532 author development rows (train + validation of the
70/15/15 split minus 597 rows whose package group also appears in the test set). Test rows: the 2,141 test rows.
Usage: python paper_rerun_20261225/retrain_author_rf_9612.py
"""
import sys, time
from pathlib import Path
import numpy as np, pandas as pd
H = Path(__file__).resolve().parent; ROOT = H.parent; sys.path.insert(0, str(ROOT))
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, roc_auc_score, confusion_matrix
from src.preprocessing import SparsePreprocessor

# 36 columns: (trace file, raw column, model column), in the order the frozen model was trained with
# (column order changes which features each random split can pick, so it must stay fixed).
COLS = {'Filetop': ['Read_Processes', 'Write_Processes', 'Read_Data_Transfer_Processes', 'Write_Data_Transfer_Processes', 'File_Access_Processes'],
        'Install': ['Total_Dependencies', 'Direct_Dependencies', 'Indirect_Dependencies'],
        'OpenSnoop': ['Root_DIR_Installation', 'Temporary_DIR_Installation', 'Home_DIR_Installation', 'User_Access', 'Sys_Access', 'Etc_DIR_Installation', 'Other_DIR_Installation'],
        'TCP': ['State_Transition', 'Local_IP_Address_Access', 'Remote_IP_Address_Access', 'Local_Port_Access', 'Remote_Port_Access'],
        'Pattern': [f'Pattern_{i}' for i in range(1, 11)],
        'SysCall': ['Unique_IO_Operations_List', 'Unique_File_Operations_List', 'Unique_Network_Operations_List', 'Unique_Time_Operations_List', 'Unique_Security_Operations_List', 'Unique_Process_Management_Operations_List']}
FILE = {'OpenSnoop': 'Opensnoop'}

t0 = time.time()
split = pd.read_csv(H / 'author_rf_9612_split.csv').sort_values('row_index').reset_index(drop=True)
names = split.Package_Name.astype(str)
parts, labels = [], None
for trace, cols in COLS.items():
    d = pd.read_csv(ROOT / 'data/processed' / f'QUT-DV25_{FILE.get(trace, trace)}_Traces.csv', dtype={'Package_Name': 'string'}, low_memory=False).set_index('Package_Name')
    d = d.loc[names]
    parts.append(d[cols].reset_index(drop=True).rename(columns={c: f'{trace}__{c}' for c in cols}))
    lv = d.Level.astype(int).to_numpy(); assert labels is None or np.array_equal(labels, lv), f'label conflict in {trace}'; labels = lv
x = pd.concat(parts, axis=1); F = list(x.columns); y = labels
assert len(F) == 36 and len(x) == 14270

# Training order matters for the bootstrap samples: train rows first, then validation rows, each in row_index order.
dv = split[split.eligibility.eq('development')]
dev = np.r_[dv.index[dv.split.eq('train')].to_numpy(), dv.index[dv.split.eq('validation')].to_numpy()]
test = np.where(split.eligibility.eq('historical_test_excluded'))[0]
assert len(dev) == 11532 and len(test) == 2141

enc = SparsePreprocessor(F).fit(x.iloc[dev])
Xd, Xt = enc.transform(x.iloc[dev]), enc.transform(x.iloc[test]); yd, yt = y[dev], y[test]
print(f'encoded features: {Xd.shape[1]:,}  train rows: {len(dev):,}  test rows: {len(test):,}')

def run(name, **kw):
    m = RandomForestClassifier(random_state=42, n_jobs=2, **kw).fit(Xd, yd)
    s = m.predict_proba(Xt)[:, 1]; p = (s >= .5).astype(int)
    tn, fp, fn, tp = confusion_matrix(yt, p, labels=[0, 1]).ravel()
    print(f"{name}: accuracy {accuracy_score(yt, p)*100:.2f}%  AUC {roc_auc_score(yt, s):.4f}  TN {tn} FP {fp} FN {fn} TP {tp}")
    return s

s1 = run('RF depth 16, 5% features', n_estimators=100, max_depth=16, max_features=0.05)
run('RF depth 8, sqrt features', n_estimators=100, max_depth=8, max_features='sqrt')
print(f'done in {time.time() - t0:.1f} s')
