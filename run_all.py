"""One-click verification for the DySec reproduction.

Run:  python run_all.py      (or double-click run_all.bat on Windows)

Step 1  Source 3 (our logs): recompute the real-world metrics from the saved scores (no data needed, a few seconds).
Step 2  Source 2 (author logs): retrain the author-log random forest from the public QUT-DV25 data (about 1 minute).
        Needs the six QUT-DV25 trace CSVs in data/processed. If they are missing, run_all.py downloads only these six
        tables (dataset version 3.0, by file id) from Harvard Dataverse (doi:10.7910/DVN/LBMXJY, about 28 MB); if that
        fails it prints manual steps and skips Step 2.
Each step's output is compared with the numbers in the technical report and marked PASS or FAIL.
"""
import subprocess, sys, re, hashlib, urllib.request
from pathlib import Path
ROOT = Path(__file__).resolve().parent
DATA = ['Filetop', 'Install', 'Opensnoop', 'TCP', 'SysCall', 'Pattern']
DOI = 'doi:10.7910/DVN/LBMXJY'; DV = 'https://dataverse.harvard.edu'
SHA256 = {  # the exact files the reported numbers were computed from
    'Filetop': '331d61b646e911ab77181d214a22dbee87edb134ac4c75ad2b22aebba5bb4554',
    'Install': '5b7cb190da57cbcec33925f4e97cd2c273b63a89bd38826ca4ef95895a47c7b7',
    'Opensnoop': '68788654f211b8236088f920e84746e3218fcac99128eaa04cb8d25ccb3ee815',
    'TCP': '8187f5741999ee3eec7f9881a07cf1c90cd3328af6a8e8882dae33c5f5a8cd0e',
    'SysCall': '2a93666f5b5a59c538470d3e45dc9503dadf1999c7a9991412dd19479f74c186',
    'Pattern': '9026eee9667a74fbd022ab984275e03627644e9c14105983b95806eaa03aa1b4'}
FILE_ID = {'Filetop': 11210361, 'Install': 11200780, 'Opensnoop': 11200781,  # Dataverse file ids, dataset version 3.0
           'TCP': 11200782, 'SysCall': 11200779, 'Pattern': 11200778}
MANUAL = ("Manual steps: open " + DV + "/dataset.xhtml?persistentId=" + DOI + "&version=3.0 (dataset version 3.0),\n"
          "  download the six trace tables Filetop, Install, Opensnoop, TCP, SystemCall and Pattern in original CSV format\n"
          "  (not the zip archives), save them in data/processed/ as\n"
          "  QUT-DV25_Filetop_Traces.csv, QUT-DV25_Install_Traces.csv, QUT-DV25_Opensnoop_Traces.csv,\n"
          "  QUT-DV25_TCP_Traces.csv, QUT-DV25_SysCall_Traces.csv, QUT-DV25_Pattern_Traces.csv\n"
          "  and run python run_all.py again.")

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()

def fetch_data():
    """Download only the six trace tables (dataset version 3.0, by file id, original format) and check their SHA-256."""
    out = ROOT / 'data/processed'; out.mkdir(parents=True, exist_ok=True)
    want = [n for n in DATA if not (out / f'QUT-DV25_{n}_Traces.csv').exists()]
    print(f'Downloading {len(want)} QUT-DV25 trace tables from Harvard Dataverse ({DOI}, version 3.0) ...', flush=True)
    for n in want:
        name = f'QUT-DV25_{n}_Traces.csv'; tmp = out / (name + '.part')
        try:
            req = urllib.request.Request(f'{DV}/api/access/datafile/{FILE_ID[n]}?format=original', headers={'User-Agent': 'dysec-run-all'})
            with urllib.request.urlopen(req, timeout=300) as r, open(tmp, 'wb') as w:
                for b in iter(lambda: r.read(1 << 20), b''): w.write(b)
            with open(tmp, encoding='utf-8', errors='replace') as f:
                if 'Package_Name' not in f.readline():
                    raise RuntimeError('the server did not return the trace table')
        except Exception as e:
            tmp.unlink(missing_ok=True); print(f'Download failed ({name}): {e}'); return False
        if sha(tmp) != SHA256[n]:
            print(f'  note: {name} differs from the file used in the report (SHA-256); Step 2 still runs and checks the numbers')
        tmp.replace(out / name); print(f'  ok {name}', flush=True)
    return True

def need_packages():
    try:
        import numpy, pandas, sklearn, scipy  # noqa: F401
    except ImportError:
        print('Installing required packages (requirements.txt) ...')
        subprocess.check_call([sys.executable, '-m', 'pip', 'install', '-r', str(ROOT / 'requirements.txt')])

def run(title, args, expected):
    print('=' * 78); print(title); print('$ python ' + ' '.join(args)); print('-' * 78, flush=True)
    r = subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True, encoding='utf-8')
    print(r.stdout.rstrip())
    if r.returncode:
        print(r.stderr.rstrip()); return False
    ok = True
    for label, pattern in expected:
        hit = re.search(pattern, r.stdout) is not None; ok &= hit
        print(f"  [{'PASS' if hit else 'FAIL'}] {label}")
    return ok

need_packages()
results = {}
results['Step 1 source 3 metrics'] = run(
    'Step 1 - Source 3 (our logs): metrics recomputed from saved scores',
    ['video_20261229/eval/video_eval.py', 'eval'],
    [('test set RF 832/48/41/811, accuracy 94.86%', r'RF test\s+TN= 832 FP= 48 FN= 41 TP= 811 \| Acc=0\.9486'),
     ('test set GB 847/33/46/806, accuracy 95.44%', r'GB test\s+TN= 847 FP= 33 FN= 46 TP= 806 \| Acc=0\.9544'),
     ('real world RF 92.2%, P 0.982, R 0.860, F1 0.917, FPR 1.6%', r'RF real-world 500\s+TN= 246 FP=  4 FN= 35 TP= 215 \| Acc=0\.9220 P=0\.982 R=0\.860 F1=0\.917 FPR=0\.0160'),
     ('real world GB 90.8%, FPR 0.8%', r'GB real-world 500\s+TN= 248 FP=  2 FN= 44 TP= 206 \| Acc=0\.9080'),
     ('author RF on our 500 packages: FPR 24.0%', r'Author RF real-world 500\s+TN= 190 FP= 60 FN= 28 TP= 222 \| Acc=0\.8240.*FPR=0\.2400')])

missing = [f for f in DATA if not (ROOT / 'data/processed' / f'QUT-DV25_{f}_Traces.csv').exists()]
if missing:
    print('=' * 78); fetch_data()
    missing = [f for f in DATA if not (ROOT / 'data/processed' / f'QUT-DV25_{f}_Traces.csv').exists()]
bad = [f for f in DATA if f not in missing and sha(ROOT / 'data/processed' / f'QUT-DV25_{f}_Traces.csv') != SHA256[f]]
if bad:
    print('=' * 78); print('Warning: these data files differ from the ones used in the report (SHA-256):', ', '.join(bad))
if missing:
    print('=' * 78); print('Step 2 skipped: QUT-DV25 trace CSVs missing:', ', '.join(missing)); print(MANUAL)
    results['Step 2 author RF 96.12%'] = None
else:
    results['Step 2 author RF 96.12%'] = run(
        'Step 2 - Source 2 (author logs): retrain the author-log random forest (about 1 minute)',
        ['paper_rerun_20261225/retrain_author_rf_9612.py'],
        [('RF depth 16, 5% features: 96.12%, TN 1054 FP 18 FN 65 TP 1004', r'accuracy 96\.12%.*TN 1054 FP 18 FN 65 TP 1004'),
         ('RF depth 8, sqrt features: 86.03%', r'depth 8.*accuracy 86\.03%')])

print('=' * 78); print('Summary')
for k, v in results.items(): print(f"  {k}: {'PASS' if v else ('SKIPPED' if v is None else 'FAIL')}")
