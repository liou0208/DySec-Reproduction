#!/usr/bin/env python3
"""Turn one package's raw trace folder into the 36 model columns.

The rules were rebuilt from the author's public raw samples (QUT-DV25 raw data
sample ZIPs on Harvard Dataverse) and checked cell by cell against the published
training table. See VALIDATION.md for the per-column agreement.

Expected input folder (what record_one.sh writes, same file names as trace.sh):
  <dir>/filetop.txt      filetop-bpfcc 5 output
  <dir>/opensnoop.txt    opensnoop-bpfcc -d 10 output
  <dir>/tcpstates.txt    tcpstates-bpfcc output
  <dir>/install_log.txt  pip output
  <dir>/strace/strace_output.<pid> ...   strace -ff -tt files; the main pip PID is used

Usage:
  python3 extract_features.py --manifest manifest.csv --traces traces_root --out features.csv
manifest.csv needs: sample_id, package_name (exactly what trace.sh would have
passed to pip: the bare project name for PyPI packages, the archive file name such
as "name-1.0.tar.gz" for local samples), label (0/1); other columns are copied.
"""
import argparse
import ast
import collections
import csv
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

FILETOP_COLS = ["Filetop__Read_Processes", "Filetop__Write_Processes",
                "Filetop__Read_Data_Transfer_Processes", "Filetop__Write_Data_Transfer_Processes",
                "Filetop__File_Access_Processes"]
INSTALL_COLS = ["Install__Total_Dependencies", "Install__Direct_Dependencies", "Install__Indirect_Dependencies"]
OPENSNOOP_COLS = ["OpenSnoop__Root_DIR_Installation", "OpenSnoop__Temporary_DIR_Installation",
                  "OpenSnoop__Home_DIR_Installation", "OpenSnoop__User_Access", "OpenSnoop__Sys_Access",
                  "OpenSnoop__Etc_DIR_Installation", "OpenSnoop__Other_DIR_Installation"]
TCP_COLS = ["TCP__State_Transition", "TCP__Local_IP_Address_Access", "TCP__Remote_IP_Address_Access",
            "TCP__Local_Port_Access", "TCP__Remote_Port_Access"]
PATTERN_COLS = [f"Pattern__Pattern_{i}" for i in range(1, 11)]
SYSCALL_CATS = [("IO", "SysCall__Unique_IO_Operations_List"),
                ("File", "SysCall__Unique_File_Operations_List"),
                ("Network", "SysCall__Unique_Network_Operations_List"),
                ("Time", "SysCall__Unique_Time_Operations_List"),
                ("Security", "SysCall__Unique_Security_Operations_List"),
                ("Process_Management", "SysCall__Unique_Process_Management_Operations_List")]
# Column order of the frozen RF (30 shared columns, then 6 SysCall lists).
MODEL_COLUMNS = FILETOP_COLS + INSTALL_COLS + OPENSNOOP_COLS + TCP_COLS + PATTERN_COLS + [c for _, c in SYSCALL_CATS]


def read(path):
    if not path or not os.path.exists(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def _num(s):
    try:
        return float(s)
    except ValueError:
        return None


def filetop(text):
    """Top-5 COMM by summed READS, WRITES, R_Kb, W_Kb, and by row count.

    The author's table splits each row on whitespace and takes fixed columns, so
    a COMM with a space ("StreamT~ns #145") shifts the numbers by one; this is
    kept on purpose because the training values were built that way.
    """
    if text is None:
        return [""] * 5
    rows = [p for p in (l.split() for l in text.splitlines()) if len(p) >= 6 and p[0].isdigit()]
    out = []
    for i in (2, 3, 4, 5):
        c = collections.Counter()
        for p in rows:
            c[p[1]] += _num(p[i]) or 0
        out.append(", ".join(k for k, _ in sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))[:5]))
    c = collections.Counter(p[1] for p in rows)  # ties keep first appearance
    out.append(", ".join(k for k, _ in c.most_common(5)))
    return out


def _norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def install(text, package_name):
    if text is None:
        return [""] * 3
    direct, indirect, total = set(), set(), []
    me = _norm(package_name)
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"^Collecting (\S+)(?: \(from (.+)\))?", s)
        # "Direct" means the "(from ...)" text equals the exact argument given to
        # pip; every other "(from ...)" requirement is "indirect". For a local
        # archive the text is "name==1.0", so all of them land in "indirect",
        # exactly as in the training table.
        if m and m[2]:
            (direct if m[2] == package_name else indirect).add(m[1])
        m2 = re.match(r"^Successfully installed (.+)$", s)
        if m2:
            # trace.sh passes the package argument to pip; entries starting with that
            # argument are dropped. For a local archive ("name-1.0.tar.gz") nothing
            # matches, so the package itself stays, as in the training table.
            total = [x for x in m2[1].split() if not _norm(x).startswith(me + "-")]
    fmt = lambda xs: "".join(x + "; " for x in sorted(xs)).rstrip(" ") if xs else ""
    return [fmt(total), fmt(direct), fmt(indirect)]


def opensnoop(text):
    c = collections.Counter()
    if text is not None:
        for line in text.splitlines():
            p = line.split()
            if len(p) < 5 or p[0] == "PID" or p[1] == "COMM":
                continue
            path = p[4]
            if path.startswith("/root"):
                c["root"] += 1
            elif path.startswith("/tmp") or "/temp" in path:
                c["tmp"] += 1
            elif path.startswith("/home"):
                c["home"] += 1
            elif path.startswith("/usr"):
                c["usr"] += 1
            elif path.startswith("/sys"):
                c["sys"] += 1
            elif path.startswith("/etc"):
                c["etc"] += 1
            else:
                c["other"] += 1
    return [c[k] for k in ("root", "tmp", "home", "usr", "sys", "etc", "other")]


def tcpstates(text):
    if text is None:
        return ["{}", 0, 0, 0, 0]
    rows = [l.split() for l in text.splitlines()[1:]]
    rows = [p for p in rows if len(p) > 8]
    states = collections.Counter(f"{p[7]} -> {p[8]}" for p in rows)
    uniq = lambda i: len({p[i] for p in rows})
    return [str(dict(states.most_common())), uniq(3), uniq(5), uniq(4), uniq(6)]


CALL = re.compile(r"^(?:\d+\s+)?\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+([a-z_0-9]+)\(")
ERRNO = re.compile(r"= -1 (E[A-Z0-9]+)")


def main_strace_file(folder):
    """strace -ff -o <prefix> writes <prefix>.<pid>; the main pip PID is the lowest
    PID that is not a thread of another file (it is the first file created)."""
    files = glob.glob(os.path.join(folder, "strace_output*"))
    if not files:
        return None
    same = [f for f in files if re.search(r"strace_output_(\d+)\.\1$", f)]  # author's naming
    if same:
        return max(same, key=os.path.getsize)  # several attached PIDs: the pip run is the largest
    def pid(f):
        m = re.search(r"\.(\d+)$", f)
        return int(m[1]) if m else 1 << 62
    return min(files, key=pid)


def strace_features(text, cmap):
    if text is None:
        return [""] * 10, [""] * 6
    ev = []
    for line in text.splitlines():
        m = CALL.match(line)
        if m:
            e = ERRNO.search(line)
            ev.append((m[1], e[1] if e else None))
    trip = collections.Counter((a[0], b[0], c[0]) for a, b, c in zip(ev, ev[1:], ev[2:]))
    five = collections.Counter((a[0], b[0], c[0], f"error={a[1]}" if a[1] else "no-error", "no-fd")
                               for a, b, c in zip(ev, ev[1:], ev[2:]))
    top = lambda c: [" -> ".join(t) for t, _ in c.most_common(5)]
    p3, p5 = top(trip), top(five)
    patterns = [(p3[i] if i < len(p3) else "") for i in range(5)] + [(p5[i] if i < len(p5) else "") for i in range(5)]
    seen = collections.defaultdict(list)
    for name, _ in ev:
        cat = cmap.get(name)
        if cat and name not in seen[cat]:
            seen[cat].append(name)
    lists = [", ".join(seen[cat]) for cat, _ in SYSCALL_CATS]
    return patterns, lists


def load_map():
    import json
    with open(os.path.join(HERE, "syscall_category_map.json"), encoding="utf-8") as f:
        return json.load(f)


def features_for(folder, package_name, cmap, names=None):
    names = names or {}
    g = lambda key, default: os.path.join(folder, names.get(key, default))
    ft = filetop(read(g("filetop", "filetop.txt")))
    ins = install(read(g("install", "install_log.txt")), package_name)
    os_ = opensnoop(read(g("opensnoop", "opensnoop.txt")))
    tcp = tcpstates(read(g("tcp", "tcpstates.txt")))
    sfile = main_strace_file(g("strace", "strace"))
    pat, lists = strace_features(read(sfile), cmap)
    vals = ft + ins + os_ + tcp + pat + lists
    row = dict(zip(MODEL_COLUMNS, vals))
    row["_strace_file"] = os.path.basename(sfile) if sfile else ""
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--traces", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    cmap = load_map()
    rows = list(csv.DictReader(open(a.manifest, encoding="utf-8")))
    extra = [k for k in rows[0].keys()] if rows else []
    with open(a.out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, extra + ["trace_present"] + MODEL_COLUMNS + ["_strace_file"])
        w.writeheader()
        for r in rows:
            folder = os.path.join(a.traces, r["sample_id"])
            present = os.path.isdir(folder)
            feats = features_for(folder, r["package_name"], cmap) if present else {}
            w.writerow({**r, "trace_present": int(present), **feats})
    print("wrote", a.out, len(rows), "rows")


if __name__ == "__main__":
    sys.exit(main())
