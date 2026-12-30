#!/bin/bash
# Record one package the way the author's trace.sh does, but inside a throwaway
# container. Run as root inside the DySec VM (tracers need root).
# VM VARIANT: no network at all (--network none); pip installs only from the read-only
# /opt/dysec_rw/wheelhouse mounted at /wheelhouse. No proxy container.
#
#   record_one.sh <sample_id> <label 0|1> <pip_argument> <local_file_or_-> <out_root>
#
# pip_argument is exactly what trace.sh passes to pip: the project name for a
# PyPI package, or the archive file name (e.g. foo-1.0.tar.gz) for a local file.
# The training table's Install columns depend on this argument, so keep it as is.
set -u
# PARALLEL VARIANT (record_one_par.sh). Same steps as record_one.sh, but several copies run
# at once, so the eBPF tracers must only see this sample's container:
#  - filetop/opensnoop: copies in /opt/dysec_rw/tracers that drop every event whose
#    bpf_get_current_cgroup_id() is not this container's cgroup (DYSEC_CGROUP_ID);
#  - tcpstates: unchanged tool, output post-filtered to lines whose LADDR or RADDR is this
#    container's IP (unfiltered output kept as tcpstates.txt.allnet);
#  - strace: unchanged (it only follows pip's own processes).
# Output file names and formats are the same, so extract_features.py is unchanged.
export PATH="/opt/dysec_rw/tracers:$PATH"
# BCC header tree for this kernel (written by setup_distro.sh).
[ -f /opt/dysec_rw/bcc_env.sh ] && . /opt/dysec_rw/bcc_env.sh
SID="$1"; LABEL="$2"; ARG="$3"; LOCAL="$4"; OUT_ROOT="$5"
POST_SECONDS="${POST_SECONDS:-5}"          # tracing kept after pip ends
ATTEMPT_TIMEOUT="${ATTEMPT_TIMEOUT:-900}"  # seconds per pip attempt
IMAGE="${IMAGE:-dysec-sandbox:1}"
WHEELHOUSE="${WHEELHOUSE:-/opt/dysec_rw/wheelhouse}"
KEEP_FAILED_TRACES="${KEEP_FAILED_TRACES:-0}"  # 1 = keep filetop/opensnoop/tcpstates of failed attempts
OUT="$OUT_ROOT/$SID"
C="dysec_$SID"
rm -rf "$OUT"; mkdir -p "$OUT/strace"
ENVDIR="Environments/${ARG}_env"
log() { echo "$(date -Is) $*" >> "$OUT/record.log"; }

cleanup() {
  for p in ${TRACER_PIDS:-} ${PIDSAMPLER:-}; do kill "$p" 2>/dev/null; done
  docker rm -f "$C" >/dev/null 2>&1
}
trap cleanup EXIT

# 1. Fresh container: no network, resource limits, no privilege escalation; the only host
#    mount is the wheelhouse, read-only. PIP_NO_INDEX/PIP_FIND_LINKS also cover pip's
#    build-isolation subprocesses and the venv setup.
docker run -d --name "$C" --network none \
  --memory 3g --cpus 2 --pids-limit 1024 --security-opt no-new-privileges \
  -v "$WHEELHOUSE:/wheelhouse:ro" \
  -e PIP_NO_INDEX=1 -e PIP_FIND_LINKS=/wheelhouse \
  -e PIP_DISABLE_PIP_VERSION_CHECK=1 \
  "$IMAGE" sleep infinity >/dev/null || { log "container start failed"; exit 2; }

# This container's cgroup v2 id (= inode of its cgroup dir; docker uses the systemd driver)
# (no IP: --network none, so tcpstates is filtered by this cgroup's PIDs instead).
CID=$(docker inspect -f '{{.Id}}' "$C")
CGDIR="/sys/fs/cgroup/system.slice/docker-$CID.scope"
CGID=$(stat -c %i "$CGDIR" 2>/dev/null) || { log "no cgroup dir $CGDIR"; exit 2; }
echo "{\"container\": \"$C\", \"cgroup_dir\": \"$CGDIR\", \"cgroup_id\": $CGID, \"network\": \"none\"}" > "$OUT/container.json"
# Every PID that ever lives in this container's cgroup (sampled 4x/s), for the tcpstates filter.
( while [ -d "$CGDIR" ]; do cat "$CGDIR/cgroup.procs" 2>/dev/null; sleep 0.25; done ) > "$OUT/cgroup_pids.raw" &
PIDSAMPLER=$!

ex() { docker exec -u analyst -w /home/analyst/Analysis "$C" bash -lc "$1"; }

if [ "$LOCAL" != "-" ]; then
  docker cp "$LOCAL" "$C:/home/analyst/Analysis/$ARG" >/dev/null
  docker exec -u root "$C" chown analyst:analyst "/home/analyst/Analysis/$ARG"
fi

# 2. trace.sh step 0-1: virtualenv per package. Malicious runs also pre-install
#    setuptools (the malicious trace.sh does, the benign one does not).
#    pip is pinned to 24.3.1, the version seen in the author's logs.
setup_env() {
  ex "rm -rf '$ENVDIR' && virtualenv -q '$ENVDIR' && '$ENVDIR/bin/pip' install -q pip==24.3.1" >> "$OUT/setup.log" 2>&1
  # SETUPTOOLS_FOR_ALL=1: benign runs get the same setuptools as malicious runs. Needed
  # when both classes are installed from local sdists with --no-build-isolation;
  # otherwise nearly every benign attempt 1 fails and its tracer files are deleted
  # (empty Filetop/OpenSnoop/TCP for benign only = a label leak).
  if [ "$LABEL" = "1" ] || [ "${SETUPTOOLS_FOR_ALL:-0}" = "1" ]; then
    ex "'$ENVDIR/bin/pip' install -q setuptools==75.6.0" >> "$OUT/setup.log" 2>&1
  fi
}
setup_env || log "env setup reported an error"

# 3. trace.sh step 3: system-wide BCC tracers, then wait 5 s.
start_tracers() {
  DYSEC_CGROUP_ID="$CGID" filetop-bpfcc 5 > "$OUT/filetop.txt" 2>&1 & TRACER_PIDS="$!"
  DYSEC_CGROUP_ID="$CGID" opensnoop-bpfcc -d 10 > "$OUT/opensnoop.txt" 2>&1 & TRACER_PIDS="$TRACER_PIDS $!"
  tcpstates-bpfcc > "$OUT/tcpstates.txt" 2>&1 & TRACER_PIDS="$TRACER_PIDS $!"
  echo "$TRACER_PIDS" > "$OUT/tracer.pids"   # lets the runner kill them if this script is killed
}
start_tracers
sleep 5

# 4. trace.sh step 4: up to three pip attempts. strace -ff -tt replaces the
#    author's monitor.sh (strace on the pip PID). As in trace.sh, a failed attempt
#    deletes the trace files while the tracers keep running.
clear_files() {  # $1 = attempt that just failed
  if [ "$KEEP_FAILED_TRACES" = "1" ]; then
    # keep what the tracers saw (the files stay open and keep growing); keep each pip log
    mv "$OUT/install_log.txt" "$OUT/install_log_a$1.txt" 2>/dev/null
  else
    # original behaviour. NOTE: the tracers keep writing to the deleted files, so a row that
    # succeeds on attempt 2 or 3 ends up with no filetop/opensnoop/tcpstates file at all.
    rm -f "$OUT/filetop.txt" "$OUT/opensnoop.txt" "$OUT/tcpstates.txt" "$OUT/install_log.txt"
  fi
  if [ "$LABEL" = "1" ]; then setup_env; fi   # malicious trace.sh also removes the venv
}
attempt() {  # $1 = attempt number, rest = pip executable and arguments
  local n="$1"; shift
  timeout "$ATTEMPT_TIMEOUT" docker exec -u analyst -w /home/analyst/Analysis "$C" \
    strace -ff -tt -o "/tmp/strace_a$n" "$@" > "$OUT/install_log.txt" 2>&1
}
STATUS=failed; USED=0
if attempt 1 "$ENVDIR/bin/pip" install "$ARG" --break-system-packages --no-build-isolation --no-cache-dir; then
  STATUS=success; USED=1
else
  clear_files 1
  if attempt 2 "$ENVDIR/bin/pip3" install "$ARG"; then STATUS=success; USED=2
  else
    clear_files 2
    if attempt 3 "$ENVDIR/bin/pip" install "$ARG" --break-system-packages; then STATUS=success; USED=3; fi
  fi
fi
sleep "$POST_SECONDS"
for p in $TRACER_PIDS; do kill -INT "$p" 2>/dev/null; done
sleep 1
for p in $TRACER_PIDS; do kill "$p" 2>/dev/null; done
TRACER_PIDS=""
rm -f "$OUT/tracer.pids"
kill "$PIDSAMPLER" 2>/dev/null; PIDSAMPLER=""
sort -un "$OUT/cgroup_pids.raw" > "$OUT/cgroup_pids.txt" 2>/dev/null; rm -f "$OUT/cgroup_pids.raw"

# tcpstates sees every socket in the kernel: keep its non-data lines and the data lines whose
# C-PID (field 2) was ever in this container's cgroup. With --network none only loopback
# connections inside the container can appear.
if [ -f "$OUT/tcpstates.txt" ]; then
  mv "$OUT/tcpstates.txt" "$OUT/tcpstates.txt.allnet"
  # data line = starts with the 16-hex-digit SKADDR
  awk 'NR == FNR { pid[$1] = 1; next }
       { data = ($1 ~ /^[0-9a-f]+$/ && length($1) == 16) }
       !data || ($2 in pid)' "$OUT/cgroup_pids.txt" "$OUT/tcpstates.txt.allnet" > "$OUT/tcpstates.txt"
fi

# 5. Collect strace files and name them like the author's
#    strace_output_<mainpid>.<pid>; strace starts pip directly, so pip is the
#    lowest PID of each attempt.
docker cp "$C:/tmp/." "$OUT/strace_raw" >/dev/null 2>&1
python3 - "$OUT" <<'PY'
import glob, os, shutil, sys
out = sys.argv[1]
raw = os.path.join(out, "strace_raw")
for a in (1, 2, 3):
    files = glob.glob(os.path.join(raw, f"strace_a{a}.*"))
    if not files:
        continue
    pids = sorted(int(f.rsplit(".", 1)[1]) for f in files)
    for pid in pids:
        shutil.copy(os.path.join(raw, f"strace_a{a}.{pid}"),
                    os.path.join(out, "strace", f"strace_output_{pids[0]}.{pid}"))
shutil.rmtree(raw, ignore_errors=True)
PY
if [ "$STATUS" = success ]; then INSTALL_OK=true; else INSTALL_OK=false; fi
echo "{\"sample_id\": \"$SID\", \"label\": $LABEL, \"pip_argument\": \"$ARG\", \"status\": \"$STATUS\", \"attempt\": $USED, \"install_ok\": $INSTALL_OK, \"keep_failed_traces\": $KEEP_FAILED_TRACES, \"post_seconds\": $POST_SECONDS, \"network\": \"none\"}" > "$OUT/status.json"
log "done $STATUS attempt=$USED"
