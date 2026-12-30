#!/bin/bash
# Fake-network pilot, VM side. Run as root: sudo bash setup_fakenet.sh
# 1) stops the offline recording, 2) creates the dysec-fake Docker network,
# 3) firewall: containers may reach only 192.168.244.1:3128 (Windows PyPI proxy) and the
#    local fake DNS/sink; every other TCP goes to the sink, everything else is dropped,
# 4) starts fakenet.py, 5) makes fakenet copies of the record scripts (originals untouched).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
W=/opt/dysec_rw/rerun3000
FN="$W/fakenet"; PD="$W/vm_mal/pilot_fakenet"
BR=br-dysecfake; NET=172.30.0.0/24; GW=172.30.0.1; PROXY=192.168.244.1
mkdir -p "$FN" "$PD"
cp "$HERE"/*.py "$HERE"/*.sh "$FN"/

echo "== 1. stop offline recording"
systemctl stop dysec-mal 2>/dev/null || true
docker ps -aq --filter name=dysec_M --filter name=dysec_B | xargs -r docker rm -f >/dev/null
echo "offline rows finished so far: $(find "$W/vm_mal" -path "$PD" -prune -o -name status.json -print | wc -l)"

echo "== 2. docker network dysec-fake"
docker network inspect dysec-fake >/dev/null 2>&1 || docker network create --driver bridge \
  --subnet "$NET" --gateway "$GW" -o com.docker.network.bridge.name="$BR" dysec-fake >/dev/null
ip link set "$BR" up

echo "== 3. firewall"
iptables -L DOCKER-USER -n >/dev/null || { echo "no DOCKER-USER chain"; exit 2; }
ins() { local t=$1 c=$2; shift 2; iptables -t "$t" -C "$c" "$@" 2>/dev/null || iptables -t "$t" -I "$c" 1 "$@"; }
# nat: all TCP except to the proxy host -> sink; all DNS -> fake DNS
ins nat PREROUTING -i "$BR" -p udp --dport 53 -j DNAT --to-destination "$GW:53"
ins nat PREROUTING -i "$BR" -p tcp ! -d "$PROXY" -j DNAT --to-destination "$GW:8080"
# to the VM itself: only fake DNS and sink (inserted bottom-up)
ins filter INPUT -i "$BR" -j DROP
ins filter INPUT -i "$BR" -p tcp --dport 8080 -j ACCEPT
ins filter INPUT -i "$BR" -p udp --dport 53 -j ACCEPT
# forwarded: only TCP 192.168.244.1:3128 (inserted bottom-up)
ins filter DOCKER-USER -i "$BR" -j DROP
ins filter DOCKER-USER -i "$BR" -d "$PROXY" -p tcp --dport 3128 -j ACCEPT
ins filter DOCKER-USER -o "$BR" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -t nat -S PREROUTING | grep "$BR"; iptables -S INPUT | grep "$BR"; iptables -S DOCKER-USER | grep "$BR"

echo "== 4. fakenet (DNS + sink)"
systemctl stop dysec-fakenet 2>/dev/null || true
systemctl reset-failed dysec-fakenet 2>/dev/null || true
systemd-run --unit dysec-fakenet -p Restart=on-failure \
  -E FAKENET_GW="$GW" -E FAKENET_LOG="$PD/fakenet.log" python3 -I "$FN/fakenet.py"
sleep 2; systemctl is-active dysec-fakenet; ss -lntup | grep "$GW" || { echo "fakenet not listening"; exit 2; }

echo "== 5. fakenet copies of the record scripts"
python3 -I - <<'PY'
import re
src = "/opt/dysec_rw/pipeline/wsl/record_one_par.sh"
dst = "/opt/dysec_rw/pipeline/wsl/record_one_par_fakenet.sh"
s = open(src, encoding="utf-8").read()
def rep(old, new, n):
    global s
    c = s.count(old)
    assert c == n, f"{old!r}: expected {n}, found {c}"
    s = s.replace(old, new)
rep('--network none \\', '--network dysec-fake --dns 172.30.0.1 \\', 1)
rep('-e PIP_NO_INDEX=1 -e PIP_FIND_LINKS=/wheelhouse \\',
    '-e PIP_FIND_LINKS=/wheelhouse -e PIP_DEFAULT_TIMEOUT=60 '
    '-e HTTPS_PROXY=http://192.168.244.1:3128 -e https_proxy=http://192.168.244.1:3128 \\', 1)
rep('\\"network\\": \\"none\\"', '\\"network\\": \\"fakenet\\"', 2)
m = re.search(r'^CGID=.*$', s, re.M); assert m, "no CGID line"
s = s[:m.end()] + ('\ndocker inspect -f \'{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}\' '
                   '"$C" > "$OUT/container_ip.txt" 2>/dev/null || true') + s[m.end():]
open(dst, "w", encoding="utf-8").write(s)
src2 = "/opt/dysec_rw/rerun3000/run_par.sh"; dst2 = "/opt/dysec_rw/rerun3000/run_par_fakenet.sh"
r = open(src2, encoding="utf-8").read()
assert r.count('"$P/wsl/record_one_par.sh"') == 1
open(dst2, "w", encoding="utf-8").write(r.replace('"$P/wsl/record_one_par.sh"', '"$P/wsl/record_one_par_fakenet.sh"'))
print("patched copies written")
PY
grep -n 'dysec-fake\|HTTPS_PROXY\|container_ip' /opt/dysec_rw/pipeline/wsl/record_one_par_fakenet.sh
grep -n record_one_par_fakenet /opt/dysec_rw/rerun3000/run_par_fakenet.sh
echo "SETUP DONE. Next: sudo bash $FN/test_fakenet.sh"
