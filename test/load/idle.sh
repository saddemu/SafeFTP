#!/usr/bin/env bash
# Usage: test/load/idle.sh   (or: make bench-idle)
# Idle footprint of the container on fixture trees of 1,000, 50,000 and
# 200,000 tiny files: builds safeftp:dev, runs it with the compose hardening
# flags, waits for scan + hash completion (per-directory SHA256SUMS complete,
# search ready:true, CPU settled), then samples `docker stats --no-stream` every 10 s for
# SAFEFTP_IDLE_SECONDS (default 300); SAFEFTP_IDLE_READY_TIMEOUT (seconds per
# tier to wait for scan+hash, default 600). Prints one Markdown table on stdout;
# progress goes to stderr. Writes only below a mktemp -d.
#
# Env: SAFEFTP_IDLE_SECONDS (default 300), SAFEFTP_IDLE_TIERS (space separated
# file counts, default "1000 50000 200000"), SAFEFTP_IDLE_RESCAN (rescan_interval,
# default 1h, minimum 30s; use 30s to put several rescans in the window),
# SAFEFTP_IDLE_NOBUILD=1 (reuse an existing safeftp:dev). Skips (exit 0) without Docker locally, fails when
# CI=true. Never run in CI (shared runners are too noisy for numbers).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
# shellcheck source=lib.sh
. "$here/lib.sh"
P=idle
fail() { printf '%s: FAIL: %s\n' "$P" "$*" | san >&2 || echo "$P: FAIL: <message redacted>" >&2; exit 1; }
note() { printf '%s: %s\n' "$P" "$*" | san >&2 || echo "$P: <message redacted>" >&2; return 0; }

secs="${SAFEFTP_IDLE_SECONDS:-300}"
tiers="${SAFEFTP_IDLE_TIERS:-1000 50000 200000}"
case "$secs" in ''|*[!0-9]*) fail "SAFEFTP_IDLE_SECONDS must be an integer" ;; esac
[ "$secs" -ge 1 ] || fail "SAFEFTP_IDLE_SECONDS must be at least 1"
ready_timeout="${SAFEFTP_IDLE_READY_TIMEOUT:-600}"
case "$ready_timeout" in ''|*[!0-9]*) fail "SAFEFTP_IDLE_READY_TIMEOUT must be an integer" ;; esac
rescan="${SAFEFTP_IDLE_RESCAN:-1h}"
case "$rescan" in [0-9]*[smh]) ;; *) fail "SAFEFTP_IDLE_RESCAN must look like 30s, 10m or 1h" ;; esac
case "$tiers" in *[!0-9\ ]*) fail "SAFEFTP_IDLE_TIERS must be space separated integers" ;; esac

command -v timeout >/dev/null 2>&1 || skip_or_fail $P "timeout (GNU coreutils) not installed"
command -v curl >/dev/null 2>&1 || skip_or_fail $P "curl not installed"
command -v python3 >/dev/null 2>&1 || skip_or_fail $P "python3 not installed"
docker info >/dev/null 2>&1 || skip_or_fail $P "Docker is not available"

tmp="$(mktemp -d)"
chmod 0755 "$tmp"
cid=
cname=
# Container output (docker logs) can contain client addresses and paths, so it is never printed.
cleanup() {
	set +e
	[ -n "$cname" ] && docker rm -fv "$cname" >/dev/null 2>&1
	rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ "${SAFEFTP_IDLE_NOBUILD:-}" != "1" ]; then
	note "building safeftp:dev (make image)"
	if ! { (cd "$repo" && make image) 2>&1 | san >&2; }; then
		fail "make image failed"
	fi
fi
docker image inspect safeftp:dev >/dev/null 2>&1 || fail "image safeftp:dev not found"

# Wait until the scan and hashing are finished. SHA256SUMS is per directory and
# answers 200 with an EMPTY body while the first scan is still running, so "200"
# alone is not enough. Ready means: the first and the last fixture directory
# list all their files, search reports ready, and the container CPU has
# settled (two reads below 2 %).
wait_ready() { # port files
	local first_n last_dir last_n s="" sr="not checked" a=0 b=0 low=0 cpu deadline=$((SECONDS + ready_timeout))
	first_n=200; [ "$2" -lt 200 ] && first_n="$2"
	last_dir="$(printf 'd%04d' $(((($2) - 1) / 200)))"
	last_n=$(($2 - 200 * (($2 - 1) / 200)))
	while :; do
		[ "$(docker inspect -f '{{.State.Running}}' "$cname" 2>/dev/null)" = true ] || fail "container exited (its log is not printed)"
		a="$(curl -s --max-time 10 "http://127.0.0.1:$1/-/sums/bench/data/d0000/SHA256SUMS" | wc -l | tr -d ' ' || true)"
		b="$(curl -s --max-time 10 "http://127.0.0.1:$1/-/sums/bench/data/$last_dir/SHA256SUMS" | wc -l | tr -d ' ' || true)"
		if [ "${a:-0}" -ge "$first_n" ] && [ "${b:-0}" -ge "$last_n" ]; then
			s="$(curl -s --max-time 10 "http://127.0.0.1:$1/-/api/search?q=aa" || true)"
			sr=no
			case "$s" in *'"ready":true'*|*'"ready": true'*) break ;; esac
		fi
		[ "$SECONDS" -lt "$deadline" ] || fail "timeout after ${ready_timeout} s waiting for scan and hashing (first dir ${a:-0}/$first_n, last dir ${b:-0}/$last_n, search: $sr)"
		sleep 2
	done
	while [ "$SECONDS" -lt "$deadline" ]; do
		cpu="$(sample | awk '{print $2}')"
		if awk -v c="$cpu" 'BEGIN {exit !(c < 2)}'; then low=$((low + 1)); else low=0; fi
		[ "$low" -ge 2 ] && return 0
		sleep 1
	done
	fail "timeout after ${ready_timeout} s: container CPU did not settle below 2 % after SHA256SUMS completed"
}

# breakdown: prints "<total> <anon> <file> <slab>" in MiB from the Docker
# stats API (cgroup v2 memory_stats), or "n/a" when the socket or fields are
# missing. docker stats shows only usage minus inactive file cache; the API
# gives the parts: anon (Go heap and stacks), file (page cache) and slab
# (kernel inode/dentry caches charged to the container).
dsock=
host="$(timeout 10 docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)"
case "$host" in unix://*) dsock="${host#unix://}" ;; esac
breakdown() {
	[ -n "$dsock" ] && [ -n "$cid" ] || { echo n/a; return 0; }
	timeout 30 curl -s --max-time 25 --unix-socket "$dsock" "http://localhost/containers/$cid/stats?stream=false&one-shot=true" 2>/dev/null | python3 -I -c '
import json, sys
try:
    m = json.load(sys.stdin)["memory_stats"]
    st = m["stats"]
    mib = lambda v: float(v) / 1024**2
    slab = "%.2f" % mib(st["slab"]) if "slab" in st else "n/a"
    print("%.2f %.2f %.2f %s" % (mib(m["usage"]), mib(st["anon"]), mib(st["file"]), slab))
except Exception:
    print("n/a")
' || echo n/a
}

# sample: prints "<MiB used> <cpu%>" from one docker stats reading.
sample() {
	timeout 30 docker stats --no-stream --format '{{.MemUsage}}|{{.CPUPerc}}' "$cid" | python3 -I -c '
import re, sys
mem, cpu = sys.stdin.read().strip().split("|")
used = mem.split("/")[0].strip()
m = re.fullmatch(r"([0-9.]+)\s*([A-Za-z]*)", used)
f = {"B": 1, "KiB": 1024, "kB": 1000, "MiB": 1024**2, "MB": 1000**2, "GiB": 1024**3, "GB": 1000**3}
print("%.2f %s" % (float(m.group(1)) * f[m.group(2) or "B"] / 1024**2, cpu.strip().rstrip("%")))
'
}

print_header() {
	echo "# SafeFTP idle footprint"
	echo
	print_host_lines "$tmp"
	echo "HOST: docker=$(docker info --format '{{.OperatingSystem}} {{.ServerVersion}}' 2>/dev/null)"
	echo "NOTE: container run with the compose hardening flags (read-only, uid 65532, cap_drop ALL, no-new-privileges, tmpfs /tmp 8m, pids 256, cpus 1.0); mem_limit/GOMEMLIMIT 128m/100MiB, 384m/320MiB for the 200,000-file tier (compose.yaml sizing)"
	echo "NOTE: memory is the cgroup figure from docker stats: it is the cgroup usage (anon + active page cache + kernel caches charged to the container), not the process RSS and not comparable to GOMEMLIMIT; anon is the Go-comparable part"
	echo "NOTE: idle = no requests during sampling; $secs s window, one sample every 10 s; rescan_interval $rescan"
	echo
	echo "| Files | Fixture disk (MiB) | mem_limit / GOMEMLIMIT | rescan_interval | Ready after (s) | Median cgroup usage (MiB) | Max cgroup usage (MiB) | Mean CPU (%) | Samples | Anon median / max (MiB) | File cache median / max (MiB) | Kernel slab median / max (MiB) | Go heap |"
	echo "|---|---|---|---|---|---|---|---|---|---|---|---|---|"
}
print_header
for n in $tiers; do
	note "tier $n: creating fixture"
	data="$tmp/data"
	rm -rf "$data"
	need_space "$tmp" $((n * 4608 + 134217728)) "the $n-file fixture"
	mkdir -p "$data"
	make_files "$data" "$n" 16
	chmod -R a+rX "$data"
	disk_kib="$(du -sk "$data" | awk '{print $1}')"
	# Defaults from compose.yaml; the documented 200,000-file sizing for the large tier.
	if [ "$n" -gt 100000 ]; then mem=384m; gomem=320MiB; else mem=128m; gomem=100MiB; fi
	cat >"$tmp/config.yaml" <<YAML
site_name: Idle
base_url: https://files.example.com
listen: ":5803"
cache_dir: /var/cache/safeftp
rescan_interval: $rescan
sections:
  - name: bench
    sources:
      - name: data
        path: /data
YAML
	chmod 0644 "$tmp/config.yaml"
	# The hasher skips files modified within 2 s of hashing (racily clean).
	sleep 4

	cid=
	for _ in 1 2 3 4 5; do
		port="$(pick_port)"
		cname="safeftp-idle-$$-$RANDOM"
		if cid="$(docker run -d --name "$cname" --read-only --user 65532:65532 --cap-drop ALL \
			--security-opt no-new-privileges:true --tmpfs /tmp:size=8m --pids-limit 256 \
			--memory "$mem" --memory-swap "$mem" --cpus 1.0 -e "GOMEMLIMIT=$gomem" \
			-p "127.0.0.1:$port:5803" \
			-v "$tmp/config.yaml:/etc/safeftp/config.yaml:ro" -v "$data:/data:ro" \
			-v /var/cache/safeftp safeftp:dev 2>"$tmp/run.err")"; then
			break
		fi
		cid=
		docker rm -f "$cname" >/dev/null 2>&1 || true
		grep -qi 'address already in use\|port is already allocated' "$tmp/run.err" || { san <"$tmp/run.err" >&2; fail "docker run failed"; }
	done
	[ -n "$cid" ] || fail "could not start the container"

	note "tier $n: waiting for scan and hashing"
	t0="$(python3 -I -c 'import time; print(time.time())')"
	wait_ready "$port" "$n"
	ready_s="$(python3 -I -c 'import sys,time; print("%.0f" % (time.time() - float(sys.argv[1])))' "$t0")"

	count=$(((secs + 9) / 10))
	[ "$count" -ge 1 ] || count=1
	note "tier $n: sampling $count x 10 s"
	: >"$tmp/samples"
	: >"$tmp/breakdown"
	for i in $(seq 1 "$count"); do
		sample >>"$tmp/samples"
		breakdown >>"$tmp/breakdown"
		[ "$i" -lt "$count" ] && sleep 10
	done
	stats="$(python3 -I -c '
import statistics as st, sys
rows = [l.split() for l in open(sys.argv[1]) if l.strip()]
mem = [float(r[0]) for r in rows]; cpu = [float(r[1]) for r in rows]
print("%.1f %.1f %.2f %d" % (st.median(mem), max(mem), sum(cpu) / len(cpu), len(rows)))
' "$tmp/samples")"
	bd="$(python3 -I -c '
import statistics as st, sys
rows = [l.split() for l in open(sys.argv[1]) if len(l.split()) == 4]
out = []
for i in range(4):
    v = [float(r[i]) for r in rows if r[i] != "n/a"]
    out.append("%.1f / %.1f" % (st.median(v), max(v)) if v else "n/a")
print("|".join(out))
' "$tmp/breakdown")"
	heap="$(timeout 30 docker logs "$cid" 2>&1 | grep -i 'heap' | tail -1 | cut -c1-160 | san || true)"
	[ -n "$heap" ] || heap="n/a (no heap line in the container log; no endpoint is added for it)"
	read -r med max cpu cnt <<<"$stats"
	# Print each tier as soon as it is done so a later failure cannot lose it.
	IFS="|" read -r _ b_anon b_file b_slab <<<"$bd"
	echo "| $n | $((disk_kib / 1024)) | $mem / $gomem | $rescan | $ready_s | $med | $max | $cpu | $cnt | $b_anon | $b_file | $b_slab | $heap |"

	docker rm -fv "$cname" >/dev/null
	cid=
	cname=
	rm -rf "$data"
done
