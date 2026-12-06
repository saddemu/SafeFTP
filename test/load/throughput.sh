#!/usr/bin/env bash
# Usage: test/load/throughput.sh   (or: make bench-load)
# Load throughput of the SafeFTP file server: single stream, 16 parallel ranged
# streams, and two oha runs (1,000-entry listing, 4 KiB file). Prints Markdown
# tables on stdout; progress goes to stderr. Writes only below a mktemp -d.
#
# Local mode (default): builds the binary into the temp dir and serves a
# generated tree on 127.0.0.1. Loopback numbers measure SERVER OVERHEAD, not
# link speed.
# Remote mode: SAFEFTP_BENCH_URL=https://host SAFEFTP_BENCH_BIG=/path/big.iso
#   SAFEFTP_BENCH_LIST=/path/dir/ SAFEFTP_BENCH_SMALL=/path/small.bin
# targets an existing deployment (the owner's real server; this is how a
# link-saturation claim is measured). The target host is printed as <remote>.
#
# A row is stable when every run is within +-10% of the median; otherwise a
# `WARN unstable` line is printed.
# Env: SAFEFTP_BENCH_SIZE (bytes, default 4 GiB), SAFEFTP_BENCH_OHA_SECONDS
# (default 20). Skips (exit 0) without Docker/curl/python3 locally, fails when
# CI=true. Never run in CI (shared runners are too noisy for numbers).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
# shellcheck source=lib.sh
. "$here/lib.sh"
P=throughput
fail() { printf '%s: FAIL: %s\n' "$P" "$*" | san >&2 || echo "$P: FAIL: <message redacted>" >&2; exit 1; }
note() { printf '%s: %s\n' "$P" "$*" | san >&2 || echo "$P: <message redacted>" >&2; return 0; }

# ghcr.io/hatoo/oha 1.17.0 (multi-arch index digest, from `docker buildx imagetools inspect`).
OHA='ghcr.io/hatoo/oha@sha256:9e8cd7468794d692acda410de42738aa1d2fa0268a5c56d1d58581874ee2b0eb'

size="${SAFEFTP_BENCH_SIZE:-4294967296}"
dur="${SAFEFTP_BENCH_OHA_SECONDS:-20}"
remote="${SAFEFTP_BENCH_URL:-}"
case "$size$dur" in *[!0-9]*) fail "SAFEFTP_BENCH_SIZE and SAFEFTP_BENCH_OHA_SECONDS must be integers" ;; esac
[ "$size" -ge 16 ] || fail "SAFEFTP_BENCH_SIZE must be at least 16 bytes"

command -v curl >/dev/null 2>&1 || skip_or_fail $P "curl not installed"
command -v python3 >/dev/null 2>&1 || skip_or_fail $P "python3 not installed"
docker info >/dev/null 2>&1 || skip_or_fail $P "Docker is not available (oha runs from a digest-pinned image)"
if [ -z "$remote" ]; then command -v go >/dev/null 2>&1 || skip_or_fail $P "go not installed"; fi

tmp="$(mktemp -d)"
server_pid=
bg_pids=()
oha_name=
# Error output of curl/oha/docker/the server is never printed raw: it goes
# through san (temp dir, home and remote host replaced), and server logs are not printed at all.
cleanup() {
	set +e
	for p in ${bg_pids[@]+"${bg_pids[@]}"}; do kill "$p" 2>/dev/null; done
	[ -n "$oha_name" ] && docker rm -f "$oha_name" >/dev/null 2>&1
	if [ -n "$server_pid" ]; then
		kill "$server_pid" 2>/dev/null
		wait "$server_pid" 2>/dev/null
	fi
	rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ -n "$remote" ]; then
	case "$remote" in https://*|http://*) ;; *) fail "SAFEFTP_BENCH_URL must start with https:// or http://" ;; esac
	base="${remote%/}"
	set_san_remote "$remote"
	big="${SAFEFTP_BENCH_BIG:?remote mode needs SAFEFTP_BENCH_BIG (path of a large file)}"
	list="${SAFEFTP_BENCH_LIST:?remote mode needs SAFEFTP_BENCH_LIST (path of a large directory listing)}"
	small="${SAFEFTP_BENCH_SMALL:?remote mode needs SAFEFTP_BENCH_SMALL (path of a ~4 KiB file)}"
	size="$(curl --proto '=http,https' --max-time 30 -fsSI "$base$big" 2>"$tmp/err" | tr -d '\r' | awk 'tolower($1)=="content-length:" {print $2}' | tail -1)"
	[ -n "$size" ] || { san <"$tmp/err" >&2; fail "could not read Content-Length of the remote big file"; }
	oha_net=()
	oha_base="$base"
	display="<remote>"
else
	data="$tmp/data"
	mkdir -p "$data/many" "$tmp/cache"
	need_space "$tmp" $((size + size / 8 + 268435456)) "the $size-byte fixture"
	note "creating fixture ($size bytes from /dev/urandom + 1,000 files)"
	# dd bs=1m is BSD, 1M is GNU: use a byte-count block that works on both.
	bs=1048576
	blocks=$((size / bs))
	rest=$((size % bs))
	[ "$blocks" -gt 0 ] && dd if=/dev/urandom of="$data/big.bin" bs=$bs count="$blocks" 2>/dev/null
	[ "$rest" -gt 0 ] && dd if=/dev/urandom bs="$rest" count=1 2>/dev/null >>"$data/big.bin"
	[ -f "$data/big.bin" ] || fail "fixture creation failed"
	got="$(wc -c <"$data/big.bin" | tr -d ' ')"
	[ "$got" = "$size" ] || fail "big.bin has $got bytes, expected $size"
	head -c 4096 /dev/urandom >"$data/small.bin"
	python3 -I - "$data/many" <<'PY'
import os, sys
for i in range(1000):
    with open(os.path.join(sys.argv[1], "file%04d.txt" % i), "w") as f:
        f.write("entry %d\n" % i)
PY
	big=/bench/data/big.bin
	list=/bench/data/many/
	small=/bench/data/small.bin

	note "building safeftp"
	(cd "$repo" && CGO_ENABLED=0 go build -trimpath -o "$tmp/safeftp" ./cmd/safeftp) 2>&1 | san >&2 && [ -x "$tmp/safeftp" ] || fail "go build failed"
	# The hasher skips files modified within 2 s of hashing (racily clean).
	sleep 3

	# Bench-only config. Differences from the defaults (all deliberate, printed below):
	#  page_size 1000       one page holds the whole 1,000-entry listing
	#  html_rps/html_burst  default 10/20 would answer 429 to the listing load test
	#  downloads_per_ip 64, downloads_total 256
	#                       32 oha connections + 16 ranges come from ONE address
	#                       (the default per-IP limit is 16)
	#  rescan_interval 1h   no rescan while measuring
	start_server() {
		port="$(pick_port)"
		cat >"$tmp/config.yaml" <<YAML
site_name: Bench
base_url: https://files.example.com
listen: 127.0.0.1:$port
cache_dir: $tmp/cache
rescan_interval: 1h
page_size: 1000
limits:
  downloads_per_ip: 64
  downloads_total: 256
  html_rps: 100000
  html_burst: 100000
log:
  level: warn
sections:
  - name: bench
    sources:
      - name: data
        path: $data
YAML
		"$tmp/safeftp" serve -config "$tmp/config.yaml" >"$tmp/server.log" 2>&1 &
		server_pid=$!
	}
	ready=
	for _ in 1 2 3 4 5; do
		start_server
		retry=
		# SHA256SUMS can answer an empty 200 before the files are indexed. Ready
		# means: the root sums list big.bin and small.bin AND many/ lists all
		# 1,000 files, so the hasher is idle while measuring.
		for _ in $(seq 1 1800); do
			if ! kill -0 "$server_pid" 2>/dev/null; then
				wait "$server_pid" 2>/dev/null || true
				server_pid=
				if grep -q 'address already in use' "$tmp/server.log"; then retry=1; break; fi
				fail "server exited early (its log is not printed; it may contain paths)"
			fi
			if curl -s --max-time 30 "http://127.0.0.1:$port/-/sums/bench/data/SHA256SUMS" -o "$tmp/sums.root" \
				&& grep -Eq '  (\./)?big\.bin$' "$tmp/sums.root" && grep -Eq '  (\./)?small\.bin$' "$tmp/sums.root"; then
				lines="$(curl -s --max-time 30 "http://127.0.0.1:$port/-/sums/bench/data/many/SHA256SUMS" | wc -l | tr -d ' ')"
				if [ "${lines:-0}" -ge 1000 ]; then ready=1; break; fi
			fi
			sleep 0.5
		done
		[ -z "$retry" ] && break
	done
	[ -n "$ready" ] || fail "SHA256SUMS never listed all fixture files"
	base="http://127.0.0.1:$port"
	# oha runs in a container: Linux shares the host network; elsewhere (macOS,
	# Docker Desktop/OrbStack VM) the host is reached through host.docker.internal.
	if [ "$(uname -s)" = Linux ]; then
		oha_net=(--network host)
		oha_base="$base"
	else
		oha_net=()
		oha_base="http://host.docker.internal:$port"
	fi
	display="http://127.0.0.1:<port> (loopback)"
fi

now() { python3 -I -c 'import time; print(repr(time.time()))'; }

# run_single: bytes/s of one curl -o /dev/null; the response must be 200 with exactly $size bytes.
run_single() {
	local w code bytes speed
	w="$(curl --proto '=http,https' --max-time 3600 -sS -o /dev/null -w '%{http_code} %{size_download} %{speed_download}' "$base$big" 2>"$tmp/err")" || { san <"$tmp/err" >&2; fail "single-stream curl failed"; }
	read -r code bytes speed <<<"$w"
	[ "$code" = 200 ] || fail "single-stream download answered HTTP $code, expected 200"
	[ "$bytes" = "$size" ] || fail "single-stream download returned $bytes bytes, expected $size"
	echo "$speed"
}
# run_ranged: sets RANGED to the aggregate bytes/s of 16 parallel ranged curls
# covering the file. Runs in the main shell (not a subshell) so the cleanup trap can kill the curls.
RANGED=
run_ranged() {
	local n=16 chunk i lo hi t0 t1 total=0 code bytes
	chunk=$((size / n))
	bg_pids=()
	rm -f "$tmp"/range.*
	t0="$(now)"
	for i in $(seq 0 $((n - 1))); do
		lo=$((i * chunk))
		hi=$((lo + chunk - 1))
		[ "$i" -eq $((n - 1)) ] && hi=$((size - 1))
		curl --proto '=http,https' --max-time 3600 -sS -o /dev/null -r "$lo-$hi" -w '%{http_code} %{size_download}' "$base$big" >"$tmp/range.$i" 2>"$tmp/range.$i.err" &
		bg_pids+=($!)
	done
	for p in "${bg_pids[@]}"; do wait "$p" || { cat "$tmp"/range.*.err 2>/dev/null | san >&2; fail "a ranged curl failed"; }; done
	bg_pids=()
	t1="$(now)"
	for i in $(seq 0 $((n - 1))); do
		read -r code bytes <"$tmp/range.$i" || true
		[ "$code" = 206 ] || fail "range $i answered HTTP $code, expected 206"
		total=$((total + bytes))
	done
	[ "$total" = "$size" ] || fail "ranges returned $total bytes in total, expected $size"
	RANGED="$(python3 -I -c 'import sys; print(int(sys.argv[3]) / (float(sys.argv[2]) - float(sys.argv[1])))' "$t0" "$t1" "$size")"
}
# run_oha PATH: prints "rps p50_ms p99_ms nonok"; nonok is "-" when every
# response was 2xx and no connection error happened, else e.g. "429:12 err:3".
run_oha() {
	local out
	out="$(docker run --rm --name "$oha_name" ${oha_net[@]+"${oha_net[@]}"} "$OHA" -z "${dur}s" -c 32 --no-tui --output-format json "$oha_base$1" 2>"$tmp/err")" || { san <"$tmp/err" >&2; fail "oha failed (target unreachable from the container?)"; }
	python3 -I -c '
import json, sys
j = json.loads(sys.stdin.read())
s = j["summary"]; p = j["latencyPercentiles"]
bad = ["%s:%d" % (c, n) for c, n in sorted(j.get("statusCodeDistribution", {}).items()) if not str(c).startswith("2")]
# the connections still in flight when the duration ends are reported as "aborted due to deadline": expected
errs = sum(n for k, n in (j.get("errorDistribution") or {}).items() if k != "aborted due to deadline")
bad += ["err:%d" % errs] if errs else []
print(s["requestsPerSec"], float(p["p50"]) * 1000, float(p["p99"]) * 1000, " ".join(bad) or "-")
' <<<"$out"
}

declare -a A B C D C50 C99 D50 D99
warns=()
for r in 1 2 3; do
	note "run $r/3: single stream"
	v="$(run_single)" || exit 1
	A+=("$v")
	note "run $r/3: 16 parallel ranges"
	run_ranged
	B+=("$RANGED")
	note "run $r/3: oha listing (${dur}s)"
	oha_name="safeftp-bench-oha-$$-$RANDOM"
	v="$(run_oha "$list")" || exit 1
	oha_name=
	read -r rps p50 p99 bad <<<"$v"
	C+=("$rps"); C50+=("$p50"); C99+=("$p99")
	[ "$bad" = "-" ] || warns+=("WARN listing run $r: non-2xx responses or errors: $bad (e.g. rate limiting)")
	note "run $r/3: oha 4 KiB file (${dur}s)"
	oha_name="safeftp-bench-oha-$$-$RANDOM"
	v="$(run_oha "$small")" || exit 1
	oha_name=
	read -r rps p50 p99 bad <<<"$v"
	D+=("$rps"); D50+=("$p50"); D99+=("$p99")
	[ "$bad" = "-" ] || warns+=("WARN small-file run $r: non-2xx responses or errors: $bad (e.g. rate limiting)")
done

# row LABEL SCALE UNIT VALUES... : Markdown row with 3 runs, median, min, max.
# A row is stable when EVERY run is within +-10% of the median; otherwise a
# WARN line is appended to $unstable (python errors still reach stderr and fail the script).
unstable="$tmp/unstable"
: >"$unstable"
row() {
	local label="$1" scale="$2" unit="$3"
	shift 3
	python3 -I -c '
import statistics as st, sys
label, scale, unit, out = sys.argv[1], float(sys.argv[2]), sys.argv[3], sys.argv[4]
v = [float(x) / scale for x in sys.argv[5:]]
m = st.median(v)
print("| %s | %s | %s | %.2f | %.2f | %.2f |" % (label, unit, " / ".join("%.2f" % x for x in v), m, min(v), max(v)))
if m > 0 and any(abs(x - m) / m > 0.10 for x in v):
    open(out, "a").write("WARN unstable: " + label + " (a run is more than 10% from the median)\n")
' "$label" "$scale" "$unit" "$unstable" "$@"
}

echo "# SafeFTP load throughput"
echo
print_host_lines "$tmp"
echo "TARGET: $display"
if [ -z "$remote" ]; then
	echo "NOTE: loopback numbers measure server overhead, not link speed"
	echo "NOTE: bench config raises limits.downloads_per_ip to 64 and downloads_total to 256, html_rps/html_burst to 100000, page_size to 1000"
else
	echo "NOTE: remote mode: client-side HOST lines only; the network path is part of the result"
fi
echo "NOTE: big file $size bytes; oha ${dur}s, 32 connections; MB = 1,000,000 bytes"
echo
echo "| Test | Unit | Runs 1 / 2 / 3 | Median | Min | Max |"
echo "|---|---|---|---|---|---|"
row "single stream, big file" 1000000 "MB/s" "${A[@]}"
row "16 parallel ranges, big file" 1000000 "MB/s" "${B[@]}"
row "listing 1,000 entries, requests" 1 "req/s" "${C[@]}"
row "listing 1,000 entries, p50 latency" 1 "ms" "${C50[@]}"
row "listing 1,000 entries, p99 latency" 1 "ms" "${C99[@]}"
row "4 KiB file, requests" 1 "req/s" "${D[@]}"
row "4 KiB file, p50 latency" 1 "ms" "${D50[@]}"
row "4 KiB file, p99 latency" 1 "ms" "${D99[@]}"
echo
if [ -s "$unstable" ] || [ "${#warns[@]}" -gt 0 ]; then
	cat "$unstable"
	for w in "${warns[@]+"${warns[@]}"}"; do echo "$w"; done
else
	echo "stable: every run within +-10% of its row's median"
fi
