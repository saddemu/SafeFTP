#!/usr/bin/env bash
# Usage: scripts/compose-smoke.sh
# Real smoke test of compose.yaml: builds safeftp:dev (make image), starts the
# stack in a throw-away project dir with a generated fixture tree mounted :ro,
# then asserts the security-relevant behaviour. Distroless has no shell, so
# in-container checks use a digest-pinned helper image joined to the network.
# Skips without Docker unless CI=true. SAFEFTP_SMOKE_PORT overrides the host
# port (default 5803) for this test only; compose.yaml itself is unchanged.
set -euo pipefail

fail() { echo "compose-smoke: FAIL: $*" >&2; exit 1; }
note() { echo "compose-smoke: $*"; }

if ! docker info >/dev/null 2>&1; then
	if [ "${CI:-}" = "true" ]; then
		fail "Docker is required in CI"
	fi
	echo "compose-smoke skipped: Docker is not available"
	exit 0
fi

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[ -f "$repo/compose.yaml" ] || fail "compose.yaml not found in $repo"

# Pinned helper images (busybox 1.37 and curl 8.11.1).
BUSYBOX='busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec'
CURL='curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69'
GATEWAY=172.30.53.1
FORGED=203.0.113.9
port="${SAFEFTP_SMOKE_PORT:-5803}"
base="http://127.0.0.1:$port"
proj="safeftp-smoke-$$-$(date +%s)"
tmp="$(mktemp -d)"
export COMPOSE_PROJECT_NAME="$proj"
dc() { docker compose -p "$proj" --project-directory "$tmp" -f "$tmp/compose.yaml" -f "$tmp/compose.override.yaml" "$@"; }

cleanup() {
	set +e
	dc down -v --remove-orphans >/dev/null 2>&1
	rm -rf "$tmp"
}
trap cleanup EXIT

if [ "${SAFEFTP_SMOKE_NOBUILD:-}" != "1" ]; then
	(cd "$repo" && make image) >/dev/null || fail "make image failed"
fi

# Fixture tree, readable by uid 65532 (dirs 0755, files 0644).
data="$tmp/data"
mkdir -p "$data/linux" "$data/media"
head -c 200000 /dev/zero | tr '\0' 'A' >"$data/linux/big.bin"
printf 'hello smoke\n' >"$data/linux/hello.txt"
chmod -R a+rX "$data"
chmod 0755 "$tmp"

# The shipped container example is used verbatim (its sections point at
# /data/iso and /data/media; the override below mounts the fixture there).
grep -q "^trusted_proxies: \\[\"$GATEWAY/32\"\\]" "$repo/examples/config.container.yaml" || fail "examples/config.container.yaml must trust exactly $GATEWAY/32"
cp "$repo/examples/config.container.yaml" "$tmp/config.yaml"
chmod 0644 "$tmp/config.yaml"

cp "$repo/compose.yaml" "$tmp/compose.yaml"
cat >"$tmp/compose.override.yaml" <<YAML
services:
  safeftp:
    image: safeftp:dev
    build: !reset null
    pull_policy: never
    ports: !override
      - "127.0.0.1:$port:5803"
    volumes:
      - "$data/linux:/data/iso:ro"
      - "$data/media:/data/media:ro"
YAML

docker pull -q "$BUSYBOX" >/dev/null
docker pull -q "$CURL" >/dev/null

# Let the fixture age past the hasher's racily-clean window (2 s).
sleep 4

dc config -q || fail "docker compose config failed"
dc up -d >/dev/null || fail "docker compose up failed"
cid="$(dc ps -q safeftp)"
[ -n "$cid" ] || fail "no container id"

wait_healthy() {
	local st=""
	for _ in $(seq 1 120); do
		st="$(docker inspect -f '{{.State.Health.Status}}' "$cid")"
		[ "$st" = healthy ] && return 0
		[ "$(docker inspect -f '{{.State.Running}}' "$cid")" = true ] || { dc logs --no-log-prefix safeftp >&2 || true; fail "container exited"; }
		sleep 1
	done
	dc logs --no-log-prefix safeftp >&2 || true
	fail "not healthy after 120 s (status=$st)"
}
wait_sums() {
	local c=""
	for _ in $(seq 1 120); do
		c="$(curl -sS -o "$tmp/sums.out" -w '%{http_code}' "$base/-/sums/iso/linux/SHA256SUMS")"
		[ "$c" = 200 ] && return 0
		sleep 1
	done
	fail "SHA256SUMS not 200 after 120 s (last $c)"
}
wait_healthy
note "healthy"

# 1. Front page: 200 + security headers.
hdr="$(curl -sS -D - -o /dev/null "$base/")"
grep -q '^HTTP/[0-9.]* 200' <<<"$hdr" || fail "GET / not 200: $hdr"
for h in Content-Security-Policy X-Content-Type-Options Referrer-Policy Permissions-Policy Cross-Origin-Opener-Policy Cross-Origin-Resource-Policy Strict-Transport-Security; do
	grep -qi "^$h:" <<<"$hdr" || fail "missing security header $h"
done
grep -qi '^X-Content-Type-Options: nosniff' <<<"$hdr" || fail "X-Content-Type-Options is not nosniff"

# 2. Download, Range, HEAD.
url="$base/iso/linux/big.bin"
[ "$(curl -sS "$base/iso/linux/hello.txt")" = "hello smoke" ] || fail "download of hello.txt differs"
[ "$(curl -sS -o /dev/null -w '%{size_download}' "$url")" = 200000 ] || fail "full download size"
rh="$(curl -sS -D - -o "$tmp/range.out" -H 'Range: bytes=10-19' "$url")"
grep -q '^HTTP/[0-9.]* 206' <<<"$rh" || fail "Range not 206: $rh"
grep -qi '^Content-Range: bytes 10-19/200000' <<<"$rh" || fail "Content-Range wrong: $rh"
[ "$(cat "$tmp/range.out")" = AAAAAAAAAA ] || fail "Range body wrong"
hh="$(curl -sS -I "$url")"
grep -q '^HTTP/[0-9.]* 200' <<<"$hh" || fail "HEAD not 200"
grep -qi '^Content-Length: 200000' <<<"$hh" || fail "HEAD Content-Length wrong"
etag1="$(sed -n 's/^[Ee][Tt]ag: *\(.*[^[:space:]]\)[[:space:]]*$/\1/p' <<<"$hh" | head -1)"
[ -n "$etag1" ] || fail "HEAD has no ETag: $hh"
note "download, Range, HEAD ok"

# 3. SHA256SUMS: 503 until hashed, then 200 (poll, 120 s).
wait_sums
want_big="$(head -c 200000 /dev/zero | tr '\0' 'A' | { sha256sum 2>/dev/null || shasum -a 256; } | cut -d' ' -f1)"
grep -q "^$want_big  " "$tmp/sums.out" || fail "SHA256SUMS lacks the expected digest of big.bin"
note "SHA256SUMS ok"

# 4. Read-only data mount: a helper sharing the container's volumes cannot write to /data/iso.
out="$(docker run --rm --volumes-from "$cid" --user 65532:65532 "$BUSYBOX" sh -c 'touch /data/iso/x 2>&1' || true)"
grep -qi 'read-only file system' <<<"$out" || fail "write to /data/iso was not refused as read-only: $out"
# Control: the cache volume must be writable by 65532 (otherwise the check above proves little).
docker run --rm --volumes-from "$cid" --user 65532:65532 "$BUSYBOX" sh -c 'touch /var/cache/safeftp/.probe && rm /var/cache/safeftp/.probe' || fail "cache volume is not writable by 65532"
note "read-only data mount ok"

# 5. Hardening as the daemon sees it.
insp() { docker inspect -f "$1" "$cid"; }
[ "$(insp '{{.HostConfig.ReadonlyRootfs}}')" = true ] || fail "ReadonlyRootfs is not true"
[ "$(insp '{{json .HostConfig.CapDrop}}')" = '["ALL"]' ] || fail "CapDrop is not [ALL]: $(insp '{{json .HostConfig.CapDrop}}')"
[ "$(insp '{{json .HostConfig.CapAdd}}')" = null ] || fail "CapAdd is not empty"
insp '{{json .HostConfig.SecurityOpt}}' | grep -q 'no-new-privileges' || fail "no-new-privileges missing"
[ "$(insp '{{.Config.User}}')" = 65532:65532 ] || fail "user is not 65532:65532"
[ "$(insp '{{.HostConfig.PidsLimit}}')" = 256 ] || fail "pids_limit is not 256"
[ "$(insp '{{.HostConfig.Memory}}')" = 134217728 ] || fail "mem_limit is not 128m"
[ "$(insp '{{.HostConfig.MemorySwap}}')" = 134217728 ] || fail "memswap_limit is not 128m"
[ "$(insp '{{.HostConfig.NanoCpus}}')" = 1000000000 ] || fail "cpus is not 1.0"
[ "$(insp '{{.HostConfig.Privileged}}')" = false ] || fail "container is privileged"
insp '{{json .Config.Env}}' | grep -q 'GOMEMLIMIT=100MiB' || fail "GOMEMLIMIT=100MiB missing"
[ "$(insp '{{.HostConfig.RestartPolicy.Name}}')" = unless-stopped ] || fail "restart policy"
ports="$(insp '{{json .HostConfig.PortBindings}}')"
grep -q '"HostIp":"127.0.0.1"' <<<"$ports" || fail "port is not bound to 127.0.0.1: $ports"
[ "$(grep -o HostIp <<<"$ports" | wc -l | tr -d ' ')" = 1 ] || fail "more than one published port: $ports"
[ "$(insp '{{index .HostConfig.Tmpfs "/tmp"}}')" = size=8m ] || fail "tmpfs /tmp is not exactly size=8m: $(insp '{{json .HostConfig.Tmpfs}}')"
[ "$(insp '{{.Config.StopTimeout}}')" = 75 ] || fail "stop_grace_period is not 75s"
hc="$(insp '{{json .Config.Healthcheck.Test}} {{.Config.Healthcheck.Interval}} {{.Config.Healthcheck.Timeout}} {{.Config.Healthcheck.StartPeriod}} {{.Config.Healthcheck.StartInterval}} {{.Config.Healthcheck.Retries}}')"
[ "$hc" = '["CMD","/safeftp","healthcheck"] 30s 3s 10s 2s 3' ] || fail "healthcheck differs: $hc"
note "hardening ok"

# 6. Client IP / X-Forwarded-For. Only the network gateway is trusted.
logs() { dc logs --no-log-prefix safeftp 2>&1; }
logged_ip() { # path -> ip logged for the access-log line of that path
	local p="$1" line=""
	for _ in $(seq 1 30); do
		line="$(logs | grep "\"path\":\"$p\"" | tail -1 || true)"
		[ -n "$line" ] && break
		sleep 1
	done
	[ -n "$line" ] || return 1
	sed -n 's/.*"ip":"\([^"]*\)".*/\1/p' <<<"$line"
}

# 6a. Host -> published port. The peer the app sees is the network gateway
# (userland proxy / NAT), which is trusted, so a forged XFF is honoured. This
# is the documented design: the host nginx OVERWRITES X-Forwarded-For with
# $remote_addr, so the internet can never inject it. Never publish the port
# beyond 127.0.0.1 or put a proxy in front that appends instead.
curl -sS -o /dev/null "$base/smoke-host-plain" || true
peer="$(logged_ip /smoke-host-plain)" || fail "no log line for host plain request"
curl -sS -o /dev/null -H "X-Forwarded-For: $FORGED" "$base/smoke-host-xff" || true
got="$(logged_ip /smoke-host-xff)" || fail "no log line for host XFF request"
if [ "$peer" = "$GATEWAY" ]; then
	[ "$got" = "$FORGED" ] || fail "peer is the trusted gateway but XFF was not honoured (logged $got)"
	note "host->published port: peer=$peer (trusted gateway), forged XFF honoured as designed (logged $got)"
else
	# The host peer must be the gateway (true on Linux and on OrbStack). If it
	# is not, every client collapses to one address and one rate-limit key.
	msg="host->published port reaches the app from $peer, not the gateway $GATEWAY: client IPs would collapse to one address"
	if [ "${CI:-}" = "true" ]; then fail "$msg"; fi
	note "WARNING: $msg (not failing locally; CI would)"
	[ "$got" = "$peer" ] || fail "peer $peer is not trusted but logged ip is $got"
fi

# 6b. Another container on the network (peer != gateway): XFF must be ignored.
netname="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}' "$cid")"
docker run --rm --network "$netname" "$CURL" -sS -o /dev/null -H "X-Forwarded-For: $FORGED" http://safeftp:5803/smoke-peer-xff || true
got="$(logged_ip /smoke-peer-xff)" || fail "no log line for peer XFF request"
[ -n "$got" ] || fail "empty ip"
[ "$got" != "$FORGED" ] || fail "forged XFF honoured from a non-gateway peer"
[ "$got" != "$GATEWAY" ] || fail "non-gateway peer logged as the gateway"
case "$got" in 172.30.53.*) ;; *) fail "peer ip $got is not in 172.30.53.0/24" ;; esac
note "non-gateway peer: forged XFF ignored (logged $got)"

# 7. No WARN about a writable data source.
if logs | grep -q 'writable'; then
	fail "the app warned about a writable data source: $(logs | grep writable | head -1)"
fi

# 8. Restart regression: down (keeping volumes) then up must come back healthy
# with the cache persisted (an upgrade path).
# A marker file written into the cache volume before `down` must survive it, as proof that the volume
# (and not just the app's own cache files) is kept.
marker=smoke-restart-marker
docker run --rm --volumes-from "$cid" --user 65532:65532 "$BUSYBOX" sh -c "echo persisted-$$ >/var/cache/safeftp/$marker" || fail "could not write the restart marker into the cache volume"
dc down --remove-orphans >/dev/null 2>&1 || fail "docker compose down failed"
dc up -d >/dev/null || fail "second docker compose up failed"
cid="$(dc ps -q safeftp)"
[ -n "$cid" ] || fail "no container id after restart"
wait_healthy
wait_sums
got_marker="$(docker run --rm --volumes-from "$cid" --user 65532:65532 "$BUSYBOX" sh -c "cat /var/cache/safeftp/$marker" 2>&1 || true)"
[ "$got_marker" = "persisted-$$" ] || fail "restart marker did not survive down/up (got: $got_marker)"
cache_files="$(docker run --rm --volumes-from "$cid" --user 65532:65532 "$BUSYBOX" sh -c "find /var/cache/safeftp -type f ! -name $marker | wc -l")"
[ "$cache_files" -gt 0 ] || fail "cache volume is empty after down/up (no persisted files)"
# L-01: the ETag key lives in the cache volume, so the download ETag survives down/up.
etag2="$(curl -sS --max-time 30 -I "$url" | sed -n 's/^[Ee][Tt]ag: *\(.*[^[:space:]]\)[[:space:]]*$/\1/p' | head -1)"
[ "$etag2" = "$etag1" ] || fail "download ETag changed across down/up: $etag1 -> $etag2"
note "restart ok ($cache_files cache files persisted)"

note "OK"
