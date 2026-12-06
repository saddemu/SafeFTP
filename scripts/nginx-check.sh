#!/usr/bin/env bash
# Usage: scripts/nginx-check.sh
# Checks examples/nginx.conf.example for real: `nginx -t`, then nginx (a
# digest-pinned container) in front of the app container on the compose
# network, asserting streaming behaviour (no temp-file spooling for a 50 MB
# download, Range 206, 405 for POST, no compression of downloads, no search
# terms in the nginx access log, X-Forwarded-For overwritten), plus static
# policy on the example (no HSTS, XFF overwritten, send_timeout <= 60s and an
# active limit_conn).
# Everything lives in a mktemp dir (copy of the example with the upstream
# rewritten, self-signed cert, fixtures) and is removed by a trap; the example
# itself is never edited. Skips without Docker unless CI=true.
# Env: SAFEFTP_NGINX_PORT host port for nginx TLS (default 8443);
#      SAFEFTP_NGINX_EXAMPLE nginx config to test (default the shipped
#      example; used to prove the checks can fail);
#      SAFEFTP_SMOKE_NOBUILD=1 reuses an existing safeftp:dev image.
# The temp copies differ from the shipped files in two ways, for the stalled
# client check (step 12): send_timeout is STALL_TIMEOUT seconds and the app
# allows one download per address.
set -euo pipefail

fail() { echo "nginx-check: FAIL: $*" >&2; exit 1; }
note() { echo "nginx-check: $*"; }

if ! docker info >/dev/null 2>&1; then
	if [ "${CI:-}" = "true" ]; then
		fail "Docker is required in CI"
	fi
	echo "nginx-check skipped: Docker is not available"
	exit 0
fi

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
example="${SAFEFTP_NGINX_EXAMPLE:-$repo/examples/nginx.conf.example}"
[ -f "$example" ] || fail "nginx example not found: $example"
[ -f "$repo/compose.yaml" ] || fail "compose.yaml not found in $repo"

# Pinned images: nginx stable-alpine and alpine/openssl (self-signed cert).
NGINX='nginx:stable-alpine@sha256:8eb04fe3b385090e9aa02961f77398ad09b6bf33ab07f6669a5bb7acce22c0d3'
OPENSSL='alpine/openssl@sha256:b5d60ce9b9a318fa4efda9b0cd2111fa1e536342072885e8e2ce37c40f653ed9'
CURL='curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69'
APP_IP=172.30.53.20
NGINX_IP=172.30.53.10
FORGED=203.0.113.9
HOST=files.example.com
STALL_IP=172.30.53.30
STALL_TIMEOUT=5
stall="safeftp-nginx-stall-$$"
port="${SAFEFTP_NGINX_PORT:-8443}"
proj="safeftp-nginx-$$-$(date +%s)"
tmp="$(mktemp -d)"
export COMPOSE_PROJECT_NAME="$proj"
dc() { docker compose -p "$proj" --project-directory "$tmp" -f "$tmp/compose.yaml" -f "$tmp/compose.override.yaml" "$@"; }

cleanup() {
	set +e
	docker rm -f "$stall" >/dev/null 2>&1
	dc down -v --remove-orphans >/dev/null 2>&1
	rm -rf "$tmp"
}
trap cleanup EXIT

# bounded SECS CMD...: runs CMD and kills it after SECS seconds (no timeout(1)
# on macOS). The watchdog's output goes to /dev/null so a $(...) around a
# bounded command does not wait for the watchdog's sleep.
bounded() {
	local secs="$1" pid dog rc=0
	shift
	"$@" &
	pid=$!
	(sleep "$secs" && kill "$pid" 2>/dev/null) >/dev/null 2>&1 &
	dog=$!
	wait "$pid" || rc=$?
	kill "$dog" 2>/dev/null
	wait "$dog" 2>/dev/null
	return "$rc"
}

sha256_of() { { sha256sum "$1" 2>/dev/null || shasum -a 256 "$1"; } | cut -d' ' -f1; }

docker pull -q "$NGINX" >/dev/null
docker pull -q "$OPENSSL" >/dev/null
docker pull -q "$CURL" >/dev/null

# Self-signed certificate, in the temp dir only.
mkdir -p "$tmp/certs"
docker run --rm --user "$(id -u):$(id -g)" -v "$tmp/certs:/out" "$OPENSSL" \
	req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$HOST" \
	-addext "subjectAltName=DNS:$HOST" \
	-keyout /out/key.pem -out /out/cert.pem >/dev/null 2>&1 || fail "certificate generation failed"
chmod 0644 "$tmp/certs/cert.pem"
chmod 0600 "$tmp/certs/key.pem"

# Copy of the example with the upstream pointed at the app's fixed address.
grep -q '^[[:space:]]*server 127\.0\.0\.1:5803;' "$example" || fail "example must contain 'server 127.0.0.1:5803;' in its upstream"
# Also enables the commented ACME http-01 location (temp copy only) so its
# precedence over the port-80 redirect can be tested live.
sed -e "s/^\([[:space:]]*server \)127\.0\.0\.1:5803;/\1$APP_IP:5803;/" \
	-e '/^    # location \^~ \/\.well-known\/acme-challenge\//,/^    # }/ s/^    # /    /' "$example" >"$tmp/nginx.conf"
grep -q '^    location \^~ /\.well-known/acme-challenge/ {' "$tmp/nginx.conf" || fail "example lacks the commented ACME location block"
grep -q "server $APP_IP:5803;" "$tmp/nginx.conf" || fail "upstream rewrite failed"
# Step 12 needs a short send_timeout (temp copy only; the static check above
# applies to the example itself).
sed -i.bak "s/^\([[:space:]]*send_timeout\) [^;]*;/\1 ${STALL_TIMEOUT}s;/" "$tmp/nginx.conf"
rm -f "$tmp/nginx.conf.bak"
grep -q "^[[:space:]]*send_timeout ${STALL_TIMEOUT}s;" "$tmp/nginx.conf" || fail "send_timeout rewrite failed"
chmod 0644 "$tmp/nginx.conf"

SSLMOUNTS=(-v "$tmp/nginx.conf:/etc/nginx/conf.d/default.conf:ro"
	-v "$tmp/certs/cert.pem:/etc/ssl/certs/files.example.com.pem:ro"
	-v "$tmp/certs/key.pem:/etc/ssl/private/files.example.com.key:ro")

# 1. nginx -t.
out="$(docker run --rm "${SSLMOUNTS[@]}" "$NGINX" nginx -t 2>&1)" || fail "nginx -t failed: $out"
grep -q 'test is successful' <<<"$out" || fail "nginx -t did not report success: $out"
note "nginx -t ok"

# 2. Static policy on the example (comments stripped).
active="$(grep -v '^[[:space:]]*#' "$example" | sed 's/[[:space:]]#.*$//')"
if grep -qi 'strict-transport-security' <<<"$active"; then fail "example must not add HSTS (the app emits it)"; fi
# X-Forwarded-For must be overwritten, never appended (the live check below
# cannot tell the two apart because the app walks XFF right to left).
grep -Fq 'proxy_set_header X-Forwarded-For $remote_addr;' <<<"$active" || fail "example must contain 'proxy_set_header X-Forwarded-For \$remote_addr;'"
if grep -q 'proxy_add_x_forwarded_for' <<<"$active"; then fail "example must not use \$proxy_add_x_forwarded_for (append)"; fi
# M-01: send_timeout is how long a client that accepts no data keeps its
# download slot; every occurrence must be at most 60 s. A per-client
# limit_conn must be active.
nginx_seconds() {
	local v="$1" total=0 n u
	[[ "$v" =~ ^([0-9]+(ms|s|m|h|d|w|M|y)?)+$ ]] || return 1
	while [[ "$v" =~ ^([0-9]+)(ms|s|m|h|d|w|M|y)?(.*)$ ]]; do
		n=$((10#${BASH_REMATCH[1]}))
		u="${BASH_REMATCH[2]}"
		v="${BASH_REMATCH[3]}"
		case "$u" in
		ms) total=$((total + (n + 999) / 1000)) ;;
		'' | s) total=$((total + n)) ;;
		m) total=$((total + n * 60)) ;;
		h) total=$((total + n * 3600)) ;;
		d) total=$((total + n * 86400)) ;;
		w) total=$((total + n * 604800)) ;;
		M) total=$((total + n * 2592000)) ;;
		y) total=$((total + n * 31536000)) ;;
		esac
	done
	echo "$total"
}
send_timeouts="$(grep -Eo '(^|[^_[:alnum:]])send_timeout[[:space:]]+[^;[:space:]]+' <<<"$active" | sed 's/.*send_timeout[[:space:]]*//' || true)"
[ -n "$send_timeouts" ] || fail "example must set send_timeout (at most 60s)"
for v in $send_timeouts; do
	secs="$(nginx_seconds "$v")" || fail "cannot parse send_timeout $v"
	[ "$secs" -le 60 ] || fail "send_timeout $v is longer than 60s: a stalled client would hold a download slot that long"
done
grep -Eq '(^|[;{[:space:]])limit_conn_zone[[:space:]]+[^;]+zone=[A-Za-z0-9_]+:[0-9]+[kKmM];' <<<"$active" || fail "example must define an active limit_conn_zone"
grep -Eq '(^|[;{[:space:]])limit_conn[[:space:]]+[A-Za-z0-9_]+[[:space:]]+[0-9]+;' <<<"$active" || fail "example must apply an active limit_conn"
note "static policy ok (send_timeout <= 60s, limit_conn active)"

# Fixture tree, readable by uid 65532.
data="$tmp/data"
mkdir -p "$data/linux" "$data/media"
head -c 52428800 /dev/urandom >"$data/linux/big50.bin"
printf 'hello nginx\n' >"$data/linux/hello.txt"
chmod -R a+rX "$data"
chmod 0755 "$tmp"
want50="$(sha256_of "$data/linux/big50.bin")"

# App config: container example, but trusting only the nginx container.
cp "$repo/examples/config.container.yaml" "$tmp/config.yaml"
sed -i.bak "s#^trusted_proxies: .*#trusted_proxies: [\"$NGINX_IP/32\"]#" "$tmp/config.yaml"
rm -f "$tmp/config.yaml.bak"
grep -q "^trusted_proxies: \\[\"$NGINX_IP/32\"\\]" "$tmp/config.yaml" || fail "trusted_proxies rewrite failed"
# One download per address, so the stalled client of step 12 holds it.
printf 'limits:\n  downloads_per_ip: 1\n' >>"$tmp/config.yaml"
chmod 0644 "$tmp/config.yaml"

if [ "${SAFEFTP_SMOKE_NOBUILD:-}" != "1" ]; then
	(cd "$repo" && make image) >/dev/null || fail "make image failed"
fi

cp "$repo/compose.yaml" "$tmp/compose.yaml"
cat >"$tmp/compose.override.yaml" <<YAML
services:
  safeftp:
    image: safeftp:dev
    build: !reset null
    pull_policy: never
    ports: !override []
    volumes:
      - "$data/linux:/data/iso:ro"
      - "$data/media:/data/media:ro"
    networks: !override
      safeftp:
        ipv4_address: $APP_IP
  nginx:
    image: $NGINX
    pull_policy: never
    depends_on:
      safeftp:
        condition: service_healthy
    ports:
      - "127.0.0.1:$port:443"
    volumes:
      - "$tmp/nginx.conf:/etc/nginx/conf.d/default.conf:ro"
      - "$tmp/certs/cert.pem:/etc/ssl/certs/files.example.com.pem:ro"
      - "$tmp/certs/key.pem:/etc/ssl/private/files.example.com.key:ro"
    networks:
      safeftp:
        ipv4_address: $NGINX_IP
YAML

# Let the fixture age past the hasher's racily-clean window.
sleep 4

dc config -q || fail "docker compose config failed"
dc up -d >/dev/null || { dc logs --no-log-prefix >&2 || true; fail "docker compose up failed"; }
app="$(dc ps -q safeftp)"
ngx="$(dc ps -q nginx)"
[ -n "$app" ] && [ -n "$ngx" ] || fail "missing container id"

base="https://$HOST:$port"
cu() { curl -sS -k --resolve "$HOST:$port:127.0.0.1" "$@"; }

ready=""
for _ in $(seq 1 60); do
	if [ "$(cu -o /dev/null -w '%{http_code}' "$base/" 2>/dev/null || true)" = 200 ]; then ready=1; break; fi
	[ "$(docker inspect -f '{{.State.Running}}' "$ngx")" = true ] || { dc logs --no-log-prefix nginx >&2 || true; fail "nginx exited"; }
	sleep 1
done
[ -n "$ready" ] || { dc logs --no-log-prefix >&2 || true; fail "GET / through nginx not 200 after 60 s"; }
note "nginx in front of the app, GET / 200"

ngx_exec() { docker exec "$ngx" "$@"; }
proxy_temp=/var/cache/nginx/proxy_temp
ngx_exec test -d "$proxy_temp" || fail "$proxy_temp does not exist in the nginx container"
# nginx creates numbered subdirectories (and unlinks the files) as soon as it
# spools a response, so any entry below proxy_temp proves spooling happened.
temp_count() { ngx_exec sh -c "find $proxy_temp -mindepth 1 | wc -l" | tr -d ' \r'; }
[ "$(temp_count)" = 0 ] || fail "proxy_temp not empty before the test"

# 3. Headers: HSTS exactly once (app), none added by nginx.
hdr="$(cu -D - -o /dev/null "$base/")"
[ "$(grep -ci '^Strict-Transport-Security:' <<<"$hdr")" = 1 ] || fail "expected exactly one HSTS header: $hdr"
grep -qi '^Content-Security-Policy:' <<<"$hdr" || fail "CSP lost through nginx"
note "headers ok (single HSTS)"

# 4. SHA256SUMS ready, so the 50 MB file is fully known to the app.
sums=""
for _ in $(seq 1 120); do
	c="$(cu -o /dev/null -w '%{http_code}' "$base/-/sums/iso/linux/SHA256SUMS")"
	[ "$c" = 200 ] && { sums=1; break; }
	sleep 1
done
[ -n "$sums" ] || fail "SHA256SUMS not 200 after 120 s"

# 5. Stream 50 MB, rate-limited so nginx would spill to proxy_temp if it
# buffered; sample the directory while the transfer is alive.
url="$base/iso/linux/big50.bin"
# The slow client runs inside the compose network: from the host, OrbStack/Docker
# port forwarding absorbs tens of MB and would hide spooling.
mkdir -p "$tmp/out"
chmod 0777 "$tmp/out"
netname="$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}' "$ngx")"
docker run --rm --network "$netname" -v "$tmp/out:/out" "$CURL" -sS -k --http1.1 --limit-rate 5M \
	--resolve "$HOST:443:$NGINX_IP" -o /out/big50.out "https://$HOST/iso/linux/big50.bin" &
cpid=$!
max=0
while kill -0 "$cpid" 2>/dev/null; do
	n="$(temp_count)"
	[ "$n" -gt "$max" ] && max="$n"
	sleep 0.2
done
wait "$cpid" || fail "50 MB download through nginx failed"
[ "$max" = 0 ] || fail "nginx spooled to proxy_temp during the download ($max files)"
[ "$(temp_count)" = 0 ] || fail "proxy_temp not empty after the download"
[ "$(sha256_of "$tmp/out/big50.out")" = "$want50" ] || fail "50 MB download sha256 differs"
note "50 MB streamed, sha256 matches, proxy_temp empty (max $max files during transfer)"

# 6. Range / If-Range pass-through.
rh="$(cu -D - -o "$tmp/range.out" -H 'Range: bytes=10-19' "$url")"
grep -q '^HTTP/[0-9.]* 206' <<<"$rh" || fail "Range not 206: $rh"
grep -qi '^Content-Range: bytes 10-19/52428800' <<<"$rh" || fail "Content-Range wrong: $rh"
[ "$(wc -c <"$tmp/range.out" | tr -d ' ')" = 10 ] || fail "Range body size"
[ "$(head -c 20 "$data/linux/big50.bin" | tail -c 10 | od -An -tx1 | tr -d ' \n')" = "$(od -An -tx1 <"$tmp/range.out" | tr -d ' \n')" ] || fail "Range body bytes differ"
note "Range 206 ok"

# 6b. HEAD through nginx: headers only (Content-Length of the file, no body); If-Range with the
# matching ETag keeps the 206, a stale validator falls back to the full 200 body.
hh="$(cu -I "$url")"
grep -q '^HTTP/[0-9.]* 200' <<<"$hh" || fail "HEAD through nginx not 200: $hh"
grep -qi '^Content-Length: 52428800' <<<"$hh" || fail "HEAD Content-Length wrong: $hh"
[ "$(cu -I -o /dev/null -w '%{size_download}' "$url")" = 0 ] || fail "HEAD returned a body"
etag="$(sed -n 's/^[Ee][Tt]ag: *\(.*[^[:space:]]\)[[:space:]]*$/\1/p' <<<"$hh" | head -1)"
[ -n "$etag" ] || fail "HEAD response has no ETag: $hh"
irh="$(cu -D - -o "$tmp/ifrange.out" -H 'Range: bytes=10-19' -H "If-Range: $etag" "$url")"
grep -q '^HTTP/[0-9.]* 206' <<<"$irh" || fail "If-Range with the matching ETag not 206: $irh"
[ "$(wc -c <"$tmp/ifrange.out" | tr -d ' ')" = 10 ] || fail "If-Range 206 body size"
irs="$(cu -D - -o /dev/null -w 'SIZE=%{size_download}\n' -H 'Range: bytes=10-19' -H 'If-Range: "stale-etag"' "$url")"
grep -q '^HTTP/[0-9.]* 200' <<<"$irs" || fail "If-Range with a stale ETag not 200: $irs"
grep -q '^SIZE=52428800$' <<<"$irs" || fail "If-Range with a stale ETag did not send the full body: $irs"
note "HEAD and If-Range (match 206, stale 200) ok"

# 7. POST is refused by nginx itself with 405.
ph="$(cu -D - -o /dev/null -X POST -d x=1 "$base/iso/linux/hello.txt")"
grep -q '^HTTP/[0-9.]* 405' <<<"$ph" || fail "POST not 405: $ph"
grep -qi '^Allow: GET, HEAD' <<<"$ph" || fail "POST 405 lacks Allow: GET, HEAD: $ph"
grep -qi '^Server: nginx' <<<"$ph" || fail "POST 405 did not come from nginx: $ph"
note "POST 405 from nginx"

# 8. A gzip-accepting download is not compressed (no Content-Encoding).
gh="$(cu -D - -o /dev/null -H 'Accept-Encoding: gzip, br' "$base/iso/linux/hello.txt")"
grep -q '^HTTP/[0-9.]* 200' <<<"$gh" || fail "gzip-accepting download not 200: $gh"
if grep -qi '^Content-Encoding:' <<<"$gh"; then fail "download was compressed: $gh"; fi
note "no Content-Encoding on downloads"

# 9. Search terms never reach the nginx access log.
cu -o /dev/null "$base/-/search?q=secretterm" || true
cu -o /dev/null "$base/-/api/search?q=secretterm" || true
cu -o /dev/null "$base/iso/linux/hello.txt?probe=logcheck" || true
ph2="$(cu -D - -o /dev/null -X POST -d x=1 "$base/-/search?q=leakterm")"
grep -q '^HTTP/[0-9.]* 405' <<<"$ph2" || fail "POST /-/search not 405: $ph2"
log=""
for _ in $(seq 1 20); do
	log="$(ngx_exec cat /var/log/nginx/safeftp.access.log 2>/dev/null || true)"
	grep -q 'GET /-/api/search"' <<<"$log" && grep -q 'probe=logcheck' <<<"$log" && break
	sleep 0.5
done
# Positive controls: the log works, ordinary query strings are logged, and both search routes are logged by path only.
grep -q 'probe=logcheck' <<<"$log" || fail "control request missing from the access log (is it written to /var/log/nginx/safeftp.access.log?)"
grep -q 'GET /-/search"' <<<"$log" || fail "search request not logged by path only: $log"
grep -q 'GET /-/api/search"' <<<"$log" || fail "api search request not logged by path only: $log"
if grep -q 'secretterm' <<<"$log"; then fail "search term leaked into the nginx access log"; fi
if grep -Eq '/-/(api/)?search[^ ]*[?]' <<<"$log"; then fail "search line contains a query string"; fi
if ngx_exec sh -c 'cat /var/log/nginx/safeftp.*.log' 2>/dev/null | grep -q 'q='; then fail "q= found in an nginx log file"; fi
if ngx_exec sh -c 'cat /var/log/nginx/safeftp.*.log' | grep -q 'leakterm'; then fail "leakterm (POST search) leaked into an nginx log file"; fi
if docker logs "$ngx" 2>&1 | grep -Eq 'secretterm|leakterm'; then fail "search term leaked into nginx stdout/stderr"; fi
note "search access-log lines carry no query"

# 10. Port 80: redirect keeps path and query and never echoes Host; the ACME
# location (enabled in the temp copy) wins over the redirect.
ngx_exec mkdir -p /var/www/acme/.well-known/acme-challenge
ngx_exec sh -c 'printf tokenvalue >/var/www/acme/.well-known/acme-challenge/tok'
h80() { docker run --rm --network "$netname" "$CURL" -sS "$@"; }
rd="$(h80 -D - -o /dev/null -H 'Host: evil.example.net' "http://$NGINX_IP/some/path?x=1")"
grep -q '^HTTP/[0-9.]* 301' <<<"$rd" || fail "port 80 not 301: $rd"
grep -qi '^Location: https://files\.example\.com/some/path?x=1' <<<"$rd" || fail "redirect Location wrong: $rd"
ac="$(h80 -w '\n%{http_code}' "http://$NGINX_IP/.well-known/acme-challenge/tok")"
[ "$ac" = "$(printf 'tokenvalue\n200')" ] || fail "ACME token not served with 200 over port 80: $ac"
note "port 80 redirect and ACME exception ok"

# 11. Client IP: the app trusts only nginx, nginx overwrites XFF.
logs() { dc logs --no-log-prefix safeftp 2>&1; }
cu -o /dev/null -H "X-Forwarded-For: $FORGED" "$base/xff-probe" || true
line=""
for _ in $(seq 1 30); do
	line="$(logs | grep '"path":"/xff-probe"' | tail -1 || true)"
	[ -n "$line" ] && break
	sleep 1
done
[ -n "$line" ] || fail "no app log line for the XFF probe"
got="$(sed -n 's/.*"ip":"\([^"]*\)".*/\1/p' <<<"$line")"
[ -n "$got" ] || fail "no ip in app log line: $line"
[ "$got" != "$FORGED" ] || fail "forged X-Forwarded-For reached the app through nginx"
nginx_ip="$(ngx_exec grep 'xff-probe' /var/log/nginx/safeftp.access.log | tail -1 | cut -d' ' -f1)"
[ "$got" = "$nginx_ip" ] || fail "app logged $got but nginx saw the client as $nginx_ip"
note "client ip $got (nginx's \$remote_addr), forged XFF overwritten"

# 12. Stalled client (M-01): a client that requests the 50 MB file and then
# stops reading (its openssl output goes to a pipe nobody reads, so its TCP
# window closes) holds its one download slot only until nginx's send_timeout
# drops it. Probes from the same address are HEAD requests (they take a
# download slot too): 429 while the stall holds it, 200 once it is freed.
# This is a Linux TCP stack (nginx in a container); see the README caveat
# for BSD/macOS hosts.
probe_code() {
	bounded 20 docker exec "$stall" sh -c "printf 'HEAD /iso/linux/hello.txt HTTP/1.1\r\nHost: $HOST\r\nConnection: close\r\n\r\n' | openssl s_client -quiet -connect $NGINX_IP:443 -servername $HOST 2>/dev/null | head -1" 2>/dev/null |
		sed -n 's#^HTTP/1\.1 \([0-9][0-9]*\).*#\1#p'
}
bounded 60 docker run -d --rm --name "$stall" --network "$netname" --ip "$STALL_IP" --entrypoint sh "$OPENSSL" \
	-c "(printf 'GET /iso/linux/big50.bin HTTP/1.1\r\nHost: $HOST\r\n\r\n'; sleep 600) | openssl s_client -quiet -connect $NGINX_IP:443 -servername $HOST 2>/dev/null | sleep 600" >/dev/null ||
	fail "could not start the stalled client"
held=""
code=""
for _ in $(seq 1 40); do
	code="$(probe_code || true)"
	[ -n "$code" ] || fail "stall check: probe failed (stalled client container gone?)"
	[ "$code" = 429 ] && { held=1; break; }
	sleep 0.25
done
[ -n "$held" ] || fail "the stalled client never held its download slot (last probe: ${code:-none})"
t0="$(date +%s)"
freed=""
for _ in $(seq 1 80); do
	code="$(probe_code || true)"
	[ -n "$code" ] || fail "stall check: probe failed (stalled client container gone?)"
	[ "$code" = 200 ] && { freed=1; break; }
	sleep 0.5
done
t1="$(date +%s)"
[ -n "$freed" ] || fail "download slot of a stalled client not freed (send_timeout ${STALL_TIMEOUT}s; last probe: ${code:-none})"
[ $((t1 - t0)) -le $((STALL_TIMEOUT + 15)) ] || fail "stalled client's slot freed only after $((t1 - t0)) s (send_timeout ${STALL_TIMEOUT}s)"
[ "$(bounded 20 docker inspect -f '{{.State.Running}}' "$stall")" = true ] || fail "the stalled client exited: the slot must be freed by nginx, not by the client"
docker rm -f "$stall" >/dev/null 2>&1 || true
note "stalled client dropped by send_timeout ${STALL_TIMEOUT}s: slot freed after $((t1 - t0)) s"

note "OK"
