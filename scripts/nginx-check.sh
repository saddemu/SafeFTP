#!/usr/bin/env bash
# Usage: scripts/nginx-check.sh
# Checks examples/nginx.conf.example for real: `nginx -t`, then nginx (a
# digest-pinned container) in front of the app container on the compose
# network, asserting streaming behaviour (no temp-file spooling for a 50 MB
# download, Range 206, 405 for POST, no compression of downloads, no search
# terms in the nginx access log, X-Forwarded-For overwritten).
# Everything lives in a mktemp dir (copy of the example with the upstream
# rewritten, self-signed cert, fixtures) and is removed by a trap; the example
# itself is never edited. Skips without Docker unless CI=true.
# Env: SAFEFTP_NGINX_PORT host port for nginx TLS (default 8443);
#      SAFEFTP_NGINX_EXAMPLE nginx config to test (default the shipped
#      example; used to prove the checks can fail);
#      SAFEFTP_SMOKE_NOBUILD=1 reuses an existing safeftp:dev image.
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
port="${SAFEFTP_NGINX_PORT:-8443}"
proj="safeftp-nginx-$$-$(date +%s)"
tmp="$(mktemp -d)"
export COMPOSE_PROJECT_NAME="$proj"
dc() { docker compose -p "$proj" --project-directory "$tmp" -f "$tmp/compose.yaml" -f "$tmp/compose.override.yaml" "$@"; }

cleanup() {
	set +e
	dc down -v --remove-orphans >/dev/null 2>&1
	rm -rf "$tmp"
}
trap cleanup EXIT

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

note "OK"
