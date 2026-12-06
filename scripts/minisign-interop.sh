#!/usr/bin/env bash
# Real-binary interop check: start safeftp with a freshly generated unencrypted
# minisign key, download SHA256SUMS and SHA256SUMS.minisig over HTTP and verify
# them with the real `minisign` and coreutils (GNU or uutils) `sha256sum`. Key material stays in a
# temp dir and is never printed. Without the tools the script skips (exit 0)
# locally and fails when CI=true.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

missing() {
  if [ "${CI:-}" = "true" ]; then
    echo "minisign-interop: FAIL: $1" >&2
    exit 1
  fi
  echo "minisign-interop: SKIP: $1" >&2
  exit 0
}

command -v minisign >/dev/null 2>&1 || missing "minisign binary not installed"
command -v python3 >/dev/null 2>&1 || missing "python3 not installed"
command -v curl >/dev/null 2>&1 || missing "curl not installed"
sha256sum_bin=
for n in sha256sum gsha256sum; do
  if command -v "$n" >/dev/null 2>&1 && "$n" --version 2>/dev/null | grep -Eq 'GNU coreutils|uutils coreutils'; then
    sha256sum_bin=$n
    break
  fi
done
[ -n "$sha256sum_bin" ] || missing "GNU/uutils coreutils sha256sum not installed"
minisign -v

tmp=$(mktemp -d)
server_pid=
cleanup() {
  if [ -n "$server_pid" ]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

fixture=$tmp/fixture
mkdir -p "$fixture/sub" "$tmp/cache" "$tmp/out"
printf 'hello, world\n' >"$fixture/hello.txt"
printf 'two\n' >"$fixture/with space.txt"
printf 'x\n' >"$fixture/sub/x.txt"

minisign -G -W -p "$tmp/pub" -s "$tmp/sec" >/dev/null

(cd "$root" && go build -o "$tmp/safeftp" ./cmd/safeftp)
# The hasher skips files modified within 2 s of hashing ("racily clean"); the
# fixture was just written and ctime cannot be backdated, so let it age first.
sleep 3

# The config validator rejects port 0, so a free port is picked up front and the
# bind is the real arbiter: if another process took it in between, the server
# exits with "address already in use" and the start is retried on a new port.
pick_port() {
  python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}

start_server() {
  port=$(pick_port)
  cat >"$tmp/config.yaml" <<YAML
site_name: Interop
base_url: https://files.example.com
listen: 127.0.0.1:$port
cache_dir: $tmp/cache
sections:
  - name: docs
    sources:
      - name: main
        path: $fixture
signing:
  key_file: $tmp/sec
YAML
  "$tmp/safeftp" serve -config "$tmp/config.yaml" >"$tmp/server.log" 2>&1 &
  server_pid=$!
}

base=
ok=
code=
for attempt in 1 2 3 4 5; do
  start_server
  base=http://127.0.0.1:$port/-/sums/docs/main
  retry=
  for _ in $(seq 1 100); do
    if ! kill -0 "$server_pid" 2>/dev/null; then
      wait "$server_pid" 2>/dev/null || true
      server_pid=
      if grep -q 'address already in use' "$tmp/server.log"; then
        retry=1
        break
      fi
      echo "minisign-interop: FAIL: server exited early" >&2
      sed 's/^/  server: /' "$tmp/server.log" >&2
      exit 1
    fi
    code=$(curl -s --max-time 10 -o "$tmp/out/SHA256SUMS" -w '%{http_code}' "$base/SHA256SUMS" || true)
    if [ "$code" = 200 ]; then
      ok=1
      break
    fi
    sleep 0.2
  done
  [ -z "$retry" ] && break
done
[ -n "$ok" ] || { echo "minisign-interop: FAIL: SHA256SUMS not ready (last status ${code:-none})" >&2; exit 1; }

curl -sf --max-time 10 -o "$tmp/out/SHA256SUMS.minisig" "$base/SHA256SUMS.minisig"

verify_out=$(minisign -Vm "$tmp/out/SHA256SUMS" -p "$tmp/pub")
printf '%s\n' "$verify_out"
want_url="url:https://files.example.com/-/sums/docs/main/SHA256SUMS"
case "$verify_out" in
  *"$want_url"*) ;;
  *) echo "minisign-interop: FAIL: trusted comment lacks $want_url" >&2; exit 1 ;;
esac
# The checksums must match the files; run in the directory the sums describe.
# (no --strict: uutils support is not guaranteed; assert the exit code and OK lines.)
chk_out=$(cd "$fixture" && "$sha256sum_bin" -c "$tmp/out/SHA256SUMS")
printf '%s\n' "$chk_out"
if printf '%s\n' "$chk_out" | grep -v ': OK$' | grep -q .; then
  echo "minisign-interop: FAIL: sha256sum -c reported a non-OK line" >&2
  exit 1
fi
printf '%s\n' "$chk_out" | grep -q ': OK$' || { echo "minisign-interop: FAIL: no OK lines" >&2; exit 1; }

# A tampered SUMS must fail verification.
printf 'tamper\n' >>"$tmp/out/SHA256SUMS"
if minisign -Vm "$tmp/out/SHA256SUMS" -p "$tmp/pub" >/dev/null 2>&1; then
  echo "minisign-interop: FAIL: tampered SHA256SUMS verified" >&2
  exit 1
fi
echo "minisign-interop: OK"
