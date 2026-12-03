#!/usr/bin/env bash
# Usage: scripts/image-check.sh <image>
# Asserts the image is exactly the pinned distroless base layers plus TWO extra
# layers: one holding a single regular file /safeftp (0755, 0:0), one holding
# only the empty directory /var/cache/safeftp (0700, 65532:65532); runs as 65532:65532
# with entrypoint ["/safeftp"] and healthcheck CMD /safeftp healthcheck, and that `version` works (only when the image arch equals the host arch). Skips without Docker unless CI=true.
set -euo pipefail

image="${1:?usage: image-check.sh <image>}"
fail() { echo "image-check: $*" >&2; exit 1; }

if ! docker info >/dev/null 2>&1; then
	if [ "${CI:-}" = "true" ]; then
		fail "Docker is required in CI"
	fi
	echo "image-check skipped: Docker is not available"
	exit 0
fi

# Must match the runtime FROM in the Dockerfile.
base_ref="$(sed -n 's/^FROM \(gcr.io\/distroless\/static-debian12:nonroot@sha256:[0-9a-f]*\).*/\1/p' Dockerfile | tail -1)"
[ -n "$base_ref" ] || fail "cannot find the pinned distroless base in Dockerfile"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

sha256_stdin() { if command -v sha256sum >/dev/null; then sha256sum | cut -d' ' -f1; else shasum -a 256 | cut -d' ' -f1; fi; }

# The base layers depend on the image's architecture, so compare against the same platform's base.
arch="$(docker image inspect --format '{{.Architecture}}' "$image")"
case "$arch" in amd64|arm64) ;; *) fail "unsupported image architecture '$arch'" ;; esac
# Read the base's diff_ids for that platform straight from the registry (no pull, so the host arch is irrelevant).
docker buildx imagetools inspect "$base_ref" --format '{{json .Image}}' |
	jq -er --arg p "linux/$arch" '.[$p].rootfs.diff_ids[]' >"$tmp/base.layers"
fmt='{{range .RootFS.Layers}}{{.}}{{"\n"}}{{end}}'
docker image inspect --format "$fmt" "$image" | sed '/^$/d' >"$tmp/img.layers"

nbase="$(wc -l <"$tmp/base.layers" | tr -d ' ')"
nimg="$(wc -l <"$tmp/img.layers" | tr -d ' ')"
[ "$nbase" -gt 0 ] || fail "base has no layers"
[ "$nimg" -eq $((nbase + 2)) ] || fail "image has $nimg layers, want base ($nbase) + 2"
head -n "$nbase" "$tmp/img.layers" | cmp -s - "$tmp/base.layers" || fail "image layers 1..$nbase differ from the pinned base layers"
bin_layer="$(sed -n "$((nbase + 1))p" "$tmp/img.layers")"
cache_layer="$(sed -n "$((nbase + 2))p" "$tmp/img.layers")"

# Locate each extra layer's blob by its uncompressed digest (diff_id).
docker image save "$image" -o "$tmp/img.tar"
mkdir "$tmp/x"
tar -xf "$tmp/img.tar" -C "$tmp/x"
for b in "$tmp"/x/blobs/sha256/*; do
	if gzip -t "$b" 2>/dev/null; then
		d="$(gzip -dc "$b" | sha256_stdin)"
	else
		d="$(sha256_stdin <"$b")"
	fi
	for want in bin cache; do
		ref="$bin_layer"; [ "$want" = cache ] && ref="$cache_layer"
		if [ "sha256:$d" = "$ref" ]; then
			if gzip -t "$b" 2>/dev/null; then gzip -dc "$b" >"$tmp/$want.tar"; else cp "$b" "$tmp/$want.tar"; fi
		fi
	done
done
[ -f "$tmp/bin.tar" ] || fail "binary layer $bin_layer not found among readable blobs"
[ -f "$tmp/cache.tar" ] || fail "cache layer $cache_layer not found among readable blobs"

# uid/gid: GNU tar prints "uid/gid" in field 2; bsdtar prints "links uid gid" in fields 2-4.
owner_of() { tar --numeric-owner -tvf "$1" | awk '{ if ($2 ~ /\//) print $2; else print $3 "/" $4 }'; }

# Layer 1: exactly one regular file 'safeftp', 0755, 0:0. Any tar read error is fatal.
names="$(tar -tf "$tmp/bin.tar")"
[ "$names" = "safeftp" ] || fail "binary layer must contain exactly 'safeftp', got: $names"
listing="$(tar -tvf "$tmp/bin.tar")"
case "$listing" in
	-rwxr-xr-x*) ;;
	*) fail "safeftp must be a regular file with mode 0755, got: $listing" ;;
esac
owner="$(owner_of "$tmp/bin.tar")"
[ "$owner" = "0/0" ] || fail "safeftp must be owned by uid 0 and gid 0, got: $owner"

# Layer 2: the EMPTY directory var/cache/safeftp (0700, 65532:65532). COPY also
# emits its parent directories var/ and var/cache/, which must be plain root
# 0755 directories; nothing else (no files, no children) is allowed.
names="$(tar -tf "$tmp/cache.tar")"
want_names="$(printf 'var/\nvar/cache/\nvar/cache/safeftp/')"
[ "$names" = "$want_names" ] || fail "cache layer must contain exactly var/, var/cache/, var/cache/safeftp/, got: $names"
listing="$(tar --numeric-owner -tvf "$tmp/cache.tar")"
perms="$(awk '{print substr($1,1,10)}' <<<"$listing" | paste -sd' ' -)"
[ "$perms" = "drwxr-xr-x drwxr-xr-x drwx------" ] || fail "cache layer modes must be 0755 0755 0700, got: $perms"
owners="$(owner_of "$tmp/cache.tar" | paste -sd' ' -)"
[ "$owners" = "0/0 0/0 65532/65532" ] || fail "cache layer owners must be 0/0 0/0 65532/65532, got: $owners"

user="$(docker image inspect --format '{{.Config.User}}' "$image")"
[ "$user" = "65532:65532" ] || fail "User = '$user', want 65532:65532"

ep="$(docker image inspect --format '{{json .Config.Entrypoint}}' "$image")"
[ "$ep" = '["/safeftp"]' ] || fail "Entrypoint = $ep, want [\"/safeftp\"]"
hc="$(docker image inspect --format '{{json .Config.Healthcheck.Test}}' "$image")"
[ "$hc" = '["CMD","/safeftp","healthcheck"]' ] || fail "Healthcheck.Test = $hc, want [\"CMD\",\"/safeftp\",\"healthcheck\"]"

# Running the binary needs a matching host architecture (no emulation is assumed).
host_arch="$(docker version --format '{{.Server.Arch}}')"
case "$host_arch" in aarch64) host_arch=arm64 ;; x86_64) host_arch=amd64 ;; esac
if [ "$arch" != "$host_arch" ]; then
	echo "image-check: SKIP version smoke test (image $arch, host $host_arch)"
	echo "image-check: OK ($arch layers and user)"
	exit 0
fi
out="$(docker run --rm "$image" version)"
case "$out" in
	safeftp\ *) ;;
	*) fail "unexpected version output: $out" ;;
esac
echo "image-check: OK ($(head -1 <<<"$out"))"
