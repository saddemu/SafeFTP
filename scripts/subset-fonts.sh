#!/usr/bin/env bash
# Reproducibly builds the self-hosted JetBrains Mono subsets in web/fonts.
# Downloads the pinned release, verifies its sha256, subsets three weights and
# copies the licence. Nothing from the archive is executed.
set -euo pipefail

JBM_VERSION="2.304"
# The v2.304 release predates GitHub asset digests (the API reports null), so
# this is the sha256 of the release zip computed after a TLS download.
JBM_SHA256="6f6376c6ed2960ea8a963cd7387ec9d76e3f629125bc33d1fdcd7eb7012f7bbf"
# Pinned so the subsets are reproducible (fonttools 4.69.1 with its woff2 dependency brotli 1.2.1).
FONTTOOLS_SPEC='fonttools[woff]==4.69.1'
BROTLI_SPEC='brotli==1.2.1'
UNICODES="U+0020-007E,U+00A0-00FF,U+0100-017F,U+2010-2027,U+2030-203A,U+2190-2193,U+2212"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="$repo_root/web/fonts"

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	else
		shasum -a 256 "$1" | cut -d' ' -f1
	fi
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

zip="$tmp/jetbrains-mono.zip"
curl --proto '=https' --tlsv1.2 -fsSL -o "$zip" \
	"https://github.com/JetBrains/JetBrainsMono/releases/download/v${JBM_VERSION}/JetBrainsMono-${JBM_VERSION}.zip"

actual="$(sha256_of "$zip")"
if [ "$actual" != "$JBM_SHA256" ]; then
	echo "checksum mismatch for JetBrainsMono-${JBM_VERSION}.zip: got $actual" >&2
	exit 1
fi

mkdir "$tmp/x"
unzip -q "$zip" \
	fonts/ttf/JetBrainsMono-Regular.ttf \
	fonts/ttf/JetBrainsMono-Medium.ttf \
	fonts/ttf/JetBrainsMono-Bold.ttf \
	OFL.txt \
	-d "$tmp/x"

mkdir -p "$out"
subset() { # <ttf name> <weight>
	uvx --from "$FONTTOOLS_SPEC" --with "$BROTLI_SPEC" pyftsubset "$tmp/x/fonts/ttf/JetBrainsMono-$1.ttf" \
		--unicodes="$UNICODES" \
		--layout-features='' \
		--flavor=woff2 --no-hinting --desubroutinize \
		--output-file="$out/jetbrains-mono-$2.woff2"
}
subset Regular 400
subset Medium 500
subset Bold 700

cp "$tmp/x/OFL.txt" "$out/OFL.txt"
