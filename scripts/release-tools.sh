#!/usr/bin/env bash
# Downloads cosign and syft release binaries (linux/amd64) and verifies their SHA-256 against the
# values pinned below before anything is installed or executed.
#
# Usage: release-tools.sh [--verify-only] [INSTALL_DIR]
#   INSTALL_DIR defaults to "$RUNNER_TEMP/bin". Installation needs a linux/amd64 host.
#   --verify-only downloads into a temporary directory and checks the hashes only (works on any host).
#
# To bump a version: read the project's published checksums file, cross-check it against the GitHub
# release asset digest, and update the version and hash together.
#   cosign: cosign_checksums.txt of the release (entry cosign-linux-amd64)
#   syft:   syft_<version>_checksums.txt of the release (entry syft_<version>_linux_amd64.tar.gz)
set -euo pipefail

COSIGN_VERSION="3.1.6"
COSIGN_SHA256="318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6" # cosign-linux-amd64
SYFT_VERSION="1.57.2"
SYFT_SHA256="ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b" # syft_1.57.2_linux_amd64.tar.gz

verify_only=0
dest=""
for arg in "$@"; do
	case "$arg" in
		--verify-only) verify_only=1 ;;
		-*) echo "release-tools: unknown option: $arg" >&2; exit 2 ;;
		*) if [ -n "$dest" ]; then echo "release-tools: too many arguments" >&2; exit 2; fi; dest="$arg" ;;
	esac
done

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	else
		shasum -a 256 "$1" | cut -d' ' -f1
	fi
}

if [ "$verify_only" -eq 0 ]; then
	if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
		echo "release-tools: installing needs linux/x86_64 (use --verify-only elsewhere)" >&2
		exit 1
	fi
	dest="${dest:-${RUNNER_TEMP:?RUNNER_TEMP is not set and no install dir was given}/bin}"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fetch_verified() { # url file expected_sha256
	curl --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors -fsSL -o "$work/$2" "$1"
	local got
	got="$(sha256_of "$work/$2")"
	if [ "$got" != "$3" ]; then
		echo "release-tools: SHA-256 mismatch for $2: expected $3, got $got" >&2
		exit 1
	fi
	echo "release-tools: $2 SHA-256 OK"
}

fetch_verified "https://github.com/sigstore/cosign/releases/download/v${COSIGN_VERSION}/cosign-linux-amd64" \
	cosign-linux-amd64 "$COSIGN_SHA256"
fetch_verified "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" \
	syft.tar.gz "$SYFT_SHA256"

if [ "$verify_only" -eq 1 ]; then
	echo "release-tools: verify-only OK (cosign v${COSIGN_VERSION}, syft v${SYFT_VERSION}); nothing installed"
	exit 0
fi

mkdir -p "$dest" "$work/syft"
tar -xzf "$work/syft.tar.gz" -C "$work/syft" syft
install -m 0755 "$work/cosign-linux-amd64" "$dest/cosign"
install -m 0755 "$work/syft/syft" "$dest/syft"
echo "release-tools: installed cosign and syft into $dest"
