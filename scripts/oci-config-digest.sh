#!/usr/bin/env bash
# Usage: oci-config-digest.sh <oci.tar>: prints the image config digest of a single-platform OCI archive.
set -euo pipefail
tarball="${1:?usage: oci-config-digest.sh <oci.tar>}"
mdigest="$(tar -xOf "$tarball" index.json | grep -o 'sha256:[0-9a-f]*' | head -1)"
tar -xOf "$tarball" "blobs/sha256/${mdigest#sha256:}" | tr -d " \n" | grep -o "\"config\":{[^}]*}" | grep -o "sha256:[0-9a-f]*" | head -1
