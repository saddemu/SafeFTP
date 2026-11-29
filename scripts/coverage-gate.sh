#!/usr/bin/env bash
# Usage: coverage-gate.sh <coverprofile> <pkg-import-path> <min-percent>
# Exits 1 when statement coverage of the package is below the threshold.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: coverage-gate.sh <coverprofile> <pkg-import-path> <min-percent>" >&2
  exit 2
fi
profile=$1
pkg=$2
min=$3

# Profile lines: <import-path/file.go>:<start>,<end> <numstmts> <count>.
pct=$(awk -v pkg="$pkg" '
  NR > 1 {
    split($1, a, ":")
    dir = a[1]
    sub(/\/[^\/]*$/, "", dir)
    if (dir == pkg) {
      total += $2
      if ($3 > 0) covered += $2
    }
  }
  END {
    if (total == 0) { print "none"; exit }
    printf "%.6f", covered * 100 / total
  }' "$profile")

if [ "$pct" = "none" ]; then
  echo "coverage-gate: no statements found for $pkg in $profile" >&2
  exit 1
fi
if awk -v p="$pct" -v m="$min" 'BEGIN { exit !(p + 0 < m + 0) }'; then
  echo "coverage-gate: $pkg coverage $(printf "%.2f" "$pct")% is below ${min}%" >&2
  exit 1
fi
echo "coverage-gate: $pkg coverage $(printf "%.2f" "$pct")% (min ${min}%)"
