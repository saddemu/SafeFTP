#!/usr/bin/env bash
# Asserts the repository ignore rules. Works without files existing or being tracked.
set -u
cd "$(git rev-parse --show-toplevel)" || exit 1
fail=0
for p in .env .env.local x.key secrets/a coverage.out bin/safeftp web/dist/app.js node_modules/x \
  .cache/x dist/x testdata/fuzz-crashers/x \
  .claude/settings.local.json CLAUDE.md CLAUDE.local.md .superpowers/x \
  docs/superpowers/plans/x.md docs/BRIEF.md config.yaml compose.override.yaml; do
  if ! git check-ignore -q --no-index -- "$p"; then
    echo "FAIL: expected ignored: $p"
    fail=1
  fi
done
for p in .env.example config.yaml.example web/dist/.keep internal/minisign/testdata/test.key; do
  if git check-ignore -q --no-index -- "$p"; then
    echo "FAIL: expected NOT ignored: $p"
    fail=1
  fi
done
# The go ignore directive keeps Go code shipped inside npm packages out of every ./... pattern.
pkgs=$(go list ./... 2>&1) && rc=0 || rc=$?
if [ "$rc" -ne 0 ]; then
  echo "FAIL: go list ./... exited $rc"
  printf '%s\n' "$pkgs" >&2
  fail=1
elif grep -q node_modules <<<"$pkgs"; then
  echo "FAIL: go list ./... includes node_modules (go.mod needs 'ignore ./node_modules')"
  fail=1
fi
[ "$fail" -eq 0 ] && echo "check-ignores: OK"
exit "$fail"
