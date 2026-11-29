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
for p in .env.example config.yaml.example web/dist/.keep; do
  if git check-ignore -q --no-index -- "$p"; then
    echo "FAIL: expected NOT ignored: $p"
    fail=1
  fi
done
[ "$fail" -eq 0 ] && echo "check-ignores: OK"
exit "$fail"
