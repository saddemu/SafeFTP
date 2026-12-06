#!/usr/bin/env bash
# Usage: scripts/check-release-order.sh [release.yml]
# Static guard for the release order in the `publish` job: the image is pushed by digest only, signed
# and attested, and only then tagged. Fails if any step that tags (`--tag`, `-t`, `imagetools create`)
# comes before the last attest or cosign-sign step, if there is not exactly one push-by-digest step
# (without a tag), if any other step pushes, or if a step uses continue-on-error or an `if:` (only the
# Clean up step may have one, and it must not tag or push). Dependency-free: python3 scans the steps of the `publish` job
# line by line (no PyYAML), comment lines are ignored.
set -euo pipefail

file="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.github/workflows/release.yml}"
[ -f "$file" ] || { echo "check-release-order: not found: $file" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "check-release-order: python3 is required" >&2; exit 1; }

python3 -I - "$file" <<'PY'
import re
import sys

path = sys.argv[1]
lines = open(path, encoding="utf-8").read().splitlines()

# Locate `  publish:` (a job key, two-space indent) and its `    steps:` list.
start = next((i for i, l in enumerate(lines) if re.fullmatch(r"  publish:\s*", l)), None)
if start is None:
    sys.exit("check-release-order: FAIL: no `publish` job in " + path)
end = next((i for i in range(start + 1, len(lines)) if re.match(r"  [A-Za-z0-9_-]+:\s*$", lines[i])), len(lines))
job = lines[start:end]
steps_at = next((i for i, l in enumerate(job) if re.fullmatch(r"    steps:\s*", l)), None)
if steps_at is None:
    sys.exit("check-release-order: FAIL: the `publish` job has no steps")

steps, cur = [], None
for l in job[steps_at + 1:]:
    if re.match(r"      - ", l):
        cur = []
        steps.append(cur)
    if cur is not None and not re.match(r"\s*#", l):
        cur.append(l)
bodies = ["\n".join(s) for s in steps]

def name(i):
    m = re.search(r"name:\s*(.+)", bodies[i])
    return m.group(1).strip() if m else "step %d" % (i + 1)

tag_re = re.compile(r"(^|[\s(])(--tag|-t)([\s=]|$)|\bimagetools\s+create\b|\bdocker\s+tag\b|\bdocker\s+push\b"
                    r"|(^|\s)--push\b|type=registry")
name_tag_re = re.compile(r"\bname=[^,\s\"']*:")  # an output name carrying a :tag
attest_re = re.compile(r"uses:\s*actions/attest(-sbom|-build-provenance)?@|\bcosign\s+sign\b")
flow_re = re.compile(r"^\s*(-\s+)?(if|continue-on-error):")

def is_clean_up(i):
    return name(i).lower().startswith("clean up")

attests = [i for i, b in enumerate(bodies) if attest_re.search(b)]
errors = []
if not attests:
    errors.append("no cosign sign or attest step in the publish job")
signs = [i for i, b in enumerate(bodies) if re.search(r"\bcosign\s+sign\b", b)]
if not signs:
    errors.append("no step runs cosign sign in the publish job")
swallow_re = re.compile(r"\|\|\s*(true|:)\b|\bset\s+\+e\b")
for i in attests:
    if swallow_re.search(bodies[i]):
        errors.append("sign/attest step %r swallows failures (|| true, || : or set +e)" % name(i))

digest_pushes, tagging = [], []
for i, b in enumerate(bodies):
    tagged = bool(tag_re.search(b) or name_tag_re.search(b))
    pushes = "push=true" in b
    if "push-by-digest=true" in b and pushes:
        if tagged:
            errors.append("step %r pushes by digest but also carries a tag or a second push" % name(i))
            tagging.append(i)
        else:
            digest_pushes.append(i)
    elif tagged or pushes:
        tagging.append(i)
        if pushes:
            errors.append("step %r pushes without push-by-digest=true" % name(i))
    if is_clean_up(i) and (tagged or pushes):
        errors.append("the Clean up step must not tag or push")
    for l in bodies[i].splitlines():
        m = flow_re.match(l)
        if not m:
            continue
        if m.group(2) == "continue-on-error":
            errors.append("step %r uses continue-on-error" % name(i))
        elif not is_clean_up(i):
            errors.append("step %r has an if: condition (only Clean up may)" % name(i))
if len(digest_pushes) != 1:
    errors.append("expected exactly one push-by-digest step, found %d" % len(digest_pushes))
real_tags = [i for i in tagging if not is_clean_up(i)]
if not real_tags:
    errors.append("no step tags the image (expected docker buildx imagetools create --tag)")
if real_tags and attests and min(real_tags) < max(attests):
    errors.append("tag/push step %r (#%d) comes before the last sign/attest step %r (#%d)"
                  % (name(min(real_tags)), min(real_tags) + 1, name(max(attests)), max(attests) + 1))
if real_tags and signs and min(real_tags) < max(signs):
    errors.append("tag/push step %r comes before the cosign sign step" % name(min(real_tags)))
if digest_pushes and attests and digest_pushes[0] > min(attests):
    errors.append("the digest push (#%d) must precede every sign/attest step" % (digest_pushes[0] + 1))
if errors:
    for e in errors:
        print("check-release-order: FAIL: " + e, file=sys.stderr)
    sys.exit(1)
print("check-release-order: OK (%d steps; digest push at step %d, tagging at step %d after the last sign/attest at step %d)"
      % (len(bodies), digest_pushes[0] + 1, min(real_tags) + 1, max(attests) + 1))
PY
