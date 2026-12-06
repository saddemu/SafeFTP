# Contributing to SafeFTP

Thanks for helping. Please read the [Code of Conduct](CODE_OF_CONDUCT.md) first.
Report security issues privately, see [SECURITY.md](SECURITY.md).

## Development setup

```sh
make tools            # install pinned dev tools (via `go tool`)
pre-commit install    # run the hooks on every commit
make test lint
```

The frontend needs Node 26 (see `.nvmrc`):

```sh
npm ci --ignore-scripts          # always with --ignore-scripts
make web lint-web                # build assets, Biome and tsc
npx playwright install chromium webkit   # once, for the browser tests
make e2e lhci
```

`make test` and `make build` run `make web` themselves. npm packages are
devDependencies only, pinned to exact versions with a committed lockfile, and nothing
from npm is shipped except the build output. The `dependency-review` workflow allows a
few dev-only licences per package (BlueOak-1.0.0, PSF-2.0, and FSL-1.1-Apache-2.0 for
`sentry`, pulled in by `@lhci/cli`); new exceptions need a reason in the workflow comment.
The JetBrains Mono subset is reproduced with `scripts/subset-fonts.sh`.

Dependabot does not cover pre-commit revisions. Update the hook pins with
`uvx pre-commit autoupdate --freeze`. The `hadolint-docker` hook needs Docker
running locally.

The `container` CI job covers the Docker image and needs Docker with Compose 2.24 or
newer (the override files that the smoke scripts generate use `!reset` and `!override`). It runs, in order: `make
lint-docker`, `make image image-check image-repro`, a Trivy scan of the saved image
(HIGH and CRITICAL, unfixed ignored) and of the repository (`vuln`, `secret`,
`misconfig`), then `scripts/compose-smoke.sh` and `scripts/nginx-check.sh`, which use
the fixed subnet `172.30.53.0/24` and so run one after the other. Locally, run the
same make targets and scripts; without Docker they skip, and with `CI=true` they fail.
Set `SAFEFTP_SMOKE_NOBUILD=1` to reuse an image you already built with `make image`.
Trivy runs from a container image pinned by digest (never the `trivy-action`; see the
comment in `ci.yml` about the March 2026 Trivy compromise). `container` becomes a
required status check once the owner adds it to the `main-protection` ruleset.

`make image-check` needs `jq` and registry access to gcr.io (it inspects the pinned
distroless base). Without Docker, `make lint-docker image image-check image-repro` skip
locally. The image holds only `/safeftp` and an empty `/var/cache/safeftp`
owned by 65532; `image-check` fails on anything else.

Builds use `CGO_ENABLED=0`. Do not add runtime dependencies without discussion;
see the Dependencies section of the README.

### Maintenance of pinned tools

Dependabot only reads Dockerfiles and workflow `uses:` lines. These pins are bumped by hand
(check the upstream release notes and security advisories; keep the version comment above
each pin in step):

- `HADOLINT_IMAGE` in the `Makefile` (keep the `hadolint-docker` pre-commit `rev` in step);
- `BUILDKIT_IMAGE` in the `Makefile` (the release workflow reads it through
  `make print-buildkit-image`), resolved with `docker buildx imagetools inspect`;
- the Trivy image digest, which appears in both `ci.yml` and `release.yml` (keep them identical);
- the helper images in `scripts/compose-smoke.sh` and `scripts/nginx-check.sh` (busybox, which
  also writes the restart marker file into the cache volume, curl, nginx, openssl), and the
  cosign and syft versions with their hashes in `scripts/release-tools.sh`;
- `.nvmrc`, the exact Node version inside the `node:26-alpine@sha256:...` image of the
  `Dockerfile` (`docker run --rm <that image> node --version`); bump both together;
- `fonttools` and `brotli` in `scripts/subset-fonts.sh`.

`scripts/compose-smoke.sh` and `scripts/nginx-check.sh` use the fixed subnet `172.30.53.0/24`:
run them one at a time, and not while a stack on that subnet is up. They need Compose 2.24+.

## Commits and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org/), for example
  `feat(resolve): reject NUL bytes`.
- **Signed commits are required** (SSH or GPG). Unsigned commits are rejected by
  the `main-protection` ruleset.
- Pull requests are squash-merged. Keep them focused, add tests, and update
  `CHANGELOG.md`.
- Never include personal data. Use `files.example.com`, `/srv/...` and
  documentation IP ranges in examples and tests.

## Maintainer repository settings

These GitHub settings cannot be stored in the repository. The maintainer applies
them once.

**Account**
- [ ] 2FA with a passkey or hardware key.
- [ ] SSH commit signing: `git config gpg.format ssh`, `user.signingkey`,
      `commit.gpgsign true`; add the key on GitHub as a **Signing key**.
- [ ] Enable vigilant mode.

**General**
- [ ] Squash merge only; auto-delete head branches.
- [ ] Disable wiki and projects if unused.
- [ ] Immutable releases on.

**Advanced Security**
- [ ] Private vulnerability reporting.
- [ ] Dependency graph, Dependabot alerts and security updates.
- [ ] Code scanning: **Advanced** setup (the repo's `codeql.yml`, not Default).
- [ ] Secret scanning and push protection.

**Actions**
- [ ] Allow owner and selected actions; require full-length commit SHA pinning.
- [ ] Require approval for all external contributors' fork pull requests.
- [ ] Workflow permissions read-only; do not allow Actions to create or approve
      pull requests.

**Ruleset `main-protection`** (default branch, no bypass)
- [ ] Restrict deletions; block force pushes; require linear history.
- [ ] Require signed commits.
- [ ] Require a pull request: 0 approvals, dismiss stale approvals, require
      conversation resolution.
- [ ] Required status checks (branch up to date): `go`, `secrets`,
      `analyze (go)`, `dependency-review`, plus `web`, `e2e`, `minisign`, `container` and
      `analyze (javascript-typescript)` once they have run on `main`.
- [ ] Require code scanning results: CodeQL, High or higher.

**Tag ruleset `Release-tag`** (pattern `v*`)
- [ ] Restrict creations, updates and deletions (bypass: Repository admin).
- [ ] Block force pushes.

**Environment `release`**
- [ ] Required reviewer: the maintainer.
- [ ] Deployment tags: `v*` only.

**GHCR package**
- [ ] Link the package to this repository and inherit access.
- [ ] After the first release, set or check that the GHCR package visibility is Public (new user-scoped packages start private; anonymous pulls fail otherwise).

## Releasing (owner only)

The `release` workflow (`.github/workflows/release.yml`) runs only for a pushed tag `v*`. It
re-runs lint, tests, the image checks and Trivy (`verify`), then waits for your approval in
the `release` environment before the `publish` job builds `linux/amd64,linux/arm64`, pushes
to `ghcr.io/saddemu/safeftp` **by digest only (no tag)**, signs the digest with cosign
(keyless), attaches an SPDX SBOM and SLSA build provenance (`actions/attest`), and only then
creates the tags with `docker buildx imagetools create`, checking that each tag resolves to
the signed digest. A tag therefore never points at an unsigned image.
`scripts/check-release-order.sh` (run by the `container` CI job) fails if a tagging step is
ever placed before the last sign or attest step. `:latest` moves only for a final release
(no `-` suffix) that is the highest final semver tag in the repository, decided in `verify`
and re-checked with `git ls-remote` when `publish` tags, so re-running an older tag never
moves it backwards. A failed sign, attest or tag step (for example a network failure in the
`git ls-remote` re-check) leaves an untagged index version in GHCR: re-run the job (same digest)
or delete the untagged version. Both architectures are scanned with Trivy in `verify`.
The workflow validates the tag against `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$` and refuses anything else.

The `harden-runner` steps stay in `egress-policy: audit`, deliberately: blocking needs a
maintained endpoint allowlist, and a missed endpoint would break a release only after the
owner approved it. The cost is a weaker exfiltration control in `publish`; review the audit
log of a release run when in doubt.

One-time setup (the repository cannot store these):

1. Enable the `Release-tag` tag ruleset for `v*` (it exists but is disabled). The
   environment `release` already exists with you as required reviewer and the deployment tag
   rule `v*`; check it (see Maintainer repository settings above).

For each release:

1. Make sure `main` is green and `CHANGELOG.md` is updated, then create a signed tag on a
   commit that is on `main` and push it: `git tag -s v1.2.3 -m v1.2.3 && git push origin v1.2.3`.
2. Open the workflow run in the Actions tab, check that `verify` passed, and approve the
   `release` deployment. Nothing is published before you approve. `publish` refuses to push
   unless the image it builds has the same index digest that `verify` built and scanned.
3. Verify the published image. The `Build and push multi-arch image` step prints the index
   digest (`Published ...@sha256:...`) and one line per architecture, `Platform digest
   linux/amd64: sha256:...` and `linux/arm64`. Needs cosign v3 or newer and a recent `gh`:

```sh
cosign verify ghcr.io/saddemu/safeftp@<digest> \
  --certificate-identity-regexp '^https://github\.com/saddemu/SafeFTP/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/saddemu/safeftp@<digest> -R saddemu/SafeFTP \
  --signer-workflow saddemu/SafeFTP/.github/workflows/release.yml
```

For one specific release, replace the regexp with the exact identity, for example
`--certificate-identity https://github.com/saddemu/SafeFTP/.github/workflows/release.yml@refs/tags/v1.2.3`.
The index and each platform manifest are signed; the SPDX SBOMs are attested per platform
manifest (use the platform digest with `gh attestation verify`), and the provenance covers the index.
Verify an SBOM, optionally pinning the tag with `--source-ref`:

```sh
gh attestation verify oci://ghcr.io/saddemu/safeftp@<platform-digest> -R saddemu/SafeFTP \
  --signer-workflow saddemu/SafeFTP/.github/workflows/release.yml \
  --predicate-type https://spdx.dev/Document/v2.3 \
  --source-ref refs/tags/v1.2.3
```

The release builds use no QEMU or binfmt: every `RUN` step executes on the build platform and Go
cross-compiles.

`scripts/release-tools.sh` installs cosign and syft from pinned releases after checking
their SHA-256. To bump one, update the version and hash together from the project's
published checksums file; `bash scripts/release-tools.sh --verify-only` checks them without
installing anything.
