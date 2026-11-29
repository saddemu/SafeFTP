# Contributing to SafeFTP

Thanks for helping. Please read the [Code of Conduct](CODE_OF_CONDUCT.md) first.
Report security issues privately, see [SECURITY.md](SECURITY.md).

## Development setup

```sh
make tools            # install pinned dev tools (via `go tool`)
pre-commit install    # run the hooks on every commit
make test lint
```

Dependabot does not cover pre-commit revisions. Update the hook pins with
`uvx pre-commit autoupdate --freeze`. The `hadolint-docker` hook needs Docker
once a Dockerfile exists.

Builds use `CGO_ENABLED=0`. Do not add runtime dependencies without discussion;
see the Dependencies section of the README.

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
      `analyze (go)`, `dependency-review`.
- [ ] Require code scanning results: CodeQL, High or higher.

**Tag ruleset `release-tags`** (pattern `v*`)
- [ ] Restrict creations, updates and deletions (bypass: Repository admin).
- [ ] Block force pushes.

**Environment `release`**
- [ ] Required reviewer: the maintainer.
- [ ] Deployment tags: `v*` only.

**GHCR package**
- [ ] Link the package to this repository and inherit access.
