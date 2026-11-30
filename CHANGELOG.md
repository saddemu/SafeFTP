# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Repository hygiene and community files.
- CLI skeleton (`version` subcommand).
- Strict config loading and validation.
- Path resolver over `os.Root` (traversal, symlink, FIFO and device protection, hidden patterns).
- CI, CodeQL, Scorecard, dependency-review and Dependabot workflows.
- pre-commit hooks and gitleaks secret scanning.
- `safeftp serve` HTTP server and `safeftp healthcheck` subcommand.
- Trusted-proxy aware client IP extraction (`X-Forwarded-For`, walked from the right).
- Filtered, sorted, paginated directory listings with weak ETag and 304.
- Resumable downloads with strong stable ETag, RFC 6266 `Content-Disposition` and a Range guard.
- Per-IP HTML rate limiter and download slots (IPv6 keyed by /64).
- Security headers and generic error pages on every response; GET/HEAD only.
- Minimal accessible HTML templates for listings and errors.
- Attack corpus of malicious requests (`test/attack`).
- `base_url` is normalised on load.
- Hidden section/source names and fold-unsound hidden patterns are rejected.

### Changed

- Stricter `base_url` validation: userinfo, path/query/fragment, non-ASCII or percent-encoded hosts, IPv6 zones and out-of-range ports are rejected.
