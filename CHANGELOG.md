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
- Accessible, JavaScript-optional HTML UI: listing and error pages, skip link, labelled table
  region, dates in the configured `timezone`, copy-link (Clipboard API, with a read-only input
  fallback), `/` shortcut, and a search form that targets `/-/search` (404 until M4).
- English and Italian UI (`language: auto|en|it`); `Accept-Language` matching with
  `golang.org/x/text/language`; error pages pre-rendered per language.
- Fingerprinted frontend assets under `/-/static/` (esbuild content hashes, `manifest.json`,
  `.br`/`.gz` for CSS, JS and SVG), embedded by the `web` Go package and served from memory
  with immutable caching and `br`/`gzip`/identity negotiation.
- JetBrains Mono (OFL-1.1) subset fonts, reproduced by `scripts/subset-fonts.sh`.
- Frontend toolchain: Biome, `tsc --noEmit`, `make web`, `make web-repro`, `make lint-web`.
- Browser tests: `make e2e` (Playwright on chromium, webkit and chromium without
  JavaScript, with axe and html-validate) and `make lhci` (Lighthouse accessibility and
  best-practices >= 0.95, CLS <= 0.01).
- CI jobs `web` and `e2e`, and CodeQL `analyze (javascript-typescript)`.
- Search: an in-memory index of the files the listing shows (regular, non-hidden; an
  unreadable file is still listed and found, its download returns 404) (`internal/search`)
  with accent- and case-insensitive AND matching, literal queries, a cap of 200 results grouped by
  section, and exact highlighting; HTML page at `/-/search` and JSON at `/-/api/search`.
- Scanner (`internal/scanner`): builds the index at startup and rescans every
  `rescan_interval`; symlinked directories are never descended; 200,000-file cap.
- Live search: results as you type (150 ms debounce, aborted stale requests, listing
  restored on clear or Escape), with the HTML page as the no-JavaScript fallback.
- `log.queries` (default `false`) opts in to logging search queries.

### Changed

- Generic error pages are precompressed per language at startup instead of per request.
- `http.TimeoutHandler` is replaced by a context deadline (`handler_timeout`) checked
  cooperatively by the listing code; a deadline or cancellation gives the generic 503.
- HTML responses of 1 KiB or more are gzip-compressed when the client accepts it
  (`Vary: Accept-Encoding`); downloads are never compressed.
- The listing ETag now varies with the language and the rendering configuration.
- Stricter `base_url` validation: userinfo, path/query/fragment, non-ASCII or percent-encoded hosts, IPv6 zones and out-of-range ports are rejected.
