# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Published benchmark results (`docs/benchmarks.md`) and recommended hardware; `make bench-idle`
  prints each tier as soon as it finishes.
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
- Integrity (M5): a hash cache (`<cache_dir>/hashes.json`, atomic, valid only on a full
  `(dev, ino, size, mtime_ns)` match, corrupt files moved aside), a throttled background hasher
  with 1 GiB checkpoints and no goroutine at idle, and ctime-gated re-verification in the scanner.
- Racy-clean guard: a file whose mtime or ctime is within 2 s of its hash start is not
  cached (and writes no checkpoint) and is retried on the next scan, so a file written
  within 2 s of being hashed waits one more `rescan_interval`. Timestamps in the future
  are cached normally, with a `WARN timestamp in the future`.
- `SHA256SUMS` per directory at `/-/sums/...` (GNU format, strong ETag, `503` with
  `Retry-After` while incomplete) and a footer link to it.
- `Repr-Digest: sha-256=:<base64>:` on downloads when the hash matches the opened file.
- minisign signatures (`SHA256SUMS.minisig`, prehashed, trusted comment with timestamp and
  URL) from an unencrypted key at `signing.key_file`; `signing.public_key` in the footer.
- `safeftp verify [-config] [-update]` to re-hash every file and report `MISMATCH`, `CHANGED`,
  `MISSING`, `GONE` and `UNREADABLE`.
- Unreadable files are hidden from listings, search and `SHA256SUMS` (threat-model R13 resolved).
- e2e and integration proof: SUMS, Range-resumed download, `Repr-Digest` and `sha256sum -c`;
  CI job `minisign` checks served signatures with the real minisign.
- Container (M6): multi-stage `Dockerfile` (digest-pinned bases, Go cross-compiled so no
  emulation is needed, distroless `static-debian12:nonroot`, uid 65532) shipping the binary and an
  empty `/var/cache/safeftp` owned by 65532; hardened `compose.yaml` (read-only root, all
  capabilities dropped, `:ro` data, cache volume, limits, `stop_grace_period: 75s`, fixed subnet
  `172.30.53.0/24`, loopback-only port, healthcheck) and `examples/config.container.yaml`.
- `examples/nginx.conf.example`: TLS, streaming without spooling, Range, GET/HEAD only,
  `X-Forwarded-For` overwrite, search-safe access log (R14), explicit upstream timeouts (a loose bound only for R11: the app's own deadline is primary), optional
  `limit_req` (R10) and Cloudflare blocks.
- `make lint-docker image image-check image-repro`, `scripts/compose-smoke.sh` and
  `scripts/nginx-check.sh`, run by the CI job `container` together with Trivy scans.
- Release workflow for tags `v*`: verify job, then owner approval (`release` environment),
  multi-arch (`linux/amd64`, `linux/arm64`) push to `ghcr.io/saddemu/safeftp`, only if the
  rebuild reproduces the verified digest; cosign keyless signatures, per-platform SPDX SBOM
  attestations and build provenance. README documents deployment, nginx, verification and upgrading.
- `safeftp verify` exits `2` for unreadable files (without a mismatch), a refused cache lock
  and usage errors.

### Changed

- Hasher checkpoints are kept at startup and pruned only after a walk in which no source was empty,
  so a container restarted before its bind mount is ready does not lose resumable work.
- Generic error pages are precompressed per language at startup instead of per request.
- `http.TimeoutHandler` is replaced by a context deadline (`handler_timeout`) checked
  cooperatively by the listing code; a deadline or cancellation gives the generic 503.
- HTML responses of 1 KiB or more are gzip-compressed when the client accepts it
  (`Vary: Accept-Encoding`); downloads are never compressed.
- The listing ETag now varies with the language and the rendering configuration.
- Stricter `base_url` validation: userinfo, path/query/fragment, non-ASCII or percent-encoded hosts, IPv6 zones and out-of-range ports are rejected.
- Listings read directories in batches and keep a compact record per entry (about 130 bytes
  instead of about 360), lower each name once for the sort, and fold ASCII names without the
  Unicode transformers.
- Fuzz targets for configuration parsing, minisign key and signature parsing and hash-cache
  loading (`make fuzz`).
- The per-IP rate limiter, when full of live clients, evicts the least recently seen of a
  random sample instead of denying every new client for a second.
- `trusted_proxies` accepts single IP addresses as well as CIDRs; zoned addresses
  (`fe80::1%eth0`) are rejected.
- Search keeps only the best results while scanning (top-k) instead of collecting every match.
- The release workflow pushes tags last, never moves `latest` backwards, scans arm64 images with
  Trivy and uses `actions/attest`.
- Errors in logs are reduced to a path-free kind (`internal/errkind`); no host path is logged.
- Benchmarks, recommended hardware and the idle-footprint method are documented.

### Fixed

- The hash rate limiter now reaches its configured cap instead of settling below it.

### Security

Fixes from the December 2026 security review
([docs/security-review-2026-12.md](docs/security-review-2026-12.md)).

- At most `max(8, 4 × GOMAXPROCS)` listings, searches and `SHA256SUMS` requests run at once;
  a request that gets no slot before `handler_timeout` is answered `503` with
  `Retry-After: 5` (M-02: memory amplification by concurrent listings).
- The IPv6 /64s of one /48 share `2 × downloads_per_ip` download slots, and a download `429`
  carries `Retry-After: 5` instead of `1` (M-01).
- `examples/nginx.conf.example`: `send_timeout 60s` instead of `1h`, so a client that stops
  reading frees its download slot after a minute (M-01); an active `limit_conn` of 32
  requests per client address. `scripts/nginx-check.sh` enforces both.
- The download `ETag` is an HMAC of inode, size and mtime with a random key in
  `<cache_dir>/etag.key` (0600), no longer an unkeyed hash that disclosed device and inode
  numbers; the device is no longer an input, so remounts keep ETags (L-01). Upgrading
  changes every download ETag once: an `If-Range` resume started before the upgrade restarts
  from byte 0.
- The hasher reuses one read buffer per worker instead of allocating 1 MiB per file, which
  let a first hash pass over many small files grow the heap far past `GOMEMLIMIT` (M-03).
- A handler that panics while holding a work slot gives the slot back.
- `<title>` text also drops the bidi marks U+200E, U+200F and U+061C.
- Bidi controls in file names are shown as `⟨U+202E⟩` in listings, tooltips, search and live
  search, so an override cannot disguise `invoice⟨U+202E⟩fdp.exe` as a PDF (L-02).
