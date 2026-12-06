# SafeFTP — Architecture and design

Status: **approved**.
This document records the decisions taken on top of the brief, the places where it
deviates from the brief (marked **Deviation**), and the calls left to the implementer
(marked **Builder's call**). Threats and mitigations live in
[`docs/threat-model.md`](threat-model.md).

> Despite the name, SafeFTP does **not** speak the FTP protocol. It is a read-only
> HTTP(S) file server. The name is historical; the README says so in its first line.

## 1. Intent

Publish a handful of host directories to the Internet, download-only, for anyone,
with no accounts. The code is public and will be reviewed by strangers, so the
priorities are, in order:

1. no byte outside the configured roots is ever served and the host layout is never disclosed;
2. downloaded files are provably the files on disk (TLS in transit, SHA-256, optional minisign);
3. large downloads are fast and resumable;
4. minimal resource usage, especially at idle;
5. a pleasant, accessible, JS-optional UI.

### Goals

- Serve files from N *sections*, each grouping M *sources* (read-only mounts).
- Browsing, download and search all work with JavaScript disabled.
- Resume and parallel ranges (`wget -c`, `curl -C -`, `aria2c -x16`) on files up to 50 GB.
- `SHA256SUMS` per directory, `Repr-Digest` per file, optional minisign signature.
- One `compose.yaml` that runs on any Docker host, behind the operator's nginx on the host OS
  (`examples/nginx.conf.example`).
- Reproducible, signed, multi-arch image with SBOM and provenance.

### Non-goals

- The FTP/FTPS/SFTP protocols.
- Uploads, deletes, renames, admin UI, accounts and authentication.
- Server-side zip or tar of folders. It would break Range/resume and burn CPU.
  Whole-folder download is `wget -r -np -c` on the HTML index, then `sha256sum -c`.
- Inline preview, thumbnails or media streaming pages. Every file is an attachment.
- TLS termination inside the Go process, or a bundled TLS proxy (Caddy and similar).
  TLS, HTTP/2 and HTTP/3 are the job of the operator's nginx on the host.
- Horizontal scaling and multi-node caches.

### Anti-goals (failure even if it "works")

- Any response revealing a host path, an internal error, or a file outside a root.
- A resumed 50 GB download that restarts from zero because a validator changed.
- Personal or operator data in the repository or its history.
- Measurable CPU or disk activity while nobody is downloading.

### Sizing assumptions (agreed)

| Quantity | Design target |
|---|---|
| Total files across all sources | ~1,000 (design point; the hard cap is 200,000, see §3.7 and the threat model) |
| Largest single file | 50 GB |
| Typical bulk transfer by one client | up to ~100 GB (a folder of ISOs) |

At this scale the whole index fits in a few hundred KB of RAM, a full rescan is a
millisecond-range directory walk, and directory streaming or on-disk indexes are unnecessary.

## 2. Approaches considered

| Approach | Trade-off | Verdict |
|---|---|---|
| **A. Single Go binary.** HTTP server plus background goroutines for rescan and hashing; small internal packages. | One process, one image, stdlib-only core. The serving process holds a writable cache volume. | **Chosen.** |
| B. Server and a separate indexer container. | Server could run with zero writable volumes; costs two processes, IPC through files, and a more complex compose. | Rejected for v1; revisit if the cache volume becomes a concern. |
| C. SQLite (FTS5) for index and hashes. | Rich queries; needs CGO or the pure-Go modernc port (a very large dependency). | Rejected: violates `CGO_ENABLED=0` and stdlib-first for a design point of ~1,000 files. |

## 3. Architecture

```
                    Internet
                       │ HTTPS (h2/h3)
              ┌────────▼────────┐
              │  nginx (host OS)│  TLS, h2/h3, operator-managed
              │                 │
              └────────┬────────┘
                       │ HTTP/1.1 → 127.0.0.1:5803 (published port)
┌──────────────────────▼──────────────────────────────────────────┐
│ safeftp serve                                                   │
│                                                                 │
│  router (own dispatcher, no ServeMux path cleaning)             │
│   └─ middleware: recover → realip → access log → method filter  │
│                  → security headers → per-route limits          │
│                                                                 │
│  /-/static/*   embedded fingerprinted assets (br/gzip/identity) │
│  /-/search     HTML results      /-/api/search  JSON results    │
│  /-/sums/...   SHA256SUMS(.minisig)              /-/healthz     │
│  /*            tree: resolve → listing page | file download     │
│                                                                 │
│  resolve ── os.Root per source (opened once at startup)         │
│  search  ── atomic.Pointer[Index], rebuilt by scanner           │
│  integrity ─ hash cache (JSON in /var/cache/safeftp), hasher    │
│  scanner ── one timer: walk roots, then hash new/changed files  │
└─────────────────────────────────────────────────────────────────┘
        │ read-only bind mounts (:ro)          │ rw named volume "cache"
     /data/<...>                          /var/cache/safeftp
```

### 3.1 Process model and idle behaviour

- Exactly **one periodic timer**: the scanner (default `rescan_interval: 10m`). Each tick
  walks all roots (the first scan runs asynchronously at startup, and search answers
  "being built" until it ends), swaps the search index, and enqueues files for the hasher:
  - a file the cache has no valid entry for (a `Lookup` miss: unseen, or any of
    `(dev, ino, size, mtime_ns)` differs);
  - a file whose **ctime** changed since the last scan (chmod/chown move ctime, not mtime,
    so a file that became unreadable or readable again is noticed without opening every
    file each tick). After a restart every file is re-checked once.
  Keys that are still queued are not recorded as scanned, so they are retried. An
  incomplete walk merges the ctimes it did see and prunes nothing; cache entries are
  pruned only after a complete walk. A source that walks empty keeps its cache entries
  (it is probably unmounted) and logs a warning. With nothing changed a tick reads no file
  data and opens none, but it still re-walks and re-folds every path: about 1 ms of CPU at
  1,000 files, and about 0.8 s of CPU plus transient garbage at the 200,000-file cap.
- The hasher runs **only when its queue is non-empty**: `hash.workers` workers (default 1),
  throughput capped at `hash.max_mb_per_s` (default 200; MB means 1,000,000 bytes), and
  while downloads are in flight (`DownloadLimiter.Active() > 0`) it drops to
  `hash.busy_mb_per_s` (default 25). Clients get priority on the disk, but the hasher is
  never starved by continuous 100 GB transfers. There is no goroutine at idle.
- Rate-limiter state is evicted lazily on access (no sweeper goroutine).
- No fsnotify. A filesystem watcher on bind mounts is unreliable and keeps kernel resources busy.
- Go runtime: container-aware `GOMAXPROCS` (Go ≥ 1.25); compose sets `GOMEMLIMIT`
  slightly under the container memory limit.
- Measured idle footprint (cgroup memory, which includes active page cache and kernel caches
  charged to the container; Apple M4, Docker in the OrbStack VM, 300 s window, no requests):
  1,000 files 8.6 MiB median / 16.1 MiB max; 50,000 files 57.5 / 83.0 MiB; 200,000 files 306.6 /
  312.2 MiB (with `mem_limit` 384m, `GOMEMLIMIT` 320MiB). Mean CPU was 0.00 % in all three tiers
  with rescans every hour (5.19 % at 200,000 files with rescans every 30 s). Raw tables and host
  lines are in [benchmarks.md](benchmarks.md); the README derives the recommended hardware from
  them.

### 3.2 URL space

| Path | Meaning |
|---|---|
| `/` | Home: list of sections |
| `/<section>/` | List of the section's sources (as directories) |
| `/<section>/<source>/<rel>/` | Directory listing (trailing slash required) |
| `/<section>/<source>/<rel>` | File download |
| `/-/static/<name>.<hash>.<ext>` | Embedded assets |
| `/-/search?q=` | Search results (HTML; no pagination) |
| `/-/api/search?q=` | Search results (JSON, for live search; no pagination) |
| `/-/sums/<section>/<source>/<rel>/SHA256SUMS` | Checksums of the files directly in that directory |
| `/-/sums/<section>/<source>/<rel>/SHA256SUMS.minisig` | Signature, when a key is configured |
| `/-/healthz` | Liveness, `200 ok`, no details |

**Deviation:** the brief has `/-/sums/<section>/<source>/<dir>`. Ending the URL in
`/SHA256SUMS` makes `wget`/`curl -O` save the file under its conventional name and
gives the signature a natural sibling URL.

A directory requested without a trailing slash gets `301` to the slash form, but only
after it has fully resolved. The `Location` is built from the validated segments,
path-escaped and relative, never from `Host`.

### 3.3 Path resolution (`internal/resolve`)

This is the security core: a small package with tests written first, fuzz tests, and ≥ 90% coverage.

1. The HTTP layer obtains the raw path with `resolve.RequestPath(r)`. It returns `r.URL.EscapedPath()`, but answers 404 when `r.URL.RawPath != ""` and differs from `EscapedPath()`: Go's fallback re-escapes the decoded `Path` without escaping `/`, which would turn `%2F` into a real separator. Never use `r.URL.Path`. Reject if longer than 12288 bytes (4096 decoded
   bytes × 3 for percent-encoding); the decoded total (sum of segment lengths) must be ≤ 4096 bytes.
2. Split on `/` **before** decoding, so `%2F` can never create a separator.
3. Percent-decode each segment **exactly once** (`url.PathUnescape`). Decoded bytes are
   never decoded again, so `%252e%252e` stays the literal `%2e%2e`.
4. Reject a segment that:
   - is empty (except the trailing one), `.` or `..`;
   - contains `/`, `\`, NUL or any C0/C1 control character;
   - is invalid UTF-8;
   - is longer than 255 bytes;
   - NFKC-normalises to `.` or `..` (fullwidth or one-dot-leader variants);
   - is hidden: starts with `.` or matches a `hidden_patterns` glob, applied per segment. Matching is exact `path.Match` OR case-folded (Unicode full case folding) and NFC-normalised match, so case-insensitive or normalising filesystems (APFS, CIFS/SMB, ext4 casefold) cannot bypass it; over-hiding on case-sensitive filesystems is accepted. Negated classes (`[^…]`/`[!…]`) and `?` in a pattern whose folding changes its rune count (ß→ss) are not fold-sound and are rejected by `resolve.New`; section and source names that are hidden are rejected too.
5. Look up `section` and `source` in config maps; unknown is a 404.
6. Walk the remaining segments with the source's `*os.Root`:
   - `follow_symlinks: false` (default): `root.Lstat` **every prefix**; any symlink is a 404.
     `os.Root` alone would still follow intermediate symlinks that stay inside the root.
   - `follow_symlinks: true`: rely on `os.Root` containment; escaping links fail inside `os.Root`. A visible symlink to a hidden target (e.g. `pub -> .git`) IS served: the operator-created link is treated as intent.
7. The final `Lstat` must be a regular file or a directory. Anything else (device,
   FIFO, socket) is a 404 **before** any `open`, so a FIFO can never block a handler.
8. Open with `O_RDONLY|O_NONBLOCK` (`O_NONBLOCK` as defence in depth for the
   Lstat→open race), then `f.Stat()` and `os.SameFile` against the `Lstat` result. A mismatch is a 404.
9. Every failure is the same typed `ErrNotFound`. The reason is logged at debug level
   with escaped attributes and never reaches the response.

Filenames that **exist on disk** but cannot be served safely are hidden from
listings, search and sums, and logged once per scan:

- names containing control characters (CR, LF, TAB, …);
- names containing `\`;
- names that are invalid UTF-8.

Names with `"`, `<`, `>`, quotes or bidi controls are served, but always escaped
(see 3.6 and 3.7).

### 3.4 Listings (`internal/listing`)

- `root.Open(dir)` → `ReadDir`, filtered with the same rules as the resolver: hidden,
  unsafe names, non-regular files, symlinks when not following.
- Sorted directories first, then case-insensitive name order. Paginated at `page_size`
  (default 500) via `?page=N`; invalid `page` values are a 404.
- Read on demand, no cache. At this scale that is cheaper than keeping a cache coherent.
  The directory is read in batches of 256 and only a compact record (name, sort key, size,
  mtime) is kept per eligible entry, about 130 bytes of live heap per entry; each name is
  lowered once for the sort and ASCII names skip the Unicode case-fold transformers.
  Stat'ing only the requested page would save nothing: a directory opened through an
  `os.Root` has every entry `lstat`ed by `ReadDir` itself (Go `os.newUnixDirent`).
- Weak `ETag` = hash of (render salt: build, site, language, assets...; page number, page
  size, total; each entry's name, directory flag, size and mtime). Nothing rendered depends
  on hash state. `Cache-Control: no-cache` so clients revalidate and get `304`; a `304` costs
  the same directory read as a `200`.

### 3.5 Downloads

- `http.ServeContent(w, r, name, mtime, *os.File)`, so Linux uses `sendfile` and
  Range/If-Range/HEAD/304/416 come from the stdlib.
- `Content-Type: application/octet-stream` is set before `ServeContent`, which stops sniffing.
- `Content-Disposition: attachment; filename="<ascii-fallback>"; filename*=UTF-8''<pct-encoded>`.
  The fallback keeps `[A-Za-z0-9._ ()+-]` and replaces everything else with `_`.
- **ETag (Deviation):** a strong ETag, always
  `"<base64url(HMAC-SHA-256(k, ino|size|mtime_ns))[:22]>"`, which is stable for the file's
  lifetime. The brief asked to switch to the content hash once known, but then the
  ETag would change while a client is mid-download. That breaks `If-Range`, and a
  50 GB transfer restarts from zero. The content hash goes in `Repr-Digest` instead (and
  the hash cache is keyed on the same stat tuple, so a hash-based ETag would not close the
  R16 gap either).
  - `k` is 32 random bytes in `<cache_dir>/etag.key` (mode 0600, created atomically at the
    first start: temp file, fsync, rename, directory fsync). It is never logged. With the
    key, a client that knows the size (`Content-Length`) and the mtime (`Last-Modified`)
    cannot brute-force the inode from the ETag, which an unkeyed hash allowed in seconds for
    files with whole-second mtimes (security review L-01).
  - The device number is not an input: the URL already scopes the file to one source, and
    network, overlay and btrfs filesystems get a new anonymous device number on remount,
    which would change every ETag and restart `If-Range` resumes.
  - Losing the key (a wiped cache volume) changes every ETag once, like a cache wipe. A key
    file of the wrong size or type is replaced with a warning; an unreadable one stops the
    server at startup rather than changing ETags on every restart.
- `Repr-Digest: sha-256=:<base64>:` (RFC 9530) on `200`, `206` and `HEAD`, only when the
  cache has an entry whose full `(dev, ino, size, mtime_ns)` tuple equals the `fstat` of the
  file that was opened for this response. Otherwise the header is omitted.
- Range abuse: if `Range` contains more than `limits.max_ranges` (default 8) ranges,
  or overlapping/unsorted ranges, the response is `416`. This happens before
  `ServeContent`, which would otherwise accept up to its internal limits.
  The guard mirrors Go's `parseRange` so the two cannot disagree: the comma count is
  checked first; a multi-spec header with any unparseable spec is `416`; a zero-length
  suffix (`bytes=-0`) is `416`; positions are parsed like Go (a leading `+` is accepted,
  CR/LF are trimmed as Go does). A differential fuzz target compares both parsers.
- Empty files: `Range` is ignored (full `200`, empty body).
- Any status >= 400 produced inside `ServeContent` (416, 412, ...) is intercepted and
  rendered as the generic error page, or an empty body for statuses that have no page
  (e.g. 412), with the same security headers.
- Never compressed (`Accept-Encoding` is ignored), no `WriteTimeout`. Downloads are bounded by connection caps (3.8), not time.

### 3.6 HTML UI (`internal/web`, `web/`)

- `html/template` only, pages: home, listing, search, error (single generic 404/405 page).
  Every template is parsed at startup from `embed.FS`; parse errors are fatal.
- Filenames render inside `<bdi>` so bidi controls cannot reorder surrounding text;
  `title` carries the full name (auto-escaped attribute context). Inside the isolate an
  override would still reverse the rest of the name (`invoice⟨U+202E⟩fdp.exe` shown as
  `invoiceexe.pdf`), so every displayed copy of a name (link text, `title`, the visually
  hidden labels, crumbs, search segments, and live search via `web/src/bidi.ts`) shows the
  controls U+200E, U+200F, U+061C, U+202A–U+202E and U+2066–U+2069 as `⟨U+202E⟩`
  (`web.ShowBidi`). Hrefs, `Content-Disposition` and the JSON API keep the real name
  (security review L-02).
- Accessible names (copy and download links) are visually hidden text containing the
  `<bdi>`-wrapped file name, not `aria-label`, so the name stays isolated for screen readers.
  `<title>` segments have bidi controls stripped and are wrapped in FSI/PDI. A skip link
  precedes the header. The table wrapper is a `<section>` labelled by the `<h1>` (a region
  landmark that is keyboard-scrollable). "Copied" is announced through one page-level
  `role=status` region; the visual tooltip is `aria-hidden`.
- The search form targets `/-/search`. The `SHA256SUMS` footer text has no link until M5.
- Copy-link uses `base_url` + escaped path. URLs never depend on the `Host` header.
- Dates: `<time datetime="RFC3339">` plus an absolute string `<day> <mon> <year> HH:MM`
  (month name localized), formatted server-side in `timezone` (default `UTC`; `time/tzdata`
  embedded). The zone name is shown once, in the column header.
- i18n: `internal/i18n/{en,it}.json` embedded; language from config (`language: auto|en|it`)
  or `Accept-Language` (header truncated to 256 bytes, then matched with
  `golang.org/x/text/language`; a header cut into a malformed tag falls back to English).
  `Vary: Accept-Language` is set on HTML only when `language: auto`. Error pages are
  pre-rendered per language at startup.
- Assets: `web/src/*.ts` (strict) and `web/src/app.css`, bundled by esbuild (`web/build.mjs`)
  into `web/dist/` with content-hash names (8-character base32) and a `manifest.json`.
  `.br`/`.gz` siblings are produced at build time for CSS, JS and SVG only (fonts are
  already compressed). The Go package `github.com/saddemu/safeftp/web` embeds `web/dist`;
  `internal/web` reads the manifest. `make web` needs Node 26 and `npm ci --ignore-scripts`;
  `make web-repro` builds twice and diffs.
- `/-/static/<file>` is served from memory by exact hashed name only (no filesystem lookup,
  no directory listing). `Cache-Control: public, max-age=31536000, immutable`,
  `Vary: Accept-Encoding`; encoding is chosen br > gzip > identity with strict RFC 9110
  qvalues and sticky refusals (an encoding refused with `q=0`, directly or via `*`, is never
  sent). `Range` is ignored and there is no ETag, since the name is the version. A found
  asset is not rate-limited; a miss is the generic 404 and is rate-limited like any other.
- Dynamic HTML is gzip-compressed in-process (stdlib) when accepted and the body is at least
  1 KiB (the generic error pages are about 1.2 KB, so they compress too), with
  `Vary: Accept-Encoding`. The weak listing ETag is shared across encodings and is salted by
  a render key (version, `site_name`, sections, `base_url`, `timezone`, asset digest) and the
  language. Pages carry no secrets, so BREACH does not apply.
- JS modules (all optional; the page is complete without them):
  - `shortcuts.ts`: `/` focuses search unless focus is in a field.
  - `copy-link.ts`: Clipboard API with feature detection. On failure it reveals a
    pre-selected read-only input with the URL. Icon morph and "copied" tooltip last 1.5 s.
  - `live-search.ts` (M4): 150 ms debounce after the last key; each request aborts the
    previous one (`AbortController`, aborts are silent) and only the response matching the
    current input is rendered. Results are prepended to `<main>` and the listing is hidden;
    the listing returns when the input has fewer than 2 runes, is empty, or on Escape. Enter
    submits the form to the HTML page. A result `href` is used only if it is a same-origin
    absolute path. A fade and translate stagger (at most 120 ms in total) runs only under
    `prefers-reduced-motion: no-preference`. The result count is announced through the
    page-level `role=status` region. Everything is built with `createElement`,
    `textContent` and `setAttribute`.
- **Trusted Types:** CSP adds `require-trusted-types-for 'script'; trusted-types 'none'`.
  No code needs a sink, so no policy exists. Chromium and Safari ≥ 26 enforce it;
  older WebKit ignores the directive harmlessly. Verified by Playwright on both engines.
- Fonts: JetBrains Mono 400/500/700, subset to Basic Latin + Latin-1 Supplement +
  Latin Extended-A + needed punctuation and arrows. Subsetting is done once by
  `scripts/subset-fonts.sh` (pyftsubset, JetBrains Mono v2.304 from a sha256-pinned zip)
  and the woff2 files are committed with `web/fonts/OFL.txt`; `NOTICE` carries the
  attribution. `font-display: swap` plus metric-compatible fallback (`size-adjust`) keeps
  CLS ≈ 0.
- Motion: only `transform`/`opacity`, 120–200 ms ease-out; `@view-transition { navigation: auto; }`;
  everything gated by `@media (prefers-reduced-motion: no-preference)`.

### 3.7 Search (`internal/search`, `internal/scanner`)

Tests are written first; the query parser and folding are fuzzed (`FuzzParseQuery`,
`FuzzFold`); `make test` enforces coverage ≥ 90% on `internal/search`.

- **Index:** an immutable slice of `{section, source, relpath, name, size, mtime, folded}`,
  swapped atomically by the scanner. Only served-eligible files are indexed (same
  eligibility as listings: regular, non-hidden files; a file the server cannot read is still
  listed and found, and its download returns 404, see R13).
- **Scanner:** one ticker (`rescan_interval`); the first scan runs asynchronously at start.
  Symlinks are never descended; a symlink is indexed only when `follow_symlinks` is on and
  its target is a regular file inside the root, so cycles are impossible. The context is
  checked every 256 entries. A scan stops at **200,000 files** and logs one warning per
  rescan. Sections fill in config order, so when the cap is hit later sections may be
  unsearchable. A failed or cancelled scan keeps the previous index. Shutdown stops the
  scanner before the roots are closed; a syscall hung on a stalled mount makes that wait
  unbounded (R11 family).
- **Folding:** per rune: NFD (`golang.org/x/text/unicode/norm`) → drop `Mn` marks →
  case fold (`cases.Fold`), with an ASCII fast path. An offset table maps folded runes back to
  original runes, so highlight spans are exact on the original name.
- **Query:**
  - trimmed; invalid UTF-8 or control characters are rejected;
  - 2–100 runes, otherwise an empty result with a localized message, never an error code;
  - split on whitespace into at most 8 tokens (extra words are ignored);
  - no regex or glob semantics. Every character is literal.
- **Match:** every token is a substring of the folded relpath (AND). Results are capped
  at 200 (`truncated` is set when more matched), ordered by (section order, name match before
  path match, path, source), and grouped by section.
- **Highlight:** the template receives `[]Segment{Text string; Hit bool}` computed on the
  original runes and wraps hits in `<mark>`. No HTML is produced in Go code.
- **HTML page** (`/-/search`): `Cache-Control: no-store`, `Vary` as for other HTML, gzip from
  1 KiB, behind the HTML rate limiter. GET and HEAD only.
- **JSON** (`/-/api/search`):
  `{"q":…, "total":…, "truncated":bool, "groups":[{"section":…, "items":[{"name":…, "path":…, "href":…, "size":…, "mtime":…, "segments":[{"text":…, "hit":bool}]}]}], "ready":bool, "message":…}`.
  `application/json`, the same security headers, `Cache-Control: no-store`, gzip when
  accepted. `ready` is false while the first scan runs, and `message` carries the localized
  reason when there are no results to show. `path` is the display form `/section/source/rel`;
  `href` is the path-escaped absolute path (no `base_url`); `mtime` is RFC 3339 in the
  configured `timezone`.
- **No pagination:** the `page` parameter is ignored on search. Hostile queries (control
  characters, over-long, invalid UTF-8) always give 200 with a message.
- **Logging:** the query text is logged only with `log.queries: true` (at most 100 runes, on
  search routes only). The HTML `<title>` copy of the query has bidi controls stripped.
- With `Options.Search` unset the endpoints answer as "not ready", never panic.

### 3.8 HTTP hardening (`internal/server`)

- `http.Server`:
  - `ReadHeaderTimeout: 10s`, `ReadTimeout: 30s` (GET/HEAD have no body);
  - `IdleTimeout: 120s`, `MaxHeaderBytes: 16 KiB`;
  - no `WriteTimeout`.
- There is no `http.TimeoutHandler`. `limits.handler_timeout` (default 10s) is a context
  deadline on HTML, search and sums requests. `listing.List` checks it cooperatively: before
  opening the directory, at entry 0 and every 64 entries. A blocking `ReadDir` on a stalled
  filesystem (for example a hung NFS mount under `/mnt/data`) is **not** interrupted; the
  deadline only takes effect once it returns. `DeadlineExceeded` gives the generic 503 with
  `Retry-After: 5` (the same value as a request that finds no free work slot, below); `Canceled`
  gives the generic 503 without `Retry-After`. Only a `SHA256SUMS` that is still being hashed
  answers `Retry-After: 30`. A hung mount therefore holds the client connection past the
  deadline (threat model R11): set nginx `proxy_read_timeout` and `proxy_connect_timeout`.
- **Work slots (M-02):** listings, search (HTML and JSON) and `SHA256SUMS` (and its
  `.minisig`) take one of `max(8, 4 × GOMAXPROCS)` global slots after the per-IP token. The
  wait is bounded by the same `handler_timeout` deadline; a request that gets no slot in time
  is answered `503` with `Retry-After: 5`. The token bucket bounds how often one address
  starts work; the slots bound how much runs at once, so peak memory is the slot count times
  the per-request peak. A listing hung on a stalled mount keeps its slot (R11).
  Panics are no longer converted by `TimeoutHandler`, so they keep their stack.
- Methods: `GET` and `HEAD` only; anything else gets `405` with `Allow: GET, HEAD` and the
  generic body. Requests with a body (`Content-Length > 0` or chunked) are rejected with 405 as well,
  with `Connection: close`, so the unread body cannot be parsed as a pipelined request.
- `DisableGeneralOptionsHandler: true`, so `OPTIONS *` is not answered by `net/http`.
- Errors generated by `net/http` itself (400, 431, 501, 505) have fixed bodies without
  reflection but lack our security headers (residual R9). Over-long targets give 431 or our 404.
- A client that half-closes the connection cancels the request context; a listing in
  progress then fails with the generic 503 at its next deadline check (nginx does not
  half-close upstream).
- After `ReadTimeout` (30 s) `net/http` may cancel `r.Context()` during a long response, so
  download-path code must not depend on `r.Context()` (relevant for M5 hashing/digests).
- Security headers on **every** response, downloads included:
  - the CSP from the brief, plus Trusted Types;
  - `X-Content-Type-Options`, `Referrer-Policy: no-referrer`;
  - `Permissions-Policy`, disabling the listed features (accelerometer, camera,
    geolocation, gyroscope, magnetometer, microphone, payment, usb, interest-cohort,
    clipboard-read) and allowing only `clipboard-write=(self)`;
  - COOP and CORP `same-origin`;
  - `Strict-Transport-Security: max-age=63072000; includeSubDomains` when `hsts: true`.
- **Client IP:** the TCP peer, unless the peer is inside `trusted_proxies` (CIDRs). In that case the
  client IP is found by walking `X-Forwarded-For` from the right: the first address that is not a
  trusted proxy wins. The walk is capped at 32 hops; an unparsable or zoned (`fe80::1%eth0`)
  entry, or a cap overrun, falls back to the peer. Headers from untrusted peers are ignored.
  The limiter keys IPv6 clients by their /64, so rotating addresses inside a prefix shares one bucket.
  **Deviation:** no `CF-Connecting-IP` support. If Cloudflare is ever put in front,
  nginx's `real_ip_header` handles it and the app still sees a clean `X-Forwarded-For`.
  This removes one header from the attack surface.
- **Limits** (all configurable):
  - `limits.downloads_per_ip: 16` (room for `aria2c -x8 -s8` plus a second download);
  - IPv6 /64s of one /48 share `2 × downloads_per_ip` download slots (no extra key), so one
    allocation cannot hold the whole pool;
  - `limits.downloads_total: 128`;
  - `limits.html_rps: 10` with burst 20, token bucket per IP (IPv6: per /64), for pages, search and sums;
    the token is also charged on 301 and 404 responses, so probing costs the same as browsing;
  - `limits.max_ranges: 8`;
  - `page_size: 500`.
  Exceeding a limit returns `429` with `Retry-After` (the remaining wait for the token
  bucket; a fixed 5 s for downloads, whose slots free only when a transfer ends). There is
  no write timeout: a client that stops reading holds its download slot until the reverse
  proxy's `send_timeout` (60 s in the example) drops it. A deployment without a proxy has
  no such bound (threat model R3). A full limiter table evicts the least
  recently seen of 64 sampled entries, so a new key is always admitted and a flood of new
  keys costs constant CPU.
- **Logging:** `slog` JSON to stderr. Access log fields: time, method, escaped path,
  status, bytes, duration, client IP (anonymised to /24 or /48 when `log.anonymize_ip: true`).
  User input is only ever a structured attribute, never part of the message string.
  No query strings for search unless `log.queries: true`.

### 3.9 Integrity (`internal/integrity`, `internal/minisign`)

- **Cache:** `<cache_dir>/hashes.json` (default `/var/cache/safeftp`), written via temp file +
  `fsync` + `rename` + `fsync` of the directory. Entry key is `section/source/relpath`; the
  value is `{dev, ino, size, mtime_ns, sha256}`, and all fields are required. An entry is
  valid only if all four stat fields match the current file. A mismatch triggers a rehash
  and a `WARN file changed` log with the old and new tuple. Loading is bounded: only a
  regular file up to a size limit is read. A file that does not parse or has wrong types
  is moved to `hashes.json.corrupt-<unix>` (with `-N` appended on a clash), a warning is
  logged, and the server starts with an empty cache.
- **Hasher:**
  - streams through `crypto/sha256` with one 1 MiB read buffer per worker, reused for every
    file (a buffer per file let a first pass over many small files outrun the GC, security
    review M-03); workers, max and busy rates as in 3.1;
  - opens files safely: `Lstat` of every path component, `O_NONBLOCK`, `fstat` must say
    regular file, and `os.SameFile` against the checked inode;
  - compares the stat tuple before and after reading; if the file changed while it was
    hashed, the result is discarded and the file is re-queued once;
  - for large files it checkpoints the marshalled SHA-256 state
    (`encoding.BinaryMarshaler`) every 1 GiB under `<cache_dir>/checkpoints/`, so a
    restart resumes a 50 GB hash instead of restarting it. A checkpoint for a different
    tuple, or a damaged one, is ignored;
  - racy-clean guard: a write that lands in the same timestamp tick as the last stat
    leaves the 4-tuple unchanged, so a torn read could be cached for good. A file whose
    mtime or ctime is within 2 s of the start of its hash (and not later than 2 s after
    its end) is therefore not cached, writes no checkpoint, and is not requeued; the next
    scan sees a cache miss and retries it. Operator-visible effect: a file written within
    2 s of being hashed waits one more `rescan_interval`. A timestamp further in the
    future (clock skew, `tar`/`rsync` from a fast clock, NFS) can never age out, so that
    file is cached normally and a `WARN timestamp in the future` is logged;
  - a file that cannot be opened for reading (`EACCES`) has its cache entry deleted and is
    hidden from the listing, search and SUMS until it becomes readable (the state is in
    memory only; after a restart the file is listed until the hasher's next attempt,
    and each rescan makes at most one attempt per unreadable file).
- **Sums:** `/-/sums/<section>/<source>/<rel>/SHA256SUMS` lists the files directly inside
  the directory, in GNU format `<hex>  <name>\n`. Names that need it are escaped GNU-style
  (a leading `\` on the line, `\\`, `\n` and `\r` inside the name); this is unreachable for
  names that pass `SafeName`, and is kept as defence in depth. If any eligible file in
  the directory is not hashed yet, the response is `503` with `Retry-After: 30` and a
  localized "checksums in progress" page, never a partial list. A directory with any
  eligible file that never gets hashed (beyond the 200,000-file cap, persistent `EIO`, a
  file that is constantly being written) stays `503` indefinitely despite
  `Retry-After: 30`. (**Builder's call**: a partial list would let `sha256sum -c` "pass"
  while skipping files.) Successful responses
  carry a strong ETag and `Content-Disposition: attachment`. There is no SUMS for a
  section or a virtual level, nor for a directory reached through a symlink (follow mode),
  because the scanner never hashes through links. Inside a source, the page footer links to
  the directory's SUMS.
- **minisign:** an unencrypted secret key (`minisign -G -W`) mounted as a Docker secret
  (`/run/secrets/minisign.key`), path in `signing.key_file`, checked at startup by
  `config.CheckSigning` (missing, unreadable, encrypted or malformed: clear error;
  `signing.public_key`, if set, must match). Signatures use the prehashed `ED` format
  (BLAKE2b-512 → Ed25519). The trusted comment is
  `timestamp:<unix>\tfile:SHA256SUMS\turl:<base_url>/-/sums/.../SHA256SUMS`; the limits
  are 1003 bytes for the untrusted and 8173 for the trusted comment, and a URL too long
  to sign gives the generic 404. `SHA256SUMS.minisig` is generated on request and cached in
  memory per (body hash, URL), 1024 entries. Without a key there is no `.minisig` route
  (404). The public key (`signing.public_key`) is shown in the page footer only when it is
  set; when unset, the derived key is only logged at startup.
  CI (job `minisign`) verifies output with the real `minisign -V` (≥ 0.10) and GNU
  `sha256sum`; the job fails if either tool is missing, so it cannot be skipped.
- `safeftp verify [-config …] [-update]`:
  - walks with the scanner's own eligibility function (`scanner.Files`), so it sees
    exactly what the server would hash;
  - re-hashes every eligible file and compares against the cache;
  - prints one line per difference: `MISMATCH` (same tuple, different hash), `CHANGED`
    (tuple differs), `MISSING` (not cached), `GONE` (cached, file absent) and
    `UNREADABLE`, then a summary line;
  - exit code: `0` clean; `1` on any `MISMATCH` (read-only run) or a config/cache error;
    `2` on any `UNREADABLE` file (including EIO on a failing disk) with no `MISMATCH`, when
    `-update` is refused because a server holds the cache lock, or on a usage error;
    with `-update`, `0` even with mismatches (one stderr warning per overwritten baseline)
    unless the lock is refused or an error occurs;
  - on an incomplete walk, `GONE` is marked "walk incomplete, not pruned" and `-update`
    deletes nothing; a source that walked empty is never pruned;
  - read-only by default (the cache is opened without creating anything); `-update`
    rewrites the cache and warns when it overwrites a `MISMATCH` baseline. Both use the
    same cache file, so run `-update` with the server stopped.

### 3.10 Configuration (`internal/config`)

YAML, strict decoding (unknown keys are an error). Defaults are shown in the README reference.
Validation is fail-fast with one clear line per error:

- section and source names match `^[a-z0-9][a-z0-9_-]{0,63}$`;
- no duplicates;
- names cannot be `-` (the reserved prefix);
- each path exists, is a directory, and is opened as `os.Root` at startup;
- `base_url` is absolute `https://` (or `http://` with `allow_insecure_base_url: true`
  for local testing) and is origin-only. It is normalised (lowercase scheme/host, default port
  dropped, single trailing dot stripped). Rejected: userinfo, path/query/fragment (including a
  bare `?` or `#`), non-ASCII or percent-encoded hosts (use the punycode `xn--` form), IPv6
  zones, ports outside 1-65535;
- CIDRs parse;
- the cache dir is writable (`hash.workers` and the rates must be positive);
- if `signing.key_file` is set, it is read and parsed at startup (`config.CheckSigning`),
  and `signing.public_key` must match it.

**Writability probe:** `syscall.Access(path, W_OK)` on each root (no `x/sys` needed).
If any root is writable, it logs `WARN`; with `strict: true` it exits.

### 3.11 CLI (`cmd/safeftp`)

`safeftp serve | verify | healthcheck | version`, stdlib `flag`. Default listen address
`:5803`, the same port published on the host loopback and used as the nginx upstream.
`serve -config <path>` (default `/etc/safeftp/config.yaml`) loads the config and serves until
SIGINT/SIGTERM, then shuts down gracefully (the hasher stops before the roots close).
`verify [-config <path>] [-update]` is described in 3.9; exit codes `0`/`1`/`2` as above (`2` for unreadable files, a refused cache lock or a usage error). `healthcheck [-url <url>]` (default
`http://127.0.0.1:5803/-/healthz`) sends one `GET` with a 2 s timeout and exits 0 or 1.

## 4. Dependencies

### Go (runtime, compiled into the binary)

| Module | Why the stdlib is not enough |
|---|---|
| `go.yaml.in/yaml/v3` | The stdlib has no YAML parser; YAML is required for inline `configs:` in compose. |
| `golang.org/x/text` | Unicode NFD and case folding for accent-insensitive search; `Accept-Language` matching. |
| `golang.org/x/crypto` (`blake2b` only) | BLAKE2b-512 is required by the minisign prehashed signature format. |

### Go tools (separate `tools/go.mod`, never linked into the binary)

`gofumpt`, `golangci-lint`, `govulncheck`, via `go tool`.

### Frontend (devDependencies only, nothing shipped from npm)

`esbuild`, `typescript`, `@biomejs/biome`, `@playwright/test`, `@axe-core/playwright`,
`html-validate`, `@lhci/cli`. Lockfile committed; `npm ci --ignore-scripts` in CI and in
the Makefile. `go.mod` carries `ignore ./node_modules` so Go files inside npm packages are
never built or tested. Node 26 is needed to build; the dependency-review workflow allows a
few dev-only licences per package (BlueOak-1.0.0, PSF-2.0, FSL-1.1-Apache-2.0 for
`sentry` via `@lhci/cli`).

### Images

- `node:<lts>-alpine` and `golang:1.27-alpine` are build stages only.
- `gcr.io/distroless/static-debian12:nonroot` is the runtime.

All images are pinned by digest. Dependabot (docker ecosystem) bumps the ones in the
`Dockerfile`; the pins it cannot see are bumped by hand (see CONTRIBUTING, "Maintenance of
pinned tools").

## 5. Repository layout

```
.
├── cmd/safeftp/                 main, subcommands
├── internal/
│   ├── config/                  load, defaults, validate
│   ├── resolve/                 URL → os.Root file   (fuzz, ≥90% cov)
│   ├── listing/                 directory views, filters, pagination
│   ├── search/                  fold, index, query   (fuzz, ≥90% cov)
│   ├── integrity/               hash cache, hasher, sums, minisign
│   ├── scanner/                 periodic walk, feeds search + integrity
│   ├── server/                  router, handlers, middleware, limits, realip
│   ├── web/                     templates, asset manifest lookup
│   └── i18n/                    en.json, it.json
├── web/                         Go package `github.com/saddemu/safeftp/web` (embed.go, embeds dist/)
│   ├── src/                     *.ts, app.css
│   ├── fonts/                   JetBrains Mono subsets (woff2) + OFL.txt
│   ├── build.mjs                esbuild + fingerprint + br/gzip
│   └── dist/                    build output (gitignored, except .keep)
├── test/
│   ├── attack/                  >50-case malicious corpus, httptest integration
│   ├── e2e/                     Playwright (chromium, webkit), axe, html-validate
│   └── load/                    oha scripts, fixture generator
├── examples/                    nginx.conf.example, config.yaml.example
├── scripts/                     subset-fonts.sh, coverage-gate.sh
├── tools/go.mod                 dev tools
├── docs/                        architecture.md, threat-model.md
├── .github/
│   ├── workflows/               ci, codeql, scorecard, dependency-review, release
│   ├── dependabot.yml
│   └── ISSUE_TEMPLATE/, PULL_REQUEST_TEMPLATE.md
├── compose.yaml                 ready to use (fictitious paths), app only
├── Dockerfile  .dockerignore  .gitignore  .editorconfig
├── .golangci.yml  biome.json  tsconfig.json  package.json  package-lock.json
├── .pre-commit-config.yaml  .gitleaks.toml  .hadolint.yaml  lighthouserc.json
├── Makefile
├── README.md  SECURITY.md  CONTRIBUTING.md  CODE_OF_CONDUCT.md  CHANGELOG.md
└── LICENSE  NOTICE
```

Go module path: `github.com/saddemu/safeftp`. Image: `ghcr.io/saddemu/safeftp`. These
identify the public repository and are the only owner-specific strings allowed in the repo.

## 6. Container and compose

- **Dockerfile** (every base image pinned by `@sha256:`):
  1. `web` stage (`--platform=$BUILDPLATFORM`): `npm ci --ignore-scripts && node web/build.mjs`.
  2. `build` stage (`--platform=$BUILDPLATFORM`): `CGO_ENABLED=0 go build -trimpath
     -ldflags "-s -w -buildid= -X 'main.version=${VERSION}'"` with `GOOS`/`GOARCH` from
     `TARGETOS`/`TARGETARCH`, so Go cross-compiles and no RUN step ever runs under
     emulation (no QEMU/binfmt anywhere). `SOURCE_DATE_EPOCH` is a build arg for reproducibility.
  3. Runtime: `gcr.io/distroless/static-debian12:nonroot`; `USER 65532:65532`;
     `HEALTHCHECK` = `safeftp healthcheck`. The image contains exactly two things: the
     binary `/safeftp` and an empty cache directory `/var/cache/safeftp` (mode `0700`, owned
     by 65532:65532), which a new named volume inherits so no root init step is needed.
     No `testdata/`, no key material, no shell. `scripts/image-check.sh` (`make image-check`)
     saves the image and asserts that exact file list, the user, the entrypoint and the
     healthcheck.
- **Reproducibility.** `make image-repro` builds `linux/amd64` twice with the same
  `SOURCE_DATE_EPOCH` in an ephemeral `docker-container` builder (digest-pinned
  `moby/buildkit`, `rewrite-timestamp=true`) and requires identical image config digests.
- **compose.yaml:**
  - `read_only: true`, `user: "65532:65532"`, `cap_drop: [ALL]`;
  - `security_opt: [no-new-privileges:true]`;
  - `tmpfs: /tmp:size=8m`;
  - `pids_limit: 256` (counts Go OS threads: keep above `limits.downloads_total` + ~32), `mem_limit: 128m`, `memswap_limit: 128m` (no swap), `cpus: 1.0`,
    `GOMEMLIMIT=100MiB`;
  - `stop_grace_period: 75s` (worst-case graceful shutdown is about 70 s);
  - data mounts `:ro`;
  - named volume `cache` at `/var/cache/safeftp`;
  - `ports: ["127.0.0.1:5803:5803"]`;
  - a fixed subnet `172.30.53.0/24` (gateway `172.30.53.1`);
  - healthcheck with `start_interval` (needs Docker Engine 25+);
  - `local` log driver with rotation;
  - the minisign key as a Docker secret at `/run/secrets/minisign.key` (host file
    `chown 65532` and `chmod 0400`: compose file secrets keep the host owner and mode).
- **Smoke tests** (`scripts/compose-smoke.sh`, CI job `container`): start the real stack
  with a generated fixture tree and assert the hardening, the `:ro` data, cache persistence
  across a restart, security headers, Range, and the logged client IP for a forged
  `X-Forwarded-For`. The scripts need Compose 2.24+ (`!reset`/`!override` in their
  override file) and use the fixed subnet, so `compose-smoke.sh` and `nginx-check.sh` cannot
  run at the same time, nor next to a stack on that subnet.
- **No bundled TLS proxy (Deviation).** The brief's Caddy `tls` profile is dropped;
  the operator runs nginx on the host.
  - nginx connects to `127.0.0.1:5803`. Docker's userland proxy makes that connection
    reach the app from the compose network gateway, not from 127.0.0.1. The compose network
    therefore has a fixed private subnet, and the example config trusts only that
    gateway address in `trusted_proxies`.
  - `examples/nginx.conf.example` covers:
    - TLS, `http2`, optional `http3`, and the HTTP→HTTPS redirect (ACME http-01 note);
    - GET/HEAD only (`405` with `Allow`, plus `limit_except GET HEAD { deny all; }`);
    - `proxy_buffering off`, `proxy_request_buffering off` and `proxy_max_temp_file_size 0`,
      so 50 GB files are never spooled to nginx temp files;
    - Range and `If-Range` pass-through;
    - `proxy_connect_timeout 5s` and explicit long `proxy_read_timeout` and
      `proxy_send_timeout` for long transfers (R11), and `send_timeout 60s` (time between two
      writes, not a total), which drops clients that stop reading and frees their download
      slots (R3);
    - an active `limit_conn` of 32 concurrent requests per client address;
    - `proxy_set_header X-Forwarded-For $remote_addr`, which overwrites the header
      instead of appending to it;
    - `gzip off` for file paths;
    - an upstream keepalive pool;
    - a search-safe `log_format` (`$uri`, not `$request`) for the search routes and at
      server level (R14);
    - a commented per-/48 `limit_req` setup (R10);
    - a commented `real_ip_header CF-Connecting-IP` block for anyone behind Cloudflare.

    HSTS is emitted by the app (`hsts: true`), not duplicated in nginx. `scripts/nginx-check.sh`
    runs `nginx -t` and a containerised nginx to app Range, no-spooling and header test.
- The uid 65532 must be able to read the host data. The README documents the
  options: world-readable files, or a group added with `group_add`.

## 7. CI/CD and supply chain (`.github/workflows`)

Every workflow:
- starts from top-level `permissions: {}`, with per-job minimal grants;
- pins every action by full commit SHA, with a version comment;
- runs `step-security/harden-runner` in audit mode.

**Tool pinning, minimal third-party actions.** `ci.yml` and `release.yml` use only GitHub-owned
actions (`actions/*`, `github/*`) and `step-security/harden-runner`. `scorecard.yml`
additionally uses `ossf/scorecard-action` (SHA-pinned, allow-listed; job permissions
`actions: read`, `contents: read`, `security-events: write` for the SARIF upload and
`id-token: write` to publish results). Every other tool runs from a container
image pinned by `@sha256:` (Trivy, hadolint, BuildKit, helper images) or from a release binary
whose SHA-256 is verified before use (gitleaks, cosign, syft; `scripts/release-tools.sh`). Trivy
is deliberately never used through its action (see the comment in `ci.yml`).

| Workflow | Trigger | Jobs |
|---|---|---|
| `ci.yml` | push, pull_request | **go**: gofumpt check, golangci-lint, `go test -race -coverprofile`, coverage gate (resolve and search ≥ 90%), fuzz 30 s per target, govulncheck. **web**: `npm ci --ignore-scripts`, biome ci, `tsc --noEmit`, build. **e2e**: Playwright chromium and webkit, axe, html-validate, Lighthouse CI (a11y and best-practices ≥ 95). **container**: `make lint-docker` (hadolint), `make image image-check image-repro`, Trivy image and filesystem scans (fail on HIGH/CRITICAL, unfixed ignored; digest-pinned image), `scripts/compose-smoke.sh` and `scripts/nginx-check.sh`. **secrets**: gitleaks over full history (pinned binary, checksum-verified). **minisign**: installs minisign ≥ 0.10 and GNU `sha256sum` (the job fails if either is missing), runs the interop, golden and sums tests, and checks served `.minisig` files with the real `minisign -V` (`scripts/minisign-interop.sh`). |
| `codeql.yml` | push, PR, weekly | CodeQL `go` and `javascript-typescript` |
| `scorecard.yml` | push to main, weekly | OpenSSF Scorecard, SARIF to code scanning, publish results |
| `dependency-review.yml` | pull_request | fail on vulnerable or disallowed-license dependencies |
| `release.yml` | tag `v*` | **verify** (read-only token): tag name validated and the tagged commit must be on `main`; lint and test; builds both architectures with the release flags (digest-pinned `moby/buildkit` in an ephemeral `docker-container` builder, `rewrite-timestamp=true`, `SOURCE_DATE_EPOCH` = tag commit time), content-checks each with `image-check`, computes the index digest without pushing, Trivy scan of both architectures. **publish** (environment `release`, which requires the owner's manual approval): rebuilds without pushing and refuses to push unless it reproduces the index digest `verify` checked; pushes to GHCR by digest only (no tag); `cosign sign --recursive` (keyless, index and platform manifests); per-platform syft SPDX SBOMs attested to the platform digests and SLSA provenance on the index (`actions/attest`); only then `docker buildx imagetools create` adds the tags, each checked to resolve to the signed digest (`scripts/check-release-order.sh` guards this order in CI). `latest` moves only for the highest final semver tag, decided in `verify` and re-checked at tag time. Only `publish` has `packages: write`, `id-token: write` and `attestations: write`. No QEMU/binfmt (see section 6). |

- **Dependabot** (native, no third-party app): gomod (root and tools), npm,
  docker, github-actions; weekly, grouped minor/patch. Picked over Renovate. It cannot see
  `HADOLINT_IMAGE` and `BUILDKIT_IMAGE` in the Makefile or the Trivy digest in the workflows;
  those are bumped by hand.
- **pre-commit:** gofumpt, golangci-lint (fast set), biome, gitleaks
  `protect --staged`, hadolint, end-of-file and trailing-whitespace fixers.
- **Makefile targets:** `fmt lint test fuzz scan e2e lhci build web lint-web web-repro bench
  lint-docker image image-check image-repro`.

Repository settings the owner enables on GitHub (documented in CONTRIBUTING; I cannot change them):
- branch protection or ruleset on `main` with required checks;
- the `release` environment (required reviewer, deployment tags `v*`; it already exists) and
  the tag ruleset `Release-tag` for `v*` (created disabled; enable it before the first release);
- private vulnerability reporting;
- secret scanning with push protection;
- Dependabot alerts.

## 8. Testing strategy

- **Unit tests first** for `resolve` and `search`, written before the implementation.
- **Fuzz:**
  - `FuzzResolve` asserts that any accepted path resolves strictly under the root and
    contains no rejected segment;
  - `FuzzParseQuery` asserts no panic and the length/token invariants.
- **Attack corpus** (`test/attack`): a table of more than 50 cases run against an
  `httptest.Server` with a fixture tree that contains:
  - a symlink out of the root;
  - a dotfile and a FIFO (created in the test);
  - a `/dev`-backed source to exercise device files;
  - files named with `"`, CRLF, `<script>`, and bidi controls.

  Every case asserts the status, and that the body contains no byte of a sentinel file
  placed outside the root. Header cases (spoofed `Host`/`X-Forwarded-*`/`CF-Connecting-IP`
  from untrusted and trusted peers,
  oversized headers, many ranges) assert headers too.
- **Integrity proof:** `test/e2e/integrity.spec.ts` (SUMS line equals the fixture's SHA-256, a
  Range-resumed `big.bin` hashes to it, `Repr-Digest` on HEAD, footer link, axe and
  html-validate) and `test/attack/resume_test.go` (interrupted download, `Range` resume, then
  the real `sha256sum -c`; skipped when `sha256sum` is absent).
- **e2e:** navigation, download plus Range resume, copy link (with permission granted and
  denied), search with and without JS, keyboard-only, reduced motion, axe with zero violations.
- **Bench:** Go benchmarks for resolve and search; `test/load` with `oha` against a
  multi-GB file to show throughput near link saturation; idle RSS/CPU sampling for the
  README hardware table.

## 9. Milestones

Each ends with `make lint test scan` (plus e2e from M3), a report, and a list of proposed
commit titles. **The maintainer commits; the implementer never runs `git commit` or `git push`.**

| # | Content |
|---|---|
| M0 | Repo hygiene: gitignore/dockerignore, editorconfig, Makefile, tools module, lint configs, pre-commit, gitleaks, CI/CodeQL/Scorecard/dependency-review workflows, Dependabot, SECURITY/CONTRIBUTING/CoC/CHANGELOG/NOTICE, README skeleton |
| M1 | `config` + `resolve`: tests first, then fuzz and implementation |
| M2 | `server` core: router, middleware, limits, real IP, listing, downloads, attack corpus |
| M3 | UI: templates, CSS, fonts, i18n, TS (shortcuts, copy-link), a11y, Playwright, Lighthouse |
| M4 | `search`: tests first, index, scanner, HTML and JSON, live search |
| M5 | `integrity`: cache, hasher with checkpoints, sums, Repr-Digest, minisign, `verify` |
| M6 | Dockerfile, compose, `nginx.conf.example`, Trivy/hadolint, release workflow |
| M7 | Benchmarks, idle measurements, README (config reference, client usage, verification, security model, **recommended hardware**), final external-style security review |

## 10. Left to the builder

- Exact visual details within the brief's tokens, and the SVG icon paths.
- Internal type names and package-private structure.
- Exact JSON field names beyond those listed in 3.7, provided the client and tests agree.
- Default numbers not fixed above may be tuned after benchmarks, with the README updated.
