# SafeFTP — Threat model

Status: **approved**. Companion to [`architecture.md`](architecture.md).
Section numbers like §3.3 refer to that document.

## 1. System summary

A read-only HTTP file server, reachable by anyone on the Internet through the operator's
nginx on the host OS, which terminates TLS and proxies to the app on `127.0.0.1:5803`.
It serves files from read-only bind mounts, exposes per-directory SHA-256 sums with an
optional minisign signature, and has no accounts, uploads or admin interface.

## 2. Assets

| ID | Asset | Property to protect |
|---|---|---|
| A1 | Host filesystem outside the configured roots | Confidentiality: never read or disclosed |
| A2 | Host layout: real paths, mount points, usernames | Confidentiality: never disclosed |
| A3 | Served files | Integrity: what the client gets is what is on disk |
| A4 | Published checksums and signatures | Integrity and authenticity |
| A5 | minisign secret key | Confidentiality |
| A6 | Service availability and host resources (CPU, disk I/O, bandwidth, RAM) | Availability |
| A7 | Visitors' browsers | No XSS, clickjacking or content sniffing via served names |
| A8 | Visitors' privacy (IP addresses in logs) | Minimisation |
| A9 | Source repository, CI and published image | Integrity of the supply chain; no personal data |

## 3. Adversaries

| ID | Adversary | Capabilities | Out of scope |
|---|---|---|---|
| T1 | Anonymous remote user | Arbitrary HTTP requests: paths, methods, headers, query strings | — |
| T2 | Abusive client or botnet | High request rates, many connections, slow reads | Volumetric network DDoS (an upstream/CDN concern) |
| T3 | Network attacker between client and nginx | Read and modify traffic | — |
| T4 | Hostile file name | Someone able to place files in a served directory (operator mistake, synced folder) | Malicious *content* of files: SafeFTP serves bytes, it does not vouch for them |
| T5 | Attacker who has compromised the server or container | Can change files, cache and responses | Protecting downloads from them is only possible with an offline signing key |
| T6 | Supply-chain attacker | Compromised dependency, action, or base image | — |
| T7 | Contributor or maintainer mistake | Commits secrets or personal data | — |

## 4. Attack surfaces

| ID | Surface | Input |
|---|---|---|
| S1 | URL path | Raw path bytes, percent-encoding, Unicode |
| S2 | Query string | `q` (search); `page` (listings) |
| S3 | Request headers | `Host`, `X-Forwarded-For`, `X-Forwarded-Proto`, `Range`, `If-Range`, `If-None-Match`, `Accept-Language`, `Accept-Encoding`, header size |
| S4 | HTTP method and body | Non-GET/HEAD methods, request bodies |
| S5 | Filesystem content | File names, symlinks, special files, file changes during a transfer |
| S6 | Config file and secrets | YAML, minisign key file |
| S7 | Cache volume | `hashes.json` read at startup |
| S8 | Client-side JS | JSON search results, clipboard |
| S9 | Build and release pipeline | Workflows, dependencies, images |
| S10 | Logs | Values derived from user input |
| S11 | Static assets | `/-/static/<file>` path, `Accept-Encoding` |

## 5. Threats and mitigations

### 5.1 Path traversal and file disclosure (T1 → A1, A2; S1, S5)

| Threat | Mitigation | Test |
|---|---|---|
| `..`, `.`, absolute paths, `%2e%2e`, `%2f`, double encoding, mixed case, overlong UTF-8, fullwidth or one-dot-leader dots | Obtain the raw path with `resolve.RequestPath` (404 on a `RawPath` mismatch); split it before decoding; decode once; reject `.`/`..`, NFKC-equivalents, `/`, `\`, NUL, controls, invalid UTF-8, segments over 255 bytes, paths over 4096 bytes. All failures are an identical 404 (§3.3). | Unit tests, fuzz, attack corpus |
| Symlink out of the root | All file access goes through `os.Root`, which never escapes. With `follow_symlinks: false`, every prefix is `Lstat`ed and symlinks are refused. | Attack corpus, both settings |
| Symlink inside the root when following is disabled | Per-prefix `Lstat` (`os.Root` alone would follow it) | Unit test |
| Swap of a directory for a symlink between check and open (TOCTOU) | `os.Root` still bounds the open to the root. `os.SameFile` compares the checked and the opened inode. Mounts are `:ro` and the attacker needs filesystem write access. | Residual (R1) |
| Device, FIFO or socket | Rejected on `Lstat` before `open`; `O_NONBLOCK` on open | Attack corpus (FIFO created in the test, `/dev` source) |
| Dotfiles and `hidden_patterns` | Rejected per segment, by exact match and by case-folded + NFC-normalised match (so APFS, SMB and casefold filesystems cannot bypass); filtered from listings, search and sums | Attack corpus |
| Host path disclosure | URLs use section/source names only. Error bodies are generic. Scanner and hasher log the relative key and only the error kind (for example `permission denied`), never a host path; nothing is rendered. Config paths are never sent to templates. | Attack corpus asserts that no response contains `/data` or the fixture root |
| ServeMux path cleaning that turns `..` into a redirect revealing structure | Own top-level dispatcher; no `ServeMux` on the tree | Attack corpus: `..` gives 404, not 301 |

### 5.2 Injection into HTML, headers and sums (T4 → A7; S5, S8)

| Threat | Mitigation | Test |
|---|---|---|
| XSS via file name (`<script>`, `"`, `'`) | `html/template` contextual escaping everywhere. Client code uses `textContent`/`createElement` only, with no `innerHTML`. CSP without inline script or style, plus Trusted Types `'none'`. | Attack corpus (HTML body), e2e with a hostile fixture name |
| Header injection via `Content-Disposition` | Names with CR/LF or other controls are not served at all. `filename*` is percent-encoded and the ASCII fallback is whitelisted. | Attack corpus (header assertions) |
| Bidi spoofing (`invoice⟨U+202E⟩fdp.exe` shown as `invoiceexe.pdf`) | Names render inside `<bdi>`, so they cannot reorder the text around them. Inside the isolate an override still applies, so every displayed copy of a name (link text, `title`, visually hidden labels, crumbs, search segments, live search) shows the bidi controls U+200E, U+200F, U+061C, U+202A–U+202E and U+2066–U+2069 as `⟨U+202E⟩` instead (security review L-02). Hrefs and the JSON API keep the real name. Content-Disposition is percent-encoded, so clients see the escaped form. | Template tests, attack corpus, e2e (listing and live search) |
| Line injection into `SHA256SUMS` | Names with control characters or `\` are excluded from sums (and from serving), so each line is unambiguous. As defence in depth the writer uses GNU escaping (leading `\` on the line, `\\`, `\n`, `\r` in the name), which is unreachable for names that pass `SafeName`. | Unit test, real `sha256sum -c` |
| Clickjacking | `frame-ancestors 'none'` | Header test |
| MIME sniffing or inline rendering of a served HTML/SVG file | `application/octet-stream`, `attachment`, `nosniff`, CORP `same-origin` | Attack corpus |

### 5.3 Header and protocol abuse (T1, T2; S3, S4)

| Threat | Mitigation |
|---|---|
| Spoofed `X-Forwarded-For` / `CF-Connecting-IP` to dodge rate limits or poison logs | XFF honoured only from peers in `trusted_proxies` (the compose gateway in front of nginx), parsed right-to-left skipping trusted hops. The nginx example overwrites XFF with `$remote_addr`. `CF-Connecting-IP` is ignored by the app. |
| Spoofed `Host` to poison absolute links | Absolute URLs come only from `base_url`. `Host` is never used. |
| Methods other than GET/HEAD, request bodies, WebDAV verbs | 405 with `Allow: GET, HEAD`; bodies rejected |
| Many or overlapping ranges (amplification) | More than `max_ranges`, or overlapping/unsorted ranges, gives 416 before `ServeContent` |
| Oversized headers, slow headers (Slowloris) | `MaxHeaderBytes 16 KiB`, `ReadHeaderTimeout 10s`, `ReadTimeout 30s` |
| Pipelined request smuggled behind a refused request body | 405 for any request with a body sets `Connection: close`, so leftover bytes are never parsed as a request |
| Range parser divergence between our guard and `ServeContent` | The guard mirrors Go's `parseRange` (comma count, unparseable multi-spec, zero suffix, `+`, CR/LF); differential fuzz target |
| Hostile search `q` (S2) | Invalid UTF-8, control characters, fewer than 2 or more than 100 runes are answered with 200 and a localized message, never an error status. At most 8 tokens are used. Matching is literal: no regex, glob or `%`/`_` semantics. Repeated `q` or bad percent-encoding is an invalid query (same 200 and message); `page` is ignored. |
| Hostile or huge `Accept-Language` | Truncated to 256 bytes and passed only to the `x/text/language` matcher, which selects `en` or `it`; the value is never echoed, logged or used in a path. Garbage, `*`, `q=0` and over-long headers fall back to English. |
| Hostile `Accept-Encoding` | Parsed with strict RFC 9110 qvalues; an encoding the client refused is never sent. Only HTML (gzip, from 1 KiB) and `/-/static/` assets are ever compressed; downloads never are, with any header. |
| Probing `/-/static/` | Lookup is by exact name in the in-memory manifest built at startup: no filesystem access, no traversal, no listing. `Range` is ignored. Misses are the generic 404 and are rate-limited. |
| Clipboard misuse by the page script | Copy-link writes only on a user gesture and never reads the clipboard (`Permissions-Policy: clipboard-write=(self)` only); on failure it shows the URL in a read-only input. |
| BREACH (compression oracle) | Not applicable: compressed pages contain no secrets, tokens or per-user reflected input. |

### 5.4 Denial of service (T2 → A6)

| Threat | Mitigation | Residual |
|---|---|---|
| Request floods on HTML, search and sums | Per-IP token bucket; at most `max(8, 4 × GOMAXPROCS)` listings, searches and `SHA256SUMS` run at once (global work slots, waited for until the handler deadline, then `503` + `Retry-After: 5`); handler context deadline (`handler_timeout`, checked cooperatively; a `ReadDir` blocked on a hung filesystem is not interrupted, see R11), bounded in-memory index | Distributed floods: nginx `limit_req`/`limit_conn` or a CDN (R2); under a flood legitimate pages may get `503` while the slots are busy; hung mounts (R11) |
| Memory amplification by concurrent listings (security review M-02) | Every listing reads and sorts the whole directory (also for a `304`). The work slots bound how many run at once; each keeps a compact record per entry (about 130 bytes live, measured) instead of a `FileInfo`, lowers each name once and folds ASCII names without the Unicode transformers. Measured with `GOMAXPROCS=1` and `GOMEMLIMIT=100MiB` (native binary, Apple M4): 60 concurrent requests for a 50,000-entry directory from three addresses peaked at 85 MB of heap at GC start, against 667 MB before the fix ([security review](security-review-2026-12.md), M-02). | Very large directories still cost CPU per request; split them, or raise `mem_limit` (README hardware notes) |
| Connection exhaustion with many downloads | `downloads_per_ip` (16) per IPv4 address or IPv6 /64, `2 × downloads_per_ip` (32) per IPv6 /48 in aggregate, and `downloads_total` (128); `429` + `Retry-After: 5` | Many /48s or many IPv4 addresses (R3, R10) |
| Slow-read clients holding download slots | Slot caps bound the damage. The app has no write timeout (it would cut legitimate slow downloads and `sendfile` hides progress), so the bound comes from the reverse proxy: the nginx example sets `send_timeout 60s` (time between two successful writes, not a total), which drops a client that accepts no data for 60 s and releases its upstream connection and slot, plus `limit_conn` 32 per client address. TCP keepalive does not help: a zero-window peer still answers keepalive probes. | Without a reverse proxy nothing releases a stalled slot (R3); no per-connection progress watchdog, because wrapping the file would disable `sendfile` |
| Search CPU | Query cost is bounded by the index size times at most 8 tokens (substring match, O(n·tokens)), 100-rune queries, the 200-result cap, and the HTML limiter. The index is immutable and shared, so there is no lock. | Large indexes cost more per query; the scan cap bounds it |
| Index memory and scan time | The scanner indexes at most 200,000 files and logs one warning when it stops there; the index is replaced atomically only by a completed scan, so a failed or cancelled scan keeps the previous index. The context is checked every 256 entries and the scanner is stopped before the roots close. Measured retained heap is about 384 bytes per file including the path strings (~95-rune paths; the offset table is stored only for paths whose fold changes length), so about 77 MB at the 200,000-file cap. The old and new index coexist during a rescan (about 2x, roughly 150 MB), so set container memory limits accordingly; a full library also costs about 0.8 s of CPU per rescan. | A syscall hung on a stalled mount blocks the scanner and shutdown (R11 family) |
| Symlink cycles through search | Symlinked directories are never descended, so cycles and out-of-root walks are impossible. A symlink is indexed only with `follow_symlinks: true` and only when its target is a regular file inside the root. | R12 |
| Hasher starving clients of disk | One worker, throughput cap, reduced further while downloads are in flight | — |
| Hasher memory on a first pass over many small files (security review M-03) | Each worker reuses one 1 MiB read buffer for every file; a fresh buffer per file outran the GC under `GOMEMLIMIT` (55,000 empty files: heap at GC start 670–731 MB and about 740 GCs in 12 s, against 57–71 MB and 19 GCs after the fix, with `GOMAXPROCS=1` and `GOMEMLIMIT=100MiB`) | — |
| IPv6 address rotation within a /64 to dodge per-IP limits | Limiter keys IPv6 clients by /64 | — |
| Eviction-scan CPU under a flood of new keys | A full table samples at most 64 entries and evicts the least recently seen, so the cost per new key is constant | — |
| Rate-limiter map growth | Bounded map; a full table evicts the least recently seen of 64 sampled entries | Table saturation by an IPv6 /48 (R10) |

### 5.5 Integrity of downloads (T3, T5 → A3, A4)

| Threat | Mitigation |
|---|---|
| Tampering or sniffing in transit | HTTPS terminated by nginx; HSTS from the app; plain HTTP is published only on 127.0.0.1. The README explains why it must not be exposed. |
| Corruption on disk or in transit | SHA-256 in `SHA256SUMS` and `Repr-Digest` (sent only when the cache tuple equals the `fstat` of the opened file). `safeftp verify` re-hashes from scratch and reports `MISMATCH`; run it from cron. |
| Stale hash published after a file changes | An entry is valid only on a full `(dev, ino, size, mtime_ns)` match. A file that changes while it is hashed is discarded and re-queued once; a mismatch logs `WARN file changed`. The scanner also re-checks files whose ctime moved. Residual: R16 (`touch -r`). |
| Partial `SHA256SUMS` making `sha256sum -c` silently skip files | Return 503 with `Retry-After: 30` until every file in the directory is hashed |
| Server compromise (T5) altering files *and* sums | Only a **minisign** signature made offline helps, and only when the key is not on the compromised host (R4, R18). SafeFTP cannot serve an offline signature itself: the operator publishes their own `SHA256SUMS` and `.minisig` files in the tree or distributes them out of band. The README states this. |
| Checksum versus signature: what each proves | A checksum served over the same HTTPS channel as the file protects against corruption and tampering in transit, not against a hostile server or mirror (whoever changes the file changes the sums). A minisign signature verified against a public key obtained elsewhere also covers tampering in transit and on mirrors or caches. SafeFTP signs on request with an online key on the server, so a compromised SafeFTP host defeats the signature unless the operator signs offline and publishes their own `SHA256SUMS` and `.minisig` as ordinary files or out of band (R4, R18). The trusted comment (timestamp, file name, sums URL) is only meaningful if the user reads what `minisign -V` prints: minisign does not check it. Neither says the file is safe (R6). |
| Download `ETag` revealing host layout (A2) or breaking resumes | The strong ETag is `HMAC-SHA-256(k, ino‖size‖mtime_ns)` truncated, with a random 32-byte key in `<cache_dir>/etag.key` (0600, never logged): size and mtime are public, so an unkeyed hash let a client recover the inode (and device) by brute force in seconds (security review L-01). The device number is not an input, so a remount of a network or overlay filesystem does not change every ETag and restart `If-Range` resumes. A lost key changes every ETag once. |
| Poisoned or corrupt `hashes.json` in the cache volume | The cache only *saves work*. An entry is trusted only if dev/ino/size/mtime_ns match; required fields are enforced; loading reads at most a bounded regular file; a corrupt file is moved to `hashes.json.corrupt-<unix>[-N]` and the cache starts empty, with a warning. `verify` re-hashes from scratch. Anyone able to write the volume is already T5. |
| Hostile or stale checkpoint under `<cache_dir>/checkpoints/` | A checkpoint is used only for the same key and stat tuple, and a damaged or mismatching one is ignored (warning, hash restarts). It can at worst make a file hash to a wrong value, which `verify` reports as `MISMATCH`; writing it needs write access to the cache volume (T5). |
| Unreadable file (mode 000) exposed or hanging the hasher | Safe open: `Lstat` of every component, `O_NONBLOCK`, `fstat` must be a regular file, `SameFile` check. `EACCES` deletes the entry and hides the file from listing, search and SUMS; one attempt per rescan, so the hasher never spins. |

### 5.6 Secrets and personal data (T6, T7 → A5, A9)

| Threat | Mitigation |
|---|---|
| minisign key in the repo or image | Docker secret only; `.gitignore` excludes `*.key`, `secrets/`, `.env`; gitleaks pre-commit and in CI over full history. `.dockerignore` is an allowlist that re-includes `internal/**`, but `.dockerignore` also excludes `**/testdata` and `**/*.key`, so the test key `internal/minisign/testdata/test.key` is not in the build context (it is public by design and labelled as not secret anyway). The runtime image contains only the binary and an empty cache directory, and `scripts/image-check.sh` fails if any other file appears, so neither the test key nor any real key reaches it (the test key is also not copied into the final stage). |
| minisign key mishandled at runtime | The key must be unencrypted (`minisign -G -W`) and is checked at startup (`config.CheckSigning`): missing, unreadable, encrypted or malformed means a clear error and no start; a `signing.public_key` that does not match is an error. The server never logs the key. File permissions are not enforced by the server, but a group- or world-readable key file logs a warning; with a compose file secret the host file keeps its owner and mode, so it must be `chown 65532` and `chmod 0400` (R17). |
| Operator data in examples, screenshots or docs | Only `files.example.com`, `/srv/...`, `/mnt/data/...`; `*.example` configs; fictitious screenshot; gitleaks custom rules for local paths |
| IP addresses in logs | Optional /24 and /48 anonymisation; search queries are logged by safeftp only with `log.queries: true` (off by default; at most 100 runes, search routes only); this does not cover the reverse proxy (R14) |

### 5.7 Supply chain (T6 → A9)

| Threat | Mitigation |
|---|---|
| Malicious or vulnerable Go module | Three runtime deps (all `golang.org/x` or the YAML maintainers' module); govulncheck; Dependabot; dependency review on PRs |
| Malicious npm package executing at install | npm packages are devDependencies only with exact versions; `npm ci --ignore-scripts` everywhere; `go.mod` has `ignore ./node_modules` (checked by `make lint`), so Go code shipped inside an npm package is never built, tested or linted by `./...`; lockfile committed; nothing from npm is shipped except the esbuild output (the binary embeds only `web/dist`); Playwright browsers installed via its CLI. `dependency-review` allows a few dev-only licences per package (BlueOak-1.0.0, PSF-2.0, FSL-1.1-Apache-2.0 `sentry` via `@lhci/cli`). |
| Compromised GitHub Action | Actions pinned by SHA; `permissions: {}` by default; harden-runner; Scorecard |
| Tampered image | Built only in CI on tags `v*` whose commit is on `main`; the `publish` job needs the owner's approval in the `release` environment and refuses to push unless its rebuild reproduces the index digest that `verify` checked and scanned; cosign keyless signature (index and platform manifests, `--recursive`); per-platform SPDX SBOM attestations and build provenance (verify with `cosign verify` and `gh attestation verify`, see README); reproducible flags (`rewrite-timestamp`, `SOURCE_DATE_EPOCH`) gated by `make image-repro`; distroless base pinned by digest |
| Compromised CI tool or third-party action | `ci.yml` and `release.yml` use only GitHub-owned actions and `step-security/harden-runner`; the separate scorecard workflow also runs `ossf/scorecard-action` (SHA-pinned, allow-listed, job permissions `actions: read`, `contents: read`, `security-events: write`, `id-token: write`; it never touches the release); every other tool is a digest-pinned container image or a SHA-256-verified binary (Trivy never through its action); release permissions are least-privilege per job and only `publish` gets `packages`, `id-token` and `attestations` write; no `pull_request_target`; only `GITHUB_TOKEN` and OIDC, no stored secrets; release tag name validated before use. The tag ruleset `Release-tag` (to be enabled by the owner) keeps tags from being moved. |
| Stale hand-bumped pins (Dependabot cannot see hadolint, BuildKit and Trivy digests) | Listed in CONTRIBUTING (Maintenance of pinned tools); bumping is a manual review item. Residual: a vulnerable pinned tool is not auto-flagged. |
| Base-image CVEs | Trivy fails CI and the release on HIGH/CRITICAL (fixed only); Dependabot bumps digests in the Dockerfile |

### 5.8 Container escape and blast radius (T5)

Run as non-root `65532` with `cap_drop: ALL`, `no-new-privileges`, a read-only root
filesystem, `:ro` data mounts, one small writable volume, `pids_limit`, memory (no swap) and
CPU limits. The image is distroless, has no shell and contains only the binary and an empty
cache directory (checked by `image-check`). The port is published on `127.0.0.1` only, so the
app is reachable from the Internet only through the host's reverse proxy; only the compose
network gateway (`172.30.53.1/32`) is a trusted proxy, so a forged `X-Forwarded-For` from any
other peer is ignored (asserted by the compose smoke test). A compromised process can read
the served data (already public), write the hash cache, and use network egress.
Restricting egress is left to the operator (R5).

## 6. Residual risks

| ID | Risk | Proposed mitigation |
|---|---|---|
| R1 | Lstat→open race inside a root when `follow_symlinks: false` | Needs write access to the served tree. `os.Root` still bounds it. Accept and document. |
| R2 | Distributed L7 floods exceed per-IP limits | nginx `limit_req`/`limit_conn` (a commented per-/48 `limit_req` setup is in the example), or a CDN in front; documented in README |
| R3 | Slow-read clients occupy download slots until the reverse proxy drops them. Bound: slots × `send_timeout`. Each IPv4 address or IPv6 /64 holds at most `downloads_per_ip` (16) slots and each IPv6 /48 at most 32, so filling all 128 slots takes 8 IPv4 addresses or 4 IPv6 /48s, for 60 s per wave with the example's `send_timeout 60s` (it was 1 h before the security review, M-01); other clients get `429` with `Retry-After: 5` meanwhile. Some mobile carriers hand out per-device /64s from a shared /48, so many legitimate users can share the /48 cap; if many `429`s come from one /48, raise `downloads_per_ip`, which raises the /48 share. **Without a reverse proxy** (the app published directly, which the README forbids) nothing releases a stalled slot: the app has no write timeout. **nginx on a BSD or macOS TCP stack** may never fire `send_timeout` for a stalled reader (zero-window probes count as progress; a review reproduction kept a slot for 143 s with `send_timeout 60s`), so the bound holds only on Linux, which `scripts/nginx-check.sh` verifies in a container. | nginx `send_timeout 60s` and `limit_conn` per address (example), caps in the app; a CDN or `limit_conn` per /48 against many-address attackers; never expose the app without a proxy that times out stalled clients |
| R4 | A compromised host can re-sign with an online key | SafeFTP cannot serve an offline signature; the high-assurance option is to sign offline and publish your own `SHA256SUMS` + `.minisig` files in the tree, or distribute them out of band |
| R5 | Container has network egress | A published port is incompatible with an `internal: true` network. Document a host firewall rule (DOCKER-USER chain) that drops egress from the compose subnet. |
| R6 | Files themselves may be malicious (for example a trojaned ISO) | Out of scope; signatures prove origin, not safety |
| R7 | `follow_symlinks: true` lets an operator-created link expose a hidden name or subtree (e.g. `pub -> .git`) | Default is false; README warning (M7); operators audit links |
| R8 | Folded hidden matching is not sound for negated classes / `?` with length-changing folds | Mitigated: `resolve.New` rejects such patterns |
| R9 | `net/http`'s own 400/431/501/505 responses lack our security headers | Fixed bodies, no reflection of input; accept |
| R10 | Rate-limiter table saturation: the HTML limiter holds at most 65,536 keys (IPv6 keyed by /64). An attacker controlling an IPv6 /48 (65,536 /64s) can keep the table full of fresh entries (~110 rps). A new address is never refused: the limiter evicts the least recently seen of up to 64 sampled entries, so under such a flood live visitors' buckets are evicted at random and restart full, i.e. the per-IP limit is weakened (not the service) while the flood lasts. Known download URLs are unaffected, and the global work slots still bound how much listing and search work runs at once. Download slots are not affected by this table: they are counted exactly, and the /64s of one /48 share 32 of them. | Rate-limit at the edge: nginx `limit_req` keyed per /48 for IPv6 (the commented `map` in `examples/nginx.conf.example`), or a CDN. |
| R11 | Hung filesystem during listing or scanning: with `http.TimeoutHandler` removed, a blocking `ReadDir` on a stalled mount (for example NFS under `/mnt/data`) is not interrupted by `handler_timeout`; the client connection is held past the deadline instead of being answered with 503. The hung listing also keeps its global work slot: once every slot (`max(8, 4 × GOMAXPROCS)`) is held by hung listings, all listings, searches and `SHA256SUMS` requests wait out `handler_timeout` and get `503` until the mount recovers; the number of stuck goroutines stays bounded by the slots instead of growing with every request. Downloads are not affected. The same applies to the scanner: a hung syscall makes its scan (and graceful shutdown, which waits for it) wait without bound; the previous index stays in use. | **The shipped nginx example sets** `proxy_connect_timeout 5s` and an explicit `proxy_read_timeout` (1 h, sized for long downloads, so it only partly bounds a hung listing); tighten the latter if your files are small. Keep mounts healthy (monitoring, `soft`/`timeo` NFS options). |
| R12 | With `follow_symlinks: true`, a link whose *target* lies inside a hidden directory is listed, downloadable and, since M4, searchable: hiddenness is checked on the link name, not on the target path. Same family as R7 and unchanged since M2. | Keep `follow_symlinks: false` (default), or do not create links into hidden directories; audit links. |
| R13 | **Resolved in M5.** Unreadable files used to be listed and searchable (downloads gave the generic 404). The hasher now deletes the entry on `EACCES` and the file is hidden from listings, search and SUMS until it is readable again. The state is in memory, so after a restart a file is listed until the hasher's first attempt to open it. | None needed. |
| R14 | "Query logging off" covers safeftp only. nginx's default `combined` log format records `$request`, including `?q=` search terms. | **Mitigated in the shipped `examples/nginx.conf.example`**: it logs `$uri` instead of `$request` for the search routes and at server level (the operator must use it, and keep nginx `error_log` at `error` or above, which can quote request lines). Restrict log access. |
| R15 | **Resolved in M5.** A `stat` failure on an entry mid-walk (`d.Info()` or the symlink `Stat`) used to be skipped without marking the walk incomplete, so a prune could drop the file's cache entry (a multi-GB rehash) and `verify` could show a false `GONE`. Now only errors that may be transient mark the walk incomplete (EIO, EACCES, ESTALE and any other unknown error): nothing is pruned and `verify` marks `GONE` as unreliable. Deterministic conditions do not: a missing entry (dangling followed link, or a file that vanished since `ReadDir`, so pruning it is correct), a followed link that escapes the root, and a symlink loop (ineligible by design). | None needed. |
| R16 | The `touch -r` gap: content rewritten in place with the same dev, inode, size and mtime (for example `touch -r` after an edit, or silent bit rot) keeps its stale hash. The cache key is the 4-tuple the spec fixes. A ctime change does trigger a recheck (the hasher opens the file, which is what hides `chmod 000`), but the file is not rehashed while the 4-tuple still matches. A second case is a torn read: a write that lands in the same timestamp tick as the last stat leaves the tuple unchanged. The racy-clean guard mitigates it: a file whose mtime or ctime is within 2 s of the start of its hash is not cached and is retried on the next scan. The limits: filesystems whose timestamps are coarser than 2 s, where a write can still hide in the tick, and clock skew larger than 2 s (for example an NFS server whose clock is ahead), which escapes the guard; a timestamp in the future is cached with a `WARN timestamp in the future`. A stale hash fails closed: clients that verify reject the file, and nothing is silently accepted. | `touch <file>` (a new mtime forces a rehash); `safeftp verify` detects it as `MISMATCH` (run from cron); `safeftp verify -update` rewrites the cache and has no racy guard, so run it on a quiet tree with the server stopped. Mount sources read-only so only the operator's own tooling can write. |
| R17 | The signing key file's permissions are the operator's job: if it is world-readable, other local users can sign as the server. | Mode `0400`, owned by the service user, as a Docker secret; the README says so. |
| R18 | minisign signs what the server holds: a compromised signing host can sign malicious files and sums with the online key (see R4). The signature protects against tampering in transit and of mirrors, not against that host. | Keep the key off the box and sign offline (own `SHA256SUMS` + `.minisig` published as ordinary files, or out of band) when T5 matters; publish the public key out of band. |

## 7. Review checklist (final milestone)

The final external-style review walks this document top to bottom and confirms:
- each mitigation is implemented;
- each mitigation is tested;
- each residual risk is still accurate.
