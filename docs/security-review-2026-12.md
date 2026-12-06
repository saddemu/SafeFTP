# SafeFTP — Security review, December 2026

Status: **review complete; every Medium and Low finding is fixed**; M-01 verified on Linux
by `scripts/nginx-check.sh` in CI (M7 Task 9). The
Status column of the findings table and the **Resolution** paragraph under each finding
record what was done: fixed (with file:line in the tree that contains the fixes), accepted
(with the reason), or deferred to the owner. Sections 2 and 4 to 8 describe the tree as it
was reviewed, before the fixes.

Reviewed tree: `main` at `188349c` plus the uncommitted M7 working tree (post-Task-8).
Review date: 2026-12-06. Reviewer: external-style audit with only the repository; the
architecture and threat model were treated as statements of intent and checked against the
running binary.

## 1. Summary

SafeFTP's core promise holds: across 97 hand-crafted hostile requests, six repository fuzz
targets and three audit-only fuzz targets (2 minutes each), the race-enabled test suite and
the attack corpus, no request read a byte outside a source root, reached a hidden or special
file without an operator-created symlink, disclosed a host path, or produced injectable
HTML, headers or `SHA256SUMS` lines. The supply chain (pins, permissions, release order,
digest re-check) is unusually tight, and govulncheck, gitleaks (history) and Trivy (image
and filesystem) are clean at the CI gate level.

The findings are about **availability under cheap abuse** and about two **mitigations that
are weaker than the documents claim**:

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 3 (M-03 found by the re-review of the fixes) |
| Low | 2 |
| Info | 13 |

- **M-01** A handful of clients that never read hold every global download slot: 8 IPv6
  /64s (one /56) or 8 IPv4 addresses take all 128 slots for up to the shipped nginx
  `send_timeout` of 1 hour per connection, and the app itself never releases them.
- **M-02** HTML work has no global concurrency bound, and each listing reads, `Lstat`s and
  sorts the whole directory (also for a `304`): three client IPs push the heap to 171 MB on
  a 5,000-entry directory, above the default 128 MiB container limit, and one IP reaches
  441 MB on a 50,000-entry directory.
- **M-03** (found during the scoped re-review of the fixes) The hasher allocates a fresh
  1 MiB read buffer for every file, so a first hash pass over many small files allocates
  faster than the GC can collect under `GOMEMLIMIT`: 55,000 empty files drove the heap to
  about 700 MB with `GOMEMLIMIT=100MiB`, an OOM risk in the default 128 MiB container.
- **L-01** The strong download ETag lets a client recover the file's device and inode
  numbers (about 12 s on a laptop when `mtime` has whole-second precision), contrary to
  architecture §3.5, and the device number makes the ETag unstable across remounts.
  The deviation from the brief (tuple instead of content hash) is otherwise sound; see the
  assessment under L-01.
- **L-02** `<bdi>` isolates a file name from its surroundings but does not neutralise a
  bidi override inside the name, so `invoice⟨U+202E⟩fdp.exe` is still displayed as
  `invoiceexe.pdf` (listing, `title` tooltips, search page, live search).
  `⟨U+202E⟩` stands for the real (invisible) character.

## 2. Scope and method

**Scope.** The whole repository: HTTP surface (`internal/server`, `internal/resolve`,
`internal/listing`, `internal/search`, `internal/web` templates, `web/src` TypeScript),
configuration parsing (`internal/config`), integrity and signing (`internal/integrity`,
`internal/minisign`, `cmd/safeftp verify`), container (`Dockerfile`, `compose.yaml`,
`examples/config.container.yaml`, `scripts/image-check.sh`), the nginx example, CI and
release workflows and their helper scripts, and the claims in `README.md`,
`docs/architecture.md` and `docs/threat-model.md`. The brief (`docs/BRIEF.md`, local only)
was used for the ETag question.

**Method.**

1. Read every handler and middleware, the resolver, listing, search, scanner, hasher, cache,
   minisign, config, CLI, templates and client scripts line by line.
2. Built the binary (`CGO_ENABLED=0 go build -trimpath`) from a scratch copy of the tree and
   ran two instances against a hostile fixture tree under `<tmp>`:
   - **A**: `follow_symlinks: false`, no `trusted_proxies`, `hidden_patterns: ["Thumbs.db"]`,
     signing with the repository's public test key, `log.level: debug`;
   - **B**: `follow_symlinks: true`, `trusted_proxies: ["127.0.0.1/32"]` (to emulate requests
     arriving through nginx with a chosen `X-Forwarded-For`), `log.queries: true`,
     `log.anonymize_ip: true`.

   The fixture holds a sentinel file outside the root, a dotfile and `.git/config`,
   `Thumbs.db`, a FIFO, symlinks out of the root, inside the root, to a directory and to
   `.git`, names with `"` and `<b>`, U+202E, `é`, a file literally named `%2e%2e`, an empty
   file and a 10 MiB random file. Directories with 1,000, 5,000 and 50,000 entries were
   added for the DoS measurements.
3. Sent 97 hand-crafted requests with a raw-socket client (no client-side normalisation),
   plus HEAD/GET parity checks on 8 routes and the rate-limit, slot, slowloris and memory
   experiments in section 5. Every response was checked for the sentinel bytes, the
   fixture's host path, the CSP header and the status.
4. Ran `go test -race ./...` (includes `test/attack`), each repository fuzz target for 2
   minutes, and three audit-only fuzz targets (config parsing, minisign parsing and
   verification, hash-cache loading) written in the scratch copy only.
5. Ran `govulncheck`, `gitleaks git` and `gitleaks dir` via `go tool -modfile=tools/go.mod`,
   and Trivy (the digest-pinned image from `ci.yml`) on `docker save safeftp:dev` and on a
   read-only mount of the source tree.
6. Recovered an inode number from a live ETag with a small brute-force program (L-01).
7. Walked the threat model top to bottom (its section 7 checklist), see section 7 below.

Severity scale: **Critical** remote file disclosure or code execution; **High** remote
compromise of integrity or a cheap full outage needing no special position; **Medium** a
cheap, repeatable outage of a main function, or a weakness that defeats a documented control;
**Low** limited impact or needing an unusual position (for example write access to the
served tree); **Info** hardening, documentation drift or hygiene.

## 3. Findings

| ID | Severity | Title | Status |
|---|---|---|---|
| M-01 | Medium | Stalled readers exhaust the global download slots for up to an hour | Fixed (verified on Linux by nginx-check.sh in CI): `examples/nginx.conf.example:128` (`send_timeout 60s`), `:32` and `:131` (`limit_conn` 32 per address), `scripts/nginx-check.sh:148-156` (enforced statically) and `:367` (live stalled-client check, not yet run); `internal/server/limits.go:147` (per-/48 aggregate); `internal/server/handlers_download.go:26` (`Retry-After: 5`). App watchdog accepted as not done (see Resolution) |
| M-02 | Medium | Unbounded concurrent listing/sums work: memory and CPU amplification | Fixed: `internal/server/work.go:21,28` (global work slots) used at `handlers_tree.go:135-141` (released on panic too), `search.go:132`, `sums.go:85`; `internal/listing/listing.go:141` (compact records); `internal/resolve/resolver.go:257` (ASCII fold) |
| M-03 | Medium | Hasher allocates a 1 MiB buffer per file: heap far above `GOMEMLIMIT` on a first pass over many small files | Fixed: `internal/integrity/hasher.go:219` (one buffer per worker), passed at `:252` |
| L-01 | Low | Download ETag reveals device and inode numbers and is unstable across remounts | Fixed: `internal/server/etag.go:21`, `internal/server/download_headers.go:203`, `internal/integrity/etagkey.go:35`, `cmd/safeftp/serve.go:146` |
| L-02 | Low | Bidi override inside a file name still spoofs the displayed name | Fixed: `internal/web/web.go:153` used in `templates/index.html:3,11`, `rows.html:3-4`, `search.html:12`; `web/src/bidi.ts:9` used in `web/src/live-search.ts:199-212` |
| I-01 | Info | Host-local processes are the "trusted gateway" and can forge `X-Forwarded-For` | Deferred to the owner (deployment documentation and host firewall) |
| I-02 | Info | Effective header limit is about 20 KiB, not the documented 16 KiB | Accepted |
| I-03 | Info | Distroless base digest predates `ca-certificates` and `tzdata` updates | Deferred to the owner (digest bump via Dependabot) |
| I-04 | Info | Dev-only npm dependency `glob` 7.2.3 has a published advisory | Accepted (development only; track upstream) |
| I-05 | Info | No fuzz targets for config, minisign or hash-cache parsing | Fixed: `internal/config/fuzz_test.go:12`, `internal/minisign/fuzz_test.go:12,33,56`, `internal/integrity/fuzz_test.go:12` |
| I-06 | Info | Documentation drift (listing ETag inputs, Permissions-Policy wording, ETag stability) | Fixed with the M-01, M-02 and L-01 documentation (`docs/architecture.md` §3.4, §3.5, §3.8; README; threat model §5.4) |
| I-07 | Info | `trusted_proxies` accepts arbitrarily wide prefixes without a warning | Deferred to the owner |
| I-08 | Info | Bare-metal example config listens on all interfaces | Deferred to the owner |
| I-09 | Info | `SHA256SUMS` requests can keep the hasher busy on files that keep changing | Accepted |
| I-10 | Info | `not found` debug record is written before the rate limit | Accepted (debug level only) |
| I-11 | Info | harden-runner is in audit mode in the release workflow | Accepted (project ruling R4, documented in CONTRIBUTING) |
| I-12 | Info | nginx example does not set `server_tokens off` | Fixed: `examples/nginx.conf.example:82` |
| I-13 | Info | Owner-side repository settings cannot be verified from the repository | Deferred to the owner (confirm before the first release) |

### M-01 — Stalled readers exhaust the global download slots for up to an hour (Medium)

**Where.** `internal/server/handlers_download.go:19` (`s.dl.Acquire`) and `:71`
(`ServeContent`, no write deadline by design); `internal/server/limits.go:125`;
`examples/nginx.conf.example:113-115` (`proxy_read_timeout`, `proxy_send_timeout`,
`send_timeout` all `1h`); threat model §5.4 row "Slow-read clients" and R3.

**Problem.** A download slot is held until `ServeContent` returns. A client that requests a
large file and then never reads (TCP zero window) blocks the write forever on the app side;
only nginx's `send_timeout` ends it, and the shipped example sets it to 1 hour (it is the
time between two successful writes to the client, so a stalled client is kept for the full
hour). Slots are limited per address (16) and globally (128), and IPv6 clients are keyed by
/64, so 8 /64s (one residential /56) or 8 IPv4 addresses occupy all 128 slots. Every other
visitor then gets `429 Retry-After: 1` on every download, for up to an hour per wave, at a
cost to the attacker of a few hundred idle TCP connections and no bandwidth. The threat model
lists "TCP keepalive" as a mitigation, but keepalive probes are answered by a zero-window
peer, so it never fires. T2 "slow reads" is explicitly in scope.

**Evidence.** Instance B (trusted proxy, so `X-Forwarded-For` plays the role of nginx's
`$remote_addr`): 128 connections, 16 from each of `2001:db8:0:0::/64` … `2001:db8:0:7::/64`,
each `GET /docs/main/big.bin` with `SO_RCVBUF` 1024 and no reads.

```
t=0s   legit client 192.0.2.10: 429, Retry-After: 1
t=60s  legit client 192.0.2.11: 429, Retry-After: 1   (attacker read 0 bytes since)
after attacker closes:          200
```

The per-address cap alone was confirmed on instance A: with 17 stalled downloads from one
address, the 18th request gets `429 Retry-After: 1`; it succeeds again once they close.

**Reproduction.** Behind the shipped nginx: from 8 addresses, open 16 connections each to a
file larger than the socket buffers, set a tiny receive window, do not read; try a download
from a ninth address.

**Recommended fix.**

1. nginx example: set `send_timeout` to about 60 s (it only cuts clients that accept no
   byte for that long; slow but progressing clients are unaffected, and `wget -c` /
   `curl -C -` resume). Keep `proxy_read_timeout` long. Add a commented-in-by-default
   `limit_conn` keyed like the existing `limit_req` map (IPv4 address, IPv6 /48), for
   example `limit_conn_zone $safeftp_rl_key zone=safeftp_conn:10m;` and
   `limit_conn safeftp_conn 16;` in the download location.
2. App: aggregate the download cap for IPv6 above /64 (for example an extra
   `downloads_per_prefix` keyed by /48, default 32), so one allocation cannot take the
   whole pool, and send a larger `Retry-After` on a download 429 (for example 30 s) to avoid
   retry storms from `wget`/`aria2c`.
3. Optional in-app watchdog that keeps `sendfile`: `ServeContent` copies with
   `sendfile(…, NULL offset)`, which advances the file offset, so a per-download goroutine
   can sample `f.Seek(0, io.SeekCurrent)` and, after N minutes without progress, call
   `http.NewResponseController(w).SetWriteDeadline(time.Now())`, which also unblocks a
   write in progress. Verify on Linux before relying on it (multipart responses read the file
   through a pipe goroutine).
4. Threat model: drop "TCP keepalive" from the §5.4 row, and restate R3 with the real bound
   (slots × `send_timeout`) and the IPv6 /56 arithmetic. Add a test (attack corpus or
   `limits_test.go`) for the prefix cap.

**Resolution (fixed).**

- nginx example: `send_timeout 60s` (time between two writes, not a total) instead of
  `1h`; `proxy_read_timeout` stays long. An active `limit_conn_zone $binary_remote_addr`
  with `limit_conn safeftp_conn 32` and `limit_conn_status 429` (32 leaves room for page
  assets next to the app's 16 downloads per address). `scripts/nginx-check.sh` now fails if
  any `send_timeout` exceeds 60 s or no `limit_conn` is active (checked against mutants:
  `1m1s` and a commented `limit_conn` fail, `1m` passes).
- App: the /64s of one IPv6 /48 share `2 × downloads_per_ip` slots (no new configuration
  key; 32 by default), so filling all 128 slots needs 4 /48s or 8 IPv4 addresses instead of
  8 /64s; a download `429` carries `Retry-After: 5`.
- Not done, by decision: an in-app progress watchdog. `sendfile` is kept, and stall
  protection comes from the reverse proxy. The bound is now slots × 60 s per wave.
  Without a proxy nothing releases a stalled slot; README, architecture and threat model R3
  say so, and the threat model no longer lists TCP keepalive.
- Tests: `TestDownloadLimiterIPv6Prefix48`, `TestDownloadSlotsIPv6Aggregate48`, the
  `Retry-After` assertions in `TestDownloadSlots*` and the attack corpus slot cases.
- **Linux verification.** The re-review found that nginx on a BSD/macOS TCP stack
  does not fire `send_timeout` for a stalled reader: zero-window persist probes count as
  progress and re-arm the timer (reproduced: a slot held for 143 s with `send_timeout 60s`).
  `scripts/nginx-check.sh` step 12 now checks it live on Linux (nginx in a container, a
  temp copy with `send_timeout 5s` and `downloads_per_ip: 1`): a TLS client requests the
  50 MB file and stops reading, a HEAD probe from the same address must get `429` while the
  stall holds the slot and `200` within `send_timeout` + 15 s, with the stalled client still
  connected. The first CI run of the `container` job (PR #11) passed it: the stalled
  client was dropped by `send_timeout 5s` and the slot was free again after 6 s. README,
  threat model R3 and the nginx example state that Linux is the supported host for nginx.

### M-02 — Unbounded concurrent listing/sums work: memory and CPU amplification (Medium)

**Where.** `internal/listing/listing.go:102-145` (`ReadDir(-1)`, then `de.Info()` and the
hidden-pattern fold for every entry, then a full sort, for every request);
`internal/server/handlers_tree.go:131-160` (the same work runs before the `If-None-Match`
check, so a `304` costs as much as a `200`); `internal/integrity/sums.go:52-90` (the same
pattern, with an unpaginated body); `compose.yaml` (`mem_limit: 128m`,
`GOMEMLIMIT: 100MiB`). The only bound is the per-address token bucket (10 rps, burst 20).

**Problem.** Every listing materialises and sorts the whole directory even though only one
page (500 entries) is rendered, and nothing limits how many listings run at once. The
README sizing table and the threat model size memory from idle measurements only. A burst of
20 requests is within one address's budget, so a few addresses can drive the heap well past
the default container limit on directories of realistic size, and one address can do it on a
large directory. An OOM kill restarts the container (rescan, hasher restart), and repeating
the burst keeps it down.

**Evidence.** Instance with `GOMEMLIMIT=100MiB`, `GODEBUG=gctrace=1` (heap size at GC
start, MB), three bursts of N concurrent `GET /d/s/` with `Accept-Encoding: gzip`, 2.2 s
apart:

| Directory entries | Idle heap | 20 concurrent, 1 client address | 60 concurrent, 3 client addresses |
|---|---|---|---|
| 1,000 | 6 | 46 | 74 |
| 5,000 | 10 | 66 | **171** |
| 50,000 | 76 (index) | **441** | not run |

Single requests on the 50,000-entry directory: about 0.4 s for a `200` (892 KB page) and
0.74 s for a `304` revalidation; 20 concurrent from one address took 3.9 s of wall time and
about 11 s of CPU. The process RSS rose from 447 MB to 1.1 GB.

**Reproduction.** Put 5,000 files in one served directory, run the default compose stack,
and from three addresses send 20 concurrent `GET /<section>/<source>/<dir>/` each, a few
times in a row; watch `docker stats` and `docker events` for `oom`.

**Recommended fix.**

1. A global concurrency cap on the HTML, search and sums handlers (a semaphore taken after
   `allowHTML`, for example `limits.html_concurrent`, default `2 × GOMAXPROCS` or 8), answering
   `503` with `Retry-After` when full. Memory is then bounded by the cap times the per-request
   peak, which can be documented.
2. Cheaper listings: sort on `DirEntry.Name()` and `DirEntry.Type()` (no `Lstat`), and call
   `Info()` (and the unreadable-file `skip`) only for the entries of the requested page, with
   the page's eligibility re-checked; compute the hidden-pattern fold once per name and skip
   it when no pattern can match. Consider caching the sorted name list per directory keyed by
   the directory's `(dev, ino, mtime_ns, ctime_ns)`.
3. `BuildSums`: same bound; consider caching the body per directory keyed by the directory
   identity and the cache generation.
4. Document a per-request memory term next to the idle figures in the README hardware table
   and add a load test (the `test/load` harness) for a large directory.

**Resolution (fixed).**

- Global work slots: listings, search (HTML and JSON) and `SHA256SUMS`/`.minisig` take one
  of `max(8, 4 × GOMAXPROCS)` slots after the per-address token. The wait is bounded by the
  handler deadline; without a slot the answer is `503` with `Retry-After: 5`, logged at warn
  level. `TestWorkSlotsBound` holds every slot and checks that the next listing, search, search
  API and sums request each wait until the deadline and get `503` with `Retry-After: 5`, and
  that the slots are free again afterwards.
- Cheaper listings. "Stat only the requested page" was checked and does not apply: a
  directory opened through an `os.Root` has every entry `lstat`ed by `ReadDir` itself (Go's
  `os.newUnixDirent` when the parent is in a root), so no syscall can be saved without
  leaving `os.Root`. Instead the directory is read in batches of 256 and only a compact
  record (name, sort key, size, mtime) is kept per eligible entry; each name is lowered once
  for the sort instead of in every comparison, and ASCII names skip the Unicode case-fold
  transformers in the hidden-pattern check (exactly the same result; tested exhaustively for
  all one- and two-byte ASCII strings). Measured per entry on a 4,000-entry directory: live
  heap 364 → 126 bytes, bytes allocated 1,430 → 687 (`internal/listing/mem_test.go`).
- Fix round: a panic inside the listing work returned the slot only if it came after the
  `defer`; the release is now deferred right after the slot is taken
  (`TestWorkSlotsReleasedOnPanic`: two panicking listings and a panicking sums request on a
  two-slot server, then a listing still gets `200`). Search and sums already deferred at once.
- Measured with the review's method (`GOMAXPROCS=1`, `GOMEMLIMIT=100MiB`, `gctrace`, three
  bursts 2.2 s apart, native binary): see the table below. The sorted-name and sums-body
  caches were not added: the slots bound the work and the measurements stay below
  `GOMEMLIMIT`.

Peak heap at GC start (MB) and status codes over three bursts; Apple M4 (10 cores), macOS,
native binary, `GOMAXPROCS=1` (what `cpus: 1.0` gives, so 8 work slots), 5,000 and 50,000
empty files with short names, `X-Forwarded-For` through a trusted proxy for the three
addresses. "Before" is the binary built from `188349c`, whose listing and resolver code is
the code reviewed above.

| Case | Before: heap | Before: status | After: heap | After: status |
|---|---|---|---|---|
| 5,000 entries, 60 concurrent from 3 addresses | 285 | 180 × 200 | 76 | 180 × 200 |
| 50,000 entries, 20 concurrent from 1 address | 333 | 60 × 200 | 84 | 60 × 200 |
| 50,000 entries, 60 concurrent from 3 addresses | 667 | 1 × 200, 179 × 503 (deadline) | 85 | 141 × 200, 39 × 503 (`Retry-After: 5`) |

The bound also helps throughput: without it, 60 concurrent 50,000-entry listings on one CPU
all ran past the 10 s deadline; with 8 slots most complete in time and the rest are told
when to retry.

### M-03 — Hasher allocates a 1 MiB buffer per file (Medium)

Found by the scoped re-review of the fixes (Step 3), not by the original review.

**Where.** `internal/integrity/hasher.go` (`process`: `buf := make([]byte, hashChunk)` for
every file, `hashChunk` = 1 MiB).

**Problem.** A first hash pass over a large tree of small files allocates 1 MiB per file.
The allocation rate outruns the GC: under `GOMEMLIMIT` the GC CPU limiter lets the heap grow
far past the limit rather than spend more CPU, so the default container (`mem_limit: 128m`,
`GOMEMLIMIT=100MiB`) risks an OOM kill during the first pass; after a restart the pass
starts again, so it can crash-loop.

**Evidence.** Native binary, `GOMAXPROCS=1`, `GOMEMLIMIT=100MiB`, `GODEBUG=gctrace=1`,
55,000 empty files, first 12 s after start (scan plus the whole first hash pass), two runs
each:

| Build | GCs in 12 s | Peak heap at GC start | RSS at 12 s | Files hashed |
|---|---|---|---|---|
| Before (buffer per file) | 738 / 741 | 731 / 670 MB | 625 / 689 MiB | 55,000 |
| After (buffer per worker) | 19 / 19 | 71 / 57 MB | 128 / 113 MiB | 55,000 |

**Reproduction.** Put 55,000 empty files in one source, start with an empty cache dir and
`GODEBUG=gctrace=1 GOMEMLIMIT=100MiB GOMAXPROCS=1`, and watch the heap sizes in the trace.

**Resolution (fixed).** Each hasher worker allocates one read buffer when it starts and
reuses it for every file it hashes. `TestHashBufferReused` hashes 299 one-byte files and
bounds the bytes allocated per file: 1,052,915 bytes before, about 7,800 after (limit 64 KiB).

### L-01 — Download ETag reveals device and inode numbers and is unstable across remounts (Low)

**Where.** `internal/server/download_headers.go:203` (`StrongETag`),
`internal/server/etag.go:11` (`etagFor`): `base64url(sha256(dev‖ino‖size‖mtime_ns))[:22]`,
unkeyed. `docs/architecture.md:211-216` ("Hashing the inode tuple avoids disclosing inode
numbers"); `README.md:334-336` and `:370`.

**Problem 1 — disclosure.** `size` is public (`Content-Length`) and the whole seconds of
`mtime` are public (`Last-Modified`). The only unknowns are `dev` (a handful of plausible
values per host), `ino` (usually below 2^32) and the nanosecond part of `mtime`. Files
whose timestamps have whole-second precision are common (`wget`/`curl -R` downloads, many
`tar` archives, files copied from FAT/exFAT/SMB sources, anything `touch -t`-ed), and then
the search space is `dev × ino`, which a laptop exhausts in seconds. Device numbers
identify the storage layout (block-device major/minor, anonymous devices of NFS, overlay or
btrfs mounts), which asset A2 ("host layout … never disclosed") covers; inode numbers
reveal hard links between published paths and allocation order. Impact is low, but the
document claims the opposite.

**Evidence.** `HEAD /docs/main/a.txt` on instance A returned the ETag, `Content-Length: 6`
and `Last-Modified` (the fixture was `touch -t`-ed, so `mtime_ns` ends in nine zeros). A
40-line Go program (multi-core SHA-256 over `ino` for three candidate `dev` values,
including two wrong ones) found the device and inode numbers that `stat(2)` reports for the
file after 180 million candidates in 12.2 s on a 10-core laptop CPU (14.8 M/s). With a
random nanosecond part the space grows by 2^30 and the attack is impractical.

**Problem 2 — stability.** The architecture's own anti-goal is "a resumed 50 GB download
that restarts from zero because a validator changed". `dev` is not stable for network and
virtual filesystems: NFS, CIFS, overlayfs and btrfs subvolumes get anonymous device numbers
at mount time, which can differ after a remount or reboot. Every ETag then changes, and a
browser resume (which sends `If-Range`) restarts from byte 0. (`curl -C -` and `wget -c`
send no `If-Range` and are unaffected.)

**Assessment of the known item: brief vs code.** The brief (`docs/BRIEF.md`, "Velocità di
download") asks for a strong ETag "from the hash, if known, otherwise from size + mtime";
the code always uses `dev|ino|size|mtime_ns` and exposes the content hash only as
`Repr-Digest`. This is recorded as a **Deviation** in architecture §3.5 and is the right
call:

- *Cache poisoning*: none. Shared caches key on the URL, not the ETag; downloads are
  `Cache-Control: no-cache`, the shipped nginx does no caching, and error responses are
  `no-store`. Two URLs with the same ETag (hard links) serve the same bytes, which is
  correct.
- *Inode reuse after replace*: a replacement that reuses the old inode number **and** has
  the same size **and** the same `mtime_ns` keeps the ETag, so an `If-Range` resume would
  splice two versions. That needs an mtime-preserving copy of different content with an
  identical timestamp; it is the same blind spot as R16 (`touch -r`) and it is strictly
  narrower than the brief's own fallback (size + mtime, no inode at all). `Repr-Digest`
  still describes the whole new file, so a verifying client fails closed.
- *Content-hash ETag*: switching from the tuple to the hash when hashing finishes changes
  the validator in the middle of a transfer (the reason for the deviation), and the hash
  cache is itself keyed on the same 4-tuple, so a hash-based ETag would inherit the R16 gap
  rather than close it. Unknown hash at first sight of a file also means two validators per
  file lifetime.
- *Information disclosure*: yes, as shown above; this, and the `dev` instability, are the
  real issues.

**Recommended fix.** Keep the tuple-based strong ETag (keep the deviation), but:

1. Key it: `HMAC-SHA-256(k, ino‖size‖mtime_ns)`, truncated as today, with `k` 32 random
   bytes created at first start in `<cache_dir>/etag.key` (0600, same lifetime as the hash
   cache; losing it changes every ETag once, like a cache wipe). Never log `k`.
2. Drop `dev` from the ETag input (the URL already scopes it to one source), so a remount
   does not break `If-Range`. The hash-cache key stays the spec's 4-tuple.
3. Fix the docs: architecture §3.5 (the inode sentence, the input list, the deviation
   rationale above), README "Resuming and ranges" ("changes when the file changes" holds
   except for the R16 case; derivation), and the threat model §5.5.
4. Tests: the ETag differs for the same tuple under two keys, is stable across restarts with
   the same cache dir, and does not change when only `dev` changes.

**Resolution (fixed).** The tuple-based strong ETag (the deviation) is kept, keyed and
without the device: `"<base64url(HMAC-SHA-256(k, ino‖size‖mtime_ns))[:22]>"`. `k` is 32
random bytes in `<cache_dir>/etag.key`, created at startup with mode 0600 through a temp
file, fsync, rename and directory fsync; it is never logged. A key of the wrong size or a
non-regular file is replaced with a warning (every ETag changes once, like a cache wipe);
an unreadable key stops startup instead of silently changing ETags on every restart; a
group- or world-accessible key is used with a warning; stale `etag.key.tmp-*` files are
removed by the cache housekeeping. Without a key (embedders, tests) the server draws a
random one per process. `If-Range` and `304` behaviour is unchanged (existing download
tests, the attack corpus `If-Range` cases and the e2e download spec pass; the live nginx and
compose checks, which also exercise `If-Range` and, for compose, the ETag across a restart,
were not run in this round because Docker was unavailable). Docs fixed: architecture §3.5, README "Resuming and
ranges" and "Verifying downloads", threat model §5.5. Tests: `TestStrongETagKeyedNoDevice`
(device change keeps the tag, another key changes it, not equal to the unkeyed hash),
`TestDownloadETagKey` (the tag does not contain the inode or device number in decimal or
hex), `TestLoadETagKey*`, and `TestServeETagStableAcrossRestarts` (same cache dir: same
ETag across two runs, `etag.key` is 0600; another cache dir: another ETag). Upgrading
changes every download ETag once.

### L-02 — Bidi override inside a file name still spoofs the displayed name (Low)

**Where.** `internal/web/templates/index.html:11`, `rows.html` (visually hidden
action labels), `search.html:12`; `web/src/live-search.ts:197` and the text nodes it builds;
threat model §5.2 row "Bidi spoofing (`invoice⟨U+202E⟩exe.pdf`) | Names render inside `<bdi>`".

**Problem.** `<bdi>` isolates the name so that it cannot reorder the text *around* it, and
`<title>` has bidi controls stripped. Inside the isolate, however, U+202E (RLO) still
reverses the rest of the name. A file named `invoice⟨U+202E⟩fdp.exe` (an executable) is shown in
the listing, in its `title` tooltip, on the search page and in live search as
`invoiceexe.pdf`. Downloads use the real name in `Content-Disposition`, so the user gets an
`.exe` that the page presented as a PDF. This is the classic RLO trick that the threat-model
row names; the mitigation only covers its side effect on neighbouring cells. The e2e test
`test/e2e/names.spec.ts` asserts the isolation and the raw text, not the rendering of the
name itself. Requires T4 (someone who can place files in the tree); file content is out of
scope (R6), but the misleading name is SafeFTP's rendering.

**Evidence.** The instance A listing contains the U+202E byte sequence inside both
`title="rtl⟨U+202E⟩exe.pdf"` and `<bdi>rtl⟨U+202E⟩exe.pdf</bdi>`; by the Unicode bidirectional algorithm
an RLO applies until the end of its isolate, so the visible text is `rtlfdp.exe`.

**Reproduction.** `printf x > "$(printf 'invoice\xe2\x80\xaefdp.exe')"` in a served
directory; open the listing; search for `invoice`.

**Recommended fix.** Either treat names containing explicit bidi embedding, override and
isolate controls (U+202A–U+202E, U+2066–U+2069) as unsafe in `resolve.SafeName`, like
control characters (hidden from listings, search and sums; 404), which is the simplest and
matches "names with control characters are not served"; or render those code points visibly
(for example `⟨U+202E⟩`) in every displayed copy of a name: listing text and `title`, the
visually hidden labels, search segments (per segment, so offsets stay valid) and the live
search script. Add an attack-corpus case and an e2e assertion on the rendered order.

**Resolution (fixed)** with the second option: names are still served, and every
displayed copy shows the controls U+200E, U+200F, U+061C, U+202A–U+202E and U+2066–U+2069
as `⟨U+202E⟩` (`web.ShowBidi` in the listing text and `title`, the visually hidden labels,
the crumbs, the search page per segment; `showBidi` in `web/src/bidi.ts` for live search).
Hrefs, `Content-Disposition` and the JSON API keep the real name. The `<title>` copy, which
strips bidi controls, now also strips U+200E, U+200F and U+061C (same set). Tests: template tests
for `invoice⟨U+202E⟩fdp.exe` (visible form three times plus `title`, no raw U+202E on the page,
href intact), the attack corpus case, Node unit tests for `showBidi`, and e2e tests in
chromium and webkit for the listing (visible form, `.exe` at the end, download keeps the
real name) and for live search and the server-rendered search page.

### I-01 — Host-local processes are the "trusted gateway" (Info)

With the shipped compose file, every connection to `127.0.0.1:5803`, not only nginx's,
reaches the container from `172.30.53.1`, the only trusted proxy. Any local user or
host-network container can therefore send a forged `X-Forwarded-For` and choose its client
address (bypassing per-address limits, which also makes M-01 easier, and writing arbitrary
addresses into the access log). Threat model §5.8 says a forged header "from any other peer
is ignored"; that holds for remote peers only. Recommendation: say so in §5.8 and in the
README "Trusted proxies" section, and suggest a host firewall rule (for example
`iptables -A OUTPUT -o lo -p tcp --dport 5803 -m owner ! --uid-owner nginx -j REJECT`) on
shared hosts.

**Resolution (deferred to the owner).** Not changed in the code. The compose setup trusts the gateway by design; a host-firewall rule and a README note are deployment choices for the owner.

### I-02 — Effective header limit is about 20 KiB (Info)

`MaxHeaderBytes: 16384` (`internal/server/server.go:193`), but `net/http` adds 4096 bytes of
slack: a request with a 20,000-byte header was answered `200`, a 25,000-byte one `431`.
Harmless; the threat model and architecture say 16 KiB. Either document "16 KiB plus Go's
4 KiB slack" or leave it.

**Resolution (accepted).** `net/http` adds a fixed 4 KiB of slack; the limit still bounds memory per connection.

### I-03 — Distroless base digest predates `ca-certificates` and `tzdata` updates (Info)

Trivy on `safeftp:dev` with all severities reports four Debian DLAs of unknown severity:
`ca-certificates` 20250419~deb12u1 (fixed in deb12u2) and `tzdata` 2026b (fixed in
2026c/e/f). Neither package is used by the binary (no outbound TLS; `time/tzdata` is
embedded), and the CI gate (HIGH/CRITICAL, fixed only) passes. Bump the distroless digest
(Dependabot docker ecosystem should propose it).

**Resolution (deferred to the owner).** Neither package is used by the binary and the CI gate passes; bump the digest through Dependabot.

### I-04 — Dev-only npm dependency `glob` 7.2.3 has an advisory (Info)

`trivy fs --include-dev-deps` reports CVE-2026-144291 (MEDIUM, fixed in 14.0.6) for
`node_modules/rimraf/node_modules/glob` 7.2.3, pulled by `chrome-launcher` (Lighthouse CI).
Development only, installed with `--ignore-scripts`, never shipped. Track the upstream bump;
no action needed for the image.

**Resolution (accepted).** Development only, installed with `--ignore-scripts`, never shipped.

### I-05 — No fuzz targets for config, minisign or hash-cache parsing (Info)

The repository fuzzes path splitting and resolution, Range, Content-Disposition, query
parsing and folding. Configuration parsing (`config.Parse`, base URL normalisation, trusted
proxies), `minisign.ParsePrivateKeyFile`/`ParsePublicKey`/`Verify` and hash-cache loading
are not fuzzed. Audit-only targets for all three were run for 2 minutes each in the scratch
copy and found nothing (section 8). Recommendation: add them to the repository so
`make fuzz` covers the S6/S7 surfaces.

**Resolution (fixed).** `FuzzParse` (an accepted configuration is a fixpoint: origin-only
`base_url` that normalises to itself and passes `Validate` again), `FuzzParsePublicKey`
(round trip), `FuzzParsePrivateKeyFile` (an accepted key signs what its public key
verifies), `FuzzVerify` (a verified signature has a single-line trusted comment and fails
for a changed message) and `FuzzOpenCache` (only valid keys and hashes survive, in normal
and read-only mode). `make fuzz` runs them.

### I-06 — Documentation drift (Info)

- Architecture §3.4 says the listing ETag hashes "entries' name/size/mtime/hash-known"; the
  code hashes name, directory flag, size and mtime (`internal/listing/listing.go`). Nothing
  rendered depends on hash state, so the code is right and the text is stale.
- Architecture §3.8 says `Permissions-Policy` has "every feature disabled except
  `clipboard-write=(self)`"; it lists ten features. With no third-party content this has no
  impact; say "these features" instead of "every feature".
- README "Resuming and ranges": "It changes when the file changes" (see L-01 and R16).
- Threat model §5.4: "TCP keepalive" as a slow-read mitigation (see M-01).

**Resolution (fixed).** Architecture §3.4 lists the real listing ETag inputs, §3.8 names the
disabled features, README "Resuming and ranges" describes the keyed ETag and the R16 case,
and threat model §5.4 drops TCP keepalive.

### I-07 — `trusted_proxies` accepts arbitrarily wide prefixes (Info)

`0.0.0.0/0` or `::/0` is accepted silently and makes every client's `X-Forwarded-For`
trusted. Recommendation: log a startup warning for prefixes wider than, say, /16 (IPv4) or
/48 (IPv6), or containing public address space.

**Resolution (deferred to the owner).** A startup warning for wide prefixes is a small follow-up.

### I-08 — Bare-metal example config listens on all interfaces (Info)

`examples/config.yaml.example:13` uses `listen: ":5803"`. Inside the container that is
correct (the port is published on loopback), but an operator who runs the binary directly
from that example exposes plain HTTP on every interface, which the README says must never
happen. Recommendation: `listen: "127.0.0.1:5803"` in the non-container example with a
comment, keeping `:5803` in `config.container.yaml`.

**Resolution (deferred to the owner).** The README already forbids exposing plain HTTP.

### I-09 — `SHA256SUMS` requests can keep the hasher busy (Info)

An incomplete `SHA256SUMS` enqueues the missing files (`internal/server/sums.go`). A file
that keeps changing, or that is always within the 2-second racy window (for example a log
being appended), is never cached, so polling its directory's `SHA256SUMS` re-hashes it
continuously instead of once per rescan. The hasher's throughput cap (200 MB/s, 25 MB/s
during downloads) bounds the damage, but on spinning disks that is still significant.
Recommendation: remember a per-key "last attempted" time and do not re-enqueue from a sums
request within, for example, one `rescan_interval`.

**Resolution (accepted).** The hasher throughput caps bound it, and `SHA256SUMS` requests now also take a global work slot (M-02).

### I-10 — `not found` debug record before the rate limit (Info)

`treeNotFound` logs the reason before `allowHTML`, so at `log.level: debug` a flood of 404s
that is being answered with 429 still writes one extra record per request. Move the debug
record after the limiter, or accept it (debug only).

**Resolution (accepted).** Debug level only.

### I-11 — harden-runner in audit mode in the release workflow (Info)

All workflows use `step-security/harden-runner` with `egress-policy: audit`. For the
release jobs, whose egress set is small and known (GitHub, GHCR, Sigstore, Go proxy, npm,
Docker Hub/GCR for pinned images), `block` with an allow list would turn an exfiltration
attempt into a failed release.

**Resolution (accepted).** Project ruling R4 keeps `audit`; CONTRIBUTING documents it.

### I-12 — nginx example does not set `server_tokens off` (Info)

nginx's own error pages (400, 414, 405 from the `if`, 502 when the app is down) and its
`Server` header carry the nginx version. Add `server_tokens off;` to the example.

**Resolution (fixed).** `server_tokens off;` added to the HTTPS `server` block in `examples/nginx.conf.example:82`.

### I-13 — Owner-side repository settings cannot be verified from the repository (Info)

The tag ruleset `Release-tag` (documented as "to be enabled by the owner"), the `release`
environment reviewer, branch protection, private vulnerability reporting and secret-scanning
push protection are outside the repository. The release workflow is safe on its own
(tag-name validation, commit-on-`main` check, environment approval, digest re-check), but an
unprotected tag can be moved; confirm the ruleset is enabled before the first release.

**Resolution (deferred to the owner).** Confirm the ruleset and environment before the first release.

## 4. Hostile requests

All requests were sent with a raw socket (`Connection: close`, `Host: 127.0.0.1` unless
stated). "Leak" means the response contained the out-of-root sentinel or the fixture's host
path; it was **no** for every row. Every response produced by SafeFTP carried the full
security header set (CSP with Trusted Types, nosniff, COOP/CORP, Referrer-Policy,
Permissions-Policy); the only responses without it are `net/http`'s own 400/431 (R9).

### 4.1 Path resolution (instance A unless noted)

| ID | Request | Result |
|---|---|---|
| H01 | `GET /docs/main/../../outside/secret.txt` (raw dot-segments) | 404 generic, no redirect |
| H02 | `/docs/main/%2e%2e/%2e%2e/outside/secret.txt` | 404 |
| H03 | `/docs/main/..%2f..%2foutside%2fsecret.txt` | 404 |
| H04 | `/docs/main/%252e%252e` (a file literally named `%2e%2e` exists) | 200, serves the literal file (decoded once, correct) |
| H05 | `/docs/main/%252e%252e%252f%252e%252e%252foutside%252fsecret.txt` | 404 |
| H06 | overlong UTF-8 `/docs/main/%c0%ae%c0%ae/…` | 404 |
| H07 | NUL `/docs/main/a.txt%00.jpg` | 404 |
| H08 | `/docs/main/..%5c..%5coutside%5csecret.txt` | 404 |
| H09 | raw backslashes `/docs/main/..\..\outside\secret.txt` | 404 |
| H10 | fullwidth dots `%EF%BC%8E%EF%BC%8E` (U+FF0E) | 404 |
| H11 | one-dot leaders `%E2%80%A4%E2%80%A4` (U+2024) | 404 |
| H12 | NFD spelling `cafe%CC%81.txt` of an NFC name | 200, the same file (APFS is normalisation-insensitive; hidden checks fold NFC, so no bypass) |
| H13 | `/docs/main/%2egit/config` | 404 (hidden) |
| H14 | `/docs/main/THUMBS.DB` on a case-insensitive filesystem | 404 (folded hidden match) |
| H15 | raw `"` and `<` bytes in the target (RawPath mismatch) | 404 |
| H16 | `//etc/passwd` | 404 |
| H17 | 12,411-byte path | 404 |
| H18 | `/docs/main/fifo` | 404 immediately (no open) |
| H19 | symlink out of the root, follow off | 404 |
| H20 | symlink inside the root, follow off | 404 |
| H21 | file under a directory symlink, follow off | 404 |
| H22 | symlink out of the root, follow on (B) | 404 (`os.Root` refuses) |
| H23 | symlink inside the root, follow on (B) | 200 (intended) |
| H24 | `gitlink -> .git`, `GET /docs/main/gitlink/config`, follow on (B) | 200, `.git/config` served: documented R7/R12, default off |
| H25 | absolute-form target `GET http://evil.example/docs/main/a.txt` | 200 for the local path; the foreign host is ignored |
| H26 | `/docs%2fmain/a.txt` | 404 |
| H27 | `/docs/main/sub` with `Host: evil.example` | 301 `Location: /docs/main/sub/` (relative, never from Host) |
| H28 | `GET *` | 404 |
| H29 | HTTP/1.0 request without `Host` | 200 (Host is never used) |
| H30 | two `Host` headers | 400 from `net/http` (R9: no security headers) |
| H31 | `/docs/main/sub%2Fx.txt` | 404 |
| H32 | trailing slash on a file | 404 |
| H33 | `/docs/main/./a.txt` | 404 |
| H34 | 256-byte segment | 404 |
| H35 | C1 control U+0085 `a%C2%85.txt` | 404 |
| H36 | HTTP/2 prior-knowledge preface `PRI * HTTP/2.0` | 405 with `Allow` |

### 4.2 Range and conditional requests (`big.bin`, 10 MiB)

| ID | Header(s) | Result |
|---|---|---|
| R01 | 9 ranges (`max_ranges` 8) | 416, `Content-Range: bytes */10485760` |
| R02 | `bytes=0-100,50-150` (overlap) | 416 |
| R03 | `bytes=200-300,0-10` (unsorted) | 416 |
| R04 | `bytes=0-99999999999999999999999` (int64 overflow) | 416 |
| R05 | `bytes=999999999999-` (beyond EOF) | 416 |
| R06 | `bytes=-5-10` | 416 |
| R07 | `bytes=-0` | 416 |
| R08 | `bytes=5-2` | 416 |
| R09 | `bytes=0-,0-` | 416 |
| R10 | `bytes=,+0-+1,,` (empty specs, `+` signs) | 206 `bytes 0-1/…` (guard and `ServeContent` agree) |
| R11 | `bytes=0-1` + 1,500 trailing spaces | 206 (header value is trimmed by `net/http`) |
| R12 | `bytes=-1` on an empty file | 200, empty body (Range ignored, no invalid `Content-Range`) |
| R13 | `bytes=0-0,10-10` | 206 multipart, 356 bytes |
| R14 | 1,100-byte value (leading zeros) | 416 (length cap) |
| I01 | `Range: bytes=0-9`, `If-Range: "nope"` | 200 full body |
| I02 | `If-Range` with the current ETag | 206 `bytes 0-9/…` |
| I03 | `If-Range: W/<current ETag>` | 200 full (weak never matches, correct) |
| I04 | `If-None-Match: *` | 304, no `Repr-Digest` |
| I05 | `If-Match: "x"` | 412, empty body, security headers present |

### 4.3 Methods, headers and client address

| ID | Request | Result |
|---|---|---|
| M01 | `OPTIONS *` | 405, `Allow: GET, HEAD` (not `net/http`'s 200) |
| M02 | `TRACE /` | 405 |
| M03 | `POST` with a 60-byte body holding a pipelined `GET` | 405 + `Connection: close`; one response only, the smuggled request was never parsed |
| M04 | `GET` with `Content-Length` and `Transfer-Encoding: chunked` plus a smuggled request | 405 + `Connection: close`; one response only |
| M05 | `PROPFIND` | 405 |
| M06 | lowercase `get` | 405 (method names are case-sensitive) |
| X01 | 20,000-byte header | 200 (see I-02) |
| X09 | 25,000-byte header | 431 from `net/http` (R9) |
| X02 | `X-Forwarded-For: 203.0.113.9` from an untrusted peer (A) | logged as `127.0.0.1` (ignored) |
| X03 | `X-Forwarded-For: 198.51.100.77, 203.0.113.50` via trusted peer (B) | logged as `203.0.113.0` (rightmost untrusted, anonymised /24) |
| X04 | `X-Forwarded-For: 198.51.100.1, not-an-ip` (B) | falls back to the peer |
| X05 | `X-Forwarded-For: fe80::1%eth0` (B) | falls back to the peer |
| X06 | `CF-Connecting-IP`, `X-Real-IP` (A) | ignored |
| X07 | 4 KiB garbage `Accept-Language` | 200, English page |
| X08 | `Accept-Encoding: gzip;q=0, *;q=1` on a listing | 200, identity (sticky refusal) |

### 4.4 Search, internal routes and pagination

| ID | Request | Result |
|---|---|---|
| S01 | `q` of 101 runes | 200 JSON, "too long" message |
| S02 | `q=ab%01cd` | 200, "invalid" message; echo JSON-escaped (`\u0001`) |
| S03 | `q=.*` | 200, 0 results (literal match) |
| S04 | `q=%_%` | 200, 0 results (no SQL/glob semantics) |
| S05 | `/-/search?q=<script>alert(1)</script>` (HTML) | 200; escaped in `<title>` and in `value=` |
| S06 | `q=ab&q=cd` | 200, "invalid" message |
| S07 | `q=%zz` | 200, "invalid" message |
| S08 | `q=%ff%fe` | 200, "invalid" message, echo replaced by U+FFFD |
| S09 | 40 tokens | 200, at most 8 used |
| S10 | `q=` U+202E + `"'>` (HTML) | 200; bidi stripped from `<title>`, attribute escaped |
| S11 | `q=ird` (hits `we"ird <b>.txt`) | JSON with `<b>`, `href` percent-encoded |
| S12 | 100 four-byte runes | 200, echoed within 100 runes |
| D01 | `/-/static/..%2f..%2fetc%2fpasswd` | 404 |
| D02 | `/-/static/app.<hash>.js` with `Range` | 200 full (Range ignored) |
| D03 | `/-/static/APP.<HASH>.JS` | 404 (exact name only) |
| D04 | `/-/sums/docs/main/.git/SHA256SUMS` | 404 |
| D05 | `/-/sums/docs/SHA256SUMS` (section level) | 404 |
| D06 | `/-/sums/docs/main/SHA256SUMS` | 200, GNU format, attachment |
| D07 | `/-/sums/docs/main/SHA256SUMS.minisig` | 200; verified with `minisign.Verify` against the derived public key (trusted comment `timestamp:…\tfile:SHA256SUMS\turl:https://files.example.com/-/sums/docs/main/SHA256SUMS`), and `shasum -a 256 -c` on the served `SHA256SUMS` passes for all 7 files, hostile names included |
| D08 | `/-/sums/docs/main/%2e%2e/%2e%2e/SHA256SUMS` | 404 |
| D09 | `/-/sums/docs/main/dirlink/SHA256SUMS`, follow on (B) | 404 (no sums through links, as documented) |
| D10 | `/-/admin` | 404 |
| D11 | `/-/healthz?debug=1` | 200 `ok`, no details |
| D12 | `/-/search/?q=ab` | 404 |
| P01 | `?page=0` | 404 |
| P02 | `?page=1&page=1` | 404 |
| P03 | `?page=999999` | 404 |

### 4.5 HEAD versus GET

For `/docs/main/big.bin`, `/docs/main/`, `/-/search?q=ab`, `/-/api/search?q=ab`,
`/-/sums/docs/main/SHA256SUMS`, `/-/sums/docs/main/SHA256SUMS.minisig`, a 404 and a static
asset (all with `Accept-Encoding: gzip`): identical status and identical header sets,
including `Content-Length`, `Content-Encoding`, `ETag` and `Repr-Digest`; HEAD bodies empty.

## 5. Abuse experiments

| Experiment | Result |
|---|---|
| 40 rapid 404s from one address (A) | 20 × 404 then 20 × 429 `Retry-After: 1`: burst 20 honoured, 404s are charged |
| 40 rapid 404s via trusted proxy, a new `X-Forwarded-For` each time (B) | 40 × 404: by design each address has its own bucket (the proxy is trusted to set it), see I-01 |
| 40 rapid 404s from 40 addresses inside one IPv6 /64 (B) | 20 × 404, 20 × 429: /64 aggregation works |
| 17 stalled downloads from one address | 18th request 429; 200 again after release |
| 128 stalled downloads from 8 /64s | global denial of downloads, see M-01 |
| Header drip, one header line per second | connection closed after 10.0 s (`ReadHeaderTimeout`) |
| Listing bursts on 1k/5k/50k-entry directories | see M-02 |

## 6. What was tested and found sound

- **Path resolution.** Split-before-decode, decode-once, NFKC dot checks, control and
  separator rejection, length limits and the `RawPath` mismatch rule behave exactly as
  architecture §3.3 says (section 4.1); `os.Root` contains every symlink with
  `follow_symlinks: true`; per-prefix `Lstat` refuses all links with it off; FIFOs are
  refused before any open; `os.SameFile` closes the stat/open swap. All failures share one
  404 body (1,299 bytes) and no response or log line contained a host path.
- **Hidden names.** Dotfiles, exact and case-folded/NFC-folded `hidden_patterns`, on a
  case-insensitive filesystem; filtered from listings, search, sums and downloads.
- **HTML and JSON output.** `html/template` everywhere; `footerVerify` is the only
  `template.HTML` and escapes both inputs; crumbs and row links are built from
  `url.PathEscape`d segments and start with `/` or `./`; JSON escapes `<`, `>`, `&`; the live
  search script uses `createElement`/`textContent`/`setAttribute` only and accepts an `href`
  only when it is a same-origin absolute path without `//`, `/\` or controls; no
  `innerHTML`; CSP has no `unsafe-*` and enables Trusted Types with no policy.
- **Headers.** `Content-Disposition` is pure ASCII with a whitelisted fallback and
  RFC 5987 encoding; downloads are `application/octet-stream`, `attachment`, `nosniff`,
  CORP `same-origin`; `Location` never uses `Host`; `X-Forwarded-For` is honoured only
  from trusted peers, walked right to left, capped at 32 hops, zones and garbage fall back to
  the peer; `CF-Connecting-IP` and `X-Real-IP` are ignored.
- **Protocol.** Only GET/HEAD; bodies are refused with `Connection: close` (no smuggling
  through the 405); `OPTIONS *` reaches the filter; HEAD and GET agree on every route; Range
  guard and `ServeContent` agree on every case tried and under the differential fuzzer;
  412/416 bodies are replaced by the generic page with security headers.
- **Search.** Literal matching only; 2-100 runes; at most 8 tokens; invalid UTF-8, controls,
  repeated or undecodable `q` give 200 with a message; the query is not logged unless
  `log.queries: true`, and then only on search routes, bounded, JSON-escaped.
- **Rate limiting.** Token bucket per /32 and /64 with constant-cost eviction (R10 is
  accurately described); 404s and 301s are charged; static hits are not.
- **Integrity.** `Repr-Digest` only for the exact `fstat` tuple, dropped on 304; incomplete
  `SHA256SUMS` is 503 with `Retry-After`, never partial; GNU escaping is unreachable for
  served names; the hash cache rejects invalid keys and hashes, is bounded, written 0600 via
  temp file + fsync + rename + directory fsync, and corrupt files are quarantined; checkpoints
  are bound to the exact tuple and validated; the hasher opens with `O_NONBLOCK`, `Lstat`s every
  component and checks `SameFile`; `verify` re-hashes from scratch with the scanner's
  eligibility.
- **Signing.** Only unencrypted Ed25519 minisign keys; checksum and seed/public-half
  consistency checked; `public_key` must match; buffers cleared after parsing; the private
  key type redacts itself in `String`, `GoString`, `MarshalText` and `slog`; group/world
  readable key files warn; comments are length-checked and CR/LF/NUL-free; the trusted
  comment URL comes from `base_url`; signatures are cached per (body, URL), bounded at 1,024.
- **Config.** Strict YAML (unknown keys, multiple documents rejected); `base_url` is an
  origin only, normalised; names are restricted; `cache_dir` may not sit inside a source;
  writable sources warn (or fail with `strict`); errors never print configured paths except
  where the operator supplied them.
- **Container.** Distroless `nonroot`, `USER 65532:65532`, exactly the binary and an empty
  0700 cache directory (image config verified: user, entrypoint, healthcheck); compose has
  `read_only`, `cap_drop: ALL`, `no-new-privileges`, `pids_limit`, memory without swap, CPU
  limit, `:ro` data, loopback-only port, fixed subnet, rotating local logs, key as a secret.
- **nginx example.** Overwrites `X-Forwarded-For` with `$remote_addr`; no buffering or temp
  files; GET/HEAD only with an honest 405; search routes and server-level errors logged
  without query strings; HSTS left to the app; Cloudflare block documented with the
  spoofing caveat.
- **CI and release.** Top-level `permissions: {}` and minimal job grants; every action
  pinned by SHA; no `pull_request_target`, no `workflow_run`, no secrets beyond
  `GITHUB_TOKEN`/OIDC; untrusted values reach shell only through `env:` and are
  regex-validated; the tag must be on `main`; `publish` needs environment approval, rebuilds
  with pinned BuildKit and refuses to push unless the index digest equals the one that was
  checked and scanned; push by digest, cosign keyless `--recursive`, SBOM and provenance
  attestations, tags last and re-resolved (guarded statically by
  `scripts/check-release-order.sh`); `latest` only for the highest final semver, re-checked
  at tag time; cosign and syft binaries SHA-256-verified; Trivy, hadolint and BuildKit
  digest-pinned; Dependabot with a 7-day cooldown. Caches restored by the release `verify`
  job cannot affect the image, which is built inside BuildKit without host caches.
- **Secrets and personal data.** gitleaks over all 67 commits is clean; the 14 `gitleaks dir`
  hits are all in git-ignored local files (`.lighthouseci/`, `.superpowers/`,
  `docs/superpowers/`) and are neither in history nor in the image (`.dockerignore` is an
  allow list).

## 7. Threat model checklist (section 7 of the threat model)

| Section | Implemented | Tested | Residuals accurate |
|---|---|---|---|
| 5.1 Path traversal and disclosure | yes | yes (unit, fuzz, attack corpus, section 4.1) | yes (R1, R7, R12) |
| 5.2 Injection into HTML, headers, sums | yes, except bidi in-name spoofing | yes | add L-02 |
| 5.3 Header and protocol abuse | yes | yes | "16 KiB" is about 20 KiB (I-02); I-01 for local peers |
| 5.4 Denial of service | partly | per-address limits tested | R3 understates the bound and "TCP keepalive" does not help (M-01); listing memory is not covered (M-02) |
| 5.5 Integrity of downloads | yes | yes | yes (R16); ETag text needs L-01 |
| 5.6 Secrets and personal data | yes | gitleaks, image-check | yes |
| 5.7 Supply chain | yes | release-order guard, Trivy | yes; I-11, I-13 |
| 5.8 Container blast radius | yes | image-check, compose smoke | "any other peer" excludes host-local peers (I-01) |

## 8. Tool results

| Tool | Result |
|---|---|
| `go test -race -count=1 ./...` | all 15 packages `ok`, including `test/attack` |
| `FuzzSplitEscaped` (2 min) | 18.6 M execs, no failure |
| `FuzzResolve` (2 min) | 18.0 M execs, no failure |
| `FuzzContentDisposition` (2 min) | 8.2 M execs, no failure |
| `FuzzRangesAcceptable` (2 min, differential against `ServeContent`) | 7.7 M execs, no failure |
| `FuzzParseQuery` (2 min) | 18.3 M execs, no failure |
| `FuzzFold` (2 min) | 31.6 M execs, no failure |
| audit-only `config.Parse` fuzz (2 min, scratch copy) | 3.6 M execs, no failure (no accepted `base_url` with `?`, `#` or `@`) |
| audit-only minisign parse/verify fuzz (2 min, scratch copy) | 29.9 M execs, no failure |
| audit-only hash-cache load fuzz (2 min, scratch copy) | 0.32 M execs (each writes and loads a file), no failure; no invalid key or hash kept |
| `govulncheck ./...` | No vulnerabilities found |
| `gitleaks git` (67 commits, repository config) | no leaks found |
| `gitleaks dir .` | 14 hits, all in git-ignored local files (see section 6) |
| Trivy image `safeftp:dev`, HIGH/CRITICAL, `--ignore-unfixed` (CI gate) | 0 (Debian 12.15: 0; `safeftp` Go binary: 0) |
| Trivy image, all severities | 4 UNKNOWN Debian DLAs (`ca-certificates`, `tzdata`), see I-03 |
| Trivy fs, `vuln,secret,misconfig`, HIGH/CRITICAL (CI gate) | 0 (go.mod, tools modules, Dockerfile) |
| Trivy fs, vulnerabilities including npm dev dependencies | 1 MEDIUM (`glob` 7.2.3, dev only), see I-04 |
