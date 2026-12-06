# Benchmarks

Measured results for SafeFTP, and how to reproduce them. All numbers below come from one
developer machine (see the `HOST:` lines); they are warm-cache, loopback numbers and say
nothing about a real network link. The owner's run against the real server is a manual step
([below](#owner-run-against-the-real-server)) and is still pending.

- Date: 2026-12-06
- Go: go1.27.4 darwin/arm64
- Commit: `188349c0602b6a84f26dd5061288504dfaeeb27e` (HEAD) plus uncommitted M7 changes,
  measured on the M7 branch before the security-review fixes. Four code changes came after
  the load and idle runs: global work slots for listings, search and `SHA256SUMS`; compact
  listing records (about 130 B per entry); one hash read buffer per worker; and the HMAC
  download ETag. Only the Go micro-benchmarks below were re-run afterwards (2026-12-06, on the
  fixed tree). Load and idle were **not** re-run, because they need Docker, which was not
  available. The published figures stay conservative: listings are now slightly cheaper than
  measured, the heap of a first hashing pass is lower, idle samples start after "ready" so
  they do not include the startup peak, and the native load run had 40 work slots
  (`max(8, 4 × 10 cores)`) against `oha -c 32`, so the slots would not have limited it.
- Docker: OrbStack 29.8.2 (Linux VM on macOS). Container figures are cgroup values inside
  that VM.

```text
HOST: cpu=Apple M4
HOST: cores=10
HOST: ram=16.0 GiB
HOST: os=Darwin 27.2.0
HOST: fs=apfs
HOST: docker=OrbStack 29.8.2
```

## Go micro-benchmarks (`make bench`)

`go test -run='^$' -bench=. -benchmem ./internal/...`, single run, re-run on 2026-12-06 after the
security-review fixes (the `HOST:` lines above apply).

| Benchmark | ns/op | B/op | allocs/op | Note |
|---|---|---|---|---|
| Resolve/nofollow | 29,785 | 1,008 | 18 | path resolution under `os.Root` |
| Resolve/follow | 19,369 | 512 | 10 | |
| Search1000 | 115,360 | 221,409 | 1,261 | |
| Search100k | 3,628,844 | 219,728 | 1,244 | |
| SearchBroad200k | 4,126,178 | 211,424 | 1,214 | broad query on 200,000 files, top-k |
| NewIndex1000 | 362,165 | 1,402,865 | 8,992 | |
| IndexMemory | 164,436,262 | 487,590,788 | 2,747,281 | 384 retained B/doc |
| Fold | 118 | 448 | 3 | |
| Listing1000 | 8,735,048 | 9,183,997 | 140,147 | page 1 (500 entries) of a 1,000-entry directory, about 9 ms |
| BuildSums1000 | 1,098,435 | 611,227 | 5,030 | |
| HashThroughput | 102,366,700 | 1,053,575 | 49 | 2,622 MB/s |

`HashThroughput` hashes data that is already in the page cache with the rate limiter off.
It measures the hash function and copy loop, **not disk speed**.

## Load (`make bench-load`, 4 GiB)

Local mode, loopback, three runs per row. Every run is within 10 % of the median (stable). The
bench config raises `downloads_per_ip` to 64, `downloads_total` to 256, `html_rps`/`html_burst`
to 100000 and `page_size` to 1000, so these numbers do not show the default throttling. On macOS
`oha` runs inside the Docker VM, so req/s and latency include VM and NAT overhead. The big file
is served from the page cache. The server was a native darwin binary with no CPU limit, so req/s
is not a per-vCPU figure. MB = 1,000,000 bytes.

| Test | Unit | Run 1 / 2 / 3 | Median | Min | Max |
|---|---|---|---|---|---|
| single stream, big file | MB/s | 3096.47 / 3266.11 / 3392.49 | 3266.11 | 3096.47 | 3392.49 |
| 16 parallel ranges, big file | MB/s | 5945.50 / 5284.22 / 5576.78 | 5576.78 | 5284.22 | 5945.50 |
| listing 1,000 entries, requests | req/s | 239.08 / 223.08 / 215.11 | 223.08 | 215.11 | 239.08 |
| listing 1,000 entries, p50 latency | ms | 125.01 / 133.95 / 139.16 | 133.95 | 125.01 | 139.16 |
| listing 1,000 entries, p99 latency | ms | 314.69 / 326.30 / 340.38 | 326.30 | 314.69 | 340.38 |
| 4 KiB file, requests | req/s | 46784.34 / 44807.91 / 44993.34 | 44993.34 | 44807.91 | 46784.34 |
| 4 KiB file, p50 latency | ms | 0.56 / 0.58 / 0.60 | 0.58 | 0.56 | 0.60 |
| 4 KiB file, p99 latency | ms | 1.56 / 1.61 / 1.64 | 1.61 | 1.56 | 1.64 |

## Idle footprint (`make bench-idle`, 300 s per tier)

Container run with the compose hardening flags (read-only, uid 65532, `cap_drop: ALL`,
`no-new-privileges`, 8 MiB tmpfs, `pids_limit: 256`, `cpus: 1.0`). Files are 16 bytes each,
200 per directory. No requests during sampling; one `docker stats` sample every 10 s
(30 samples); `rescan_interval: 1h`. The 200,000-file tier uses the documented large-tree
values 384m / 320MiB, the others the compose defaults 128m / 100MiB.

Memory is the cgroup figure from `docker stats`: it **includes active page cache and kernel
caches charged to the container**, so it overstates the process RSS. "Ready after" is the time
from container start until the first and last directory `SHA256SUMS` are complete, search
reports ready and CPU has settled. The Go heap column is `n/a`: the container logs no heap line
and no endpoint was added for it.

| Files | Fixture disk (MiB) | mem_limit / GOMEMLIMIT | Ready after (s) | Median (MiB) | Max (MiB) | Mean CPU (%) | Samples |
|---|---|---|---|---|---|---|---|
| 1,000 | 3 | 128m / 100MiB | 5 | 8.6 | 16.1 | 0.00 | 30 |
| 50,000 | 195 | 128m / 100MiB | 14 | 57.5 | 83.0 | 0.00 | 30 |
| 200,000 | 781 | 384m / 320MiB | 47 | 306.6 | 312.2 | 0.00 | 30 |

Idle CPU is 0.00 % in all three tiers. The default `rescan_interval` of 10 minutes was
overridden to 1 hour for these runs, so no rescan falls in the sampling window; see the next
section for rescans.

### 200,000 files with rescans every 30 s

One extra 200,000-file run with `SAFEFTP_IDLE_RESCAN=30s` (the minimum), 300 s window, about
ten rescans inside it, memory limits 384m / 320MiB. The cgroup is broken down with the Docker
stats API (`memory_stats`, cgroup v2): anon (Go heap, stacks, runtime), file (page cache) and
slab (kernel inode/dentry caches). The VM reports slab as 0.

| Files | rescan_interval | Ready after (s) | cgroup usage median / max (MiB) | Mean CPU (%) | Anon median / max (MiB) | File cache median / max (MiB) | Slab median / max (MiB) | Samples |
|---|---|---|---|---|---|---|---|---|
| 200,000 | 30s | 49 | 301.9 / 313.6 | 5.19 | 290.2 / 300.9 | 4.7 / 7.2 | 0.0 / 0.0 | 30 |

Anon is the figure comparable to `GOMEMLIMIT`; the "cgroup usage" figure is what `docker stats`
shows against `mem_limit` and includes caches. `GOMEMLIMIT` is a ceiling, not a target: with the
default GOGC=100 the heap grows to about twice the live heap, and the limit makes the collector
run more often once that would exceed it. Anon is the memory the runtime holds at its high-water
mark, not the live heap, which this run did not measure. Nothing was OOM-killed. The 1,000 and
50,000-file tiers were not broken down.

A first attempt of the 50,000-file tier failed with "container CPU did not settle below
2 %" after 600 s. Docker became unresponsive immediately afterwards (the next `docker run`
hung and the daemon needed a restart). The failure could not be reproduced in two later
runs (a 30 s one and the 300 s one in the table, both ready within 14 s with 0.00 % mean
CPU). The most likely cause is the degrading Docker VM; it is not treated as an application
finding. The 1,000-file tier of that first attempt was re-run for the table above.

## Defaults review

Review of the shipped defaults against these measurements. No default was changed, so
`config.go`, its tests and `compose.yaml` values are unchanged.

| Setting | Default | Decision | Reason |
|---|---|---|---|
| `limits.downloads_total` | 128 | keep | No measurement argues for a change: the load run used raised limits (256 total, 64 per IP) and never exercised the default caps. The invariant `pids_limit` 256 >= `downloads_total` + 32 = 160 holds. |
| `limits.downloads_per_ip` | 16 | keep | A throttling choice, not a capacity limit; the load run needed 64 only because all clients share one address. |
| `hash.max_mb_per_s` | 200 | keep | Fixed spec value. Unthrottled hashing of page-cached data runs at 2,622 MB/s, so 200 MB/s is a deliberate cap that protects downloads, not a CPU limit. |
| `hash.workers` | 1 | keep | The 47 s for 200,000 files uses 16-byte files, so it is per-file overhead (about 4,000 files/s on one vCPU), not a throughput figure. Throughput is bounded by `max_mb_per_s` and the disk, which more workers would not raise. |
| `mem_limit` / `GOMEMLIMIT` (compose) | 128m / 100MiB | keep | Sized for the 1,000-file design point (cgroup peak 16.1 MiB); 50,000 files peaked at 83.0 MiB (65 %). |
| Large tree values (documented) | 512m / 400MiB recommended; 384m / 320MiB measured minimum | documented only | At 200,000 files with 30 s rescans the anon peak was 300.9 MiB (94 % of 320MiB) and the cgroup peak 313.6 MiB, with no OOM kill. The live heap and longer real path names were not measured and a Linux host also charges the dentry/inode cache, so 512m / 400MiB is the recommendation (a judgement, not a measurement). Compose defaults are unchanged. |

## Reproducing

```sh
make bench                          # Go micro-benchmarks
make bench-load                     # 4 GiB, needs Docker (oha runs in a container)
make bench-idle                     # 3 tiers x 300 s, needs Docker
SAFEFTP_IDLE_TIERS=200000 SAFEFTP_IDLE_RESCAN=30s make bench-idle  # one tier, rescans in window
```

See `test/load/README.md` for all knobs and caveats. `bench-idle` prints the table header and
the `HOST:` lines once and one row per finished tier, so a failure in a later tier does not
lose the earlier ones.

## Owner run against the real server

The numbers above are loopback numbers. To measure what a real deployment delivers over its
real link, run the load script against the live server from a machine on the network you
care about (never against a server you do not operate):

```sh
SAFEFTP_BENCH_URL=https://files.example.com \
SAFEFTP_BENCH_BIG=/iso/linux/big.iso \
SAFEFTP_BENCH_LIST=/iso/linux/ \
SAFEFTP_BENCH_SMALL=/iso/linux/small.txt \
  test/load/throughput.sh
```

The three paths must point at a large file, a directory of about 1,000 entries and a file of
about 4 KiB. The script changes nothing on the server. The production rate limits apply, so a
`WARN` about non-2xx statuses (429) is expected if `oha` exceeds them. Paste the
Markdown table and the `HOST:` lines it prints below; the target host is already replaced by
`<remote>`. Check that no hostname, user name or address remains before committing.

Results of the owner's run: **pending owner run**.

| Test | Unit | Run 1 / 2 / 3 | Median | Min | Max |
|---|---|---|---|---|---|
| | | | | | |
