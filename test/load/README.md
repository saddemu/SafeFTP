# Load and idle measurement

Two manual scripts that measure how SafeFTP behaves under load and at rest.
They print Markdown tables on stdout, progress on stderr, and write nothing
outside a `mktemp -d` directory (removed on exit, also on failure).

| Command           | Script          | Measures                             |
| ----------------- | --------------- | ------------------------------------ |
| `make bench-load` | `throughput.sh` | download throughput and request rate |
| `make bench-idle` | `idle.sh`       | memory and CPU of the idle container |

Neither script runs in CI: shared runners are too noisy for throughput or
memory numbers, and a 4 GiB fixture would waste runner time. Without Docker
(or curl/python3/go) they skip with exit 0 locally and fail when `CI=true`,
like the other Docker-dependent scripts.

## What gets measured

`throughput.sh`, three runs of each, reported as median and min/max:

1. single-stream `curl` of the big file (default 4 GiB of `/dev/urandom`);
2. 16 parallel ranged `curl` requests covering the file (aggregate rate);
3. `oha -z 20s -c 32` on a 1,000-entry directory listing;
4. `oha -z 20s -c 32` on a 4 KiB file.

A row is stable when every run is within +-10 % of the row's median;
otherwise a `WARN unstable` line is printed below the table. Every response is
validated: the downloads must be HTTP 200 / 206 with exactly the expected byte
counts, and any non-2xx oha status code or connection error prints a `WARN`
with counts.

`idle.sh`, per tier of 1,000, 50,000 and 200,000 small files: builds `safeftp:dev`, runs it with
the compose hardening flags, waits until the per-directory `SHA256SUMS` of the first and last
directory are complete, search reports `ready: true` and the container CPU has settled (at most
`SAFEFTP_IDLE_READY_TIMEOUT` s per tier), then samples `docker stats --no-stream` every 10 s. It
prints median and max memory, mean CPU % and the time until ready. The memory figure is the
cgroup usage, which **includes active page cache and kernel caches charged to the container**,
so it overstates the process RSS. A Go heap figure is printed only if the container logs a line
containing "heap"; today none exists and no endpoint is added for it, so the column reads `n/a`.
Anon, file-cache and kernel-slab columns come from the Docker stats API (cgroup v2
`memory_stats`, read over the Docker socket); anon is the figure comparable to `GOMEMLIMIT`.
They read `n/a` if the socket is not reachable.

## Environment

| Variable                     | Default             | Used by    | Meaning                                                                                   |
| ---------------------------- | ------------------- | ---------- | ----------------------------------------------------------------------------------------- |
| `SAFEFTP_BENCH_SIZE`         | `4294967296`        | throughput | big file size in bytes                                                                    |
| `SAFEFTP_BENCH_OHA_SECONDS`  | `20`                | throughput | duration of each oha run                                                                  |
| `SAFEFTP_BENCH_URL`          | unset               | throughput | remote mode (below)                                                                       |
| `SAFEFTP_IDLE_SECONDS`       | `300`               | idle       | sampling window per tier                                                                  |
| `SAFEFTP_IDLE_TIERS`         | `1000 50000 200000` | idle       | file counts                                                                               |
| `SAFEFTP_IDLE_RESCAN`        | `1h`                | idle       | `rescan_interval` of the server (minimum `30s`; `30s` puts several rescans in the window) |
| `SAFEFTP_IDLE_READY_TIMEOUT` | `600`               | idle       | seconds per tier to wait for scan and hashing                                             |
| `SAFEFTP_IDLE_NOBUILD`       | unset               | idle       | `1` reuses an existing `safeftp:dev`                                                      |

Quick check with small sizes:

```sh
SAFEFTP_BENCH_SIZE=268435456 make bench-load
SAFEFTP_IDLE_SECONDS=30 make bench-idle
```

## Reading the numbers

- **Loopback measures server overhead, not link speed.** In local mode client
  and server share one machine and the kernel; a result of several GB/s says
  nothing about what a 1 Gbit/s uplink delivers. Claims about saturating a
  link need remote mode on a real network.
- The big file is written just before the run and is served from the page
  cache. The numbers are warm-cache numbers.
- Host `curl` does the single-stream and ranged transfers; `oha` runs in a
  container because it is not packaged everywhere.
- Every output starts with `HOST:` lines: CPU model, core count, RAM, OS and
  kernel, filesystem type. Nothing else about the machine is printed (no
  hostname, user, path or address). Publish the numbers together with them.

## Bench configuration (local mode)

`throughput.sh` serves the fixture with a generated config that differs from
the defaults, and says so in its output:

- `limits.downloads_per_ip: 64`, `downloads_total: 256` (the default per-IP
  limit is 16; 32 oha connections and 16 ranges all come from one address);
- `limits.html_rps` / `html_burst: 100000` (the defaults 10/20 would answer
  429 to the listing load);
- `page_size: 1000` (the whole listing on one page), `rescan_interval: 1h`
  (no rescan while measuring).

The script waits until the root `SHA256SUMS` lists `big.bin` and `small.bin` and
`many/SHA256SUMS` lists all 1,000 files (an empty 200 can arrive earlier), so the hasher is idle
during the measurement. It builds the binary into the temp directory, not `bin/`.

`idle.sh` uses the default limits and the container sizing from
`compose.yaml` (`mem_limit` 128m with `GOMEMLIMIT` 100MiB), except that the
200,000-file tier uses the documented large-tree values 384m / 320MiB. It
creates the fixtures with a short Python loop (200 files per directory, 16
bytes each); the 200,000-file tree needs roughly 800 MiB of disk on APFS
(4 KiB per file), and each tier is deleted before the next starts.

Because of these raised limits the results are not representative of a default
deployment's throttling (a default deployment rate-limits and caps parallel
downloads per IP). On macOS, oha runs inside the Docker VM, so its req/s and
latency include VM and NAT overhead.

Both scripts check free disk space before creating a fixture and fail early.
They clean up on Ctrl-C (temp dir, server process, background curls and the
named containers). Messages that could carry curl, oha or docker output are
sanitised (temp dir, home path and, in remote mode, the target host are
replaced by `<tmp>`, `<home>`, `<remote>`); server and container logs are not
printed at all.

## oha

oha runs from `ghcr.io/hatoo/oha`, pinned by the multi-arch index digest
(version 1.17.0; resolve a new one with
`docker buildx imagetools inspect ghcr.io/hatoo/oha:latest`). On Linux the
container uses `--network host` and reaches `127.0.0.1`. On macOS it uses the
default network and `host.docker.internal`, which on OrbStack reaches a
server bound to the host loopback (no `--network host` needed there).

## Remote mode (the owner's real server)

```sh
SAFEFTP_BENCH_URL=https://files.example.com \
SAFEFTP_BENCH_BIG=/iso/linux/big.iso \
SAFEFTP_BENCH_LIST=/iso/linux/ \
SAFEFTP_BENCH_SMALL=/iso/linux/small.txt \
  make bench-load
```

The three paths must point at a large file, a directory with about 1,000
entries and a file of about 4 KiB. The script does not build or start
anything and does not change the server's limits: if the deployment's rate
limits answer 429, oha's success rate drops and the script prints a `WARN`
line. It prints only the client's `HOST:` lines and replaces the target with
`<remote>`. Do not run the load against a server you do not operate.

Results of the owner's run: pending owner run.
