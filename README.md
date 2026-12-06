# SafeFTP

SafeFTP is a read-only HTTPS file server. Despite the name it does not speak FTP.

Status: pre-alpha — local testing only; not ready for production.

## Quickstart

SafeFTP serves directories you choose, read-only, over HTTP behind your own TLS reverse
proxy. The shortest path is the container:

1. Follow [Deploy with Docker Compose](#deploy-with-docker-compose): copy `compose.yaml` and
   `examples/config.container.yaml`, set `base_url` and your sections, add one `:ro` mount
   per source.
2. Put nginx in front ([Behind nginx](#behind-nginx)); it terminates TLS.
3. Open `https://files.example.com/`. Clients download with a browser or a resumable tool
   ([Downloading](#downloading)) and check files as described in
   [Verifying downloads](#verifying-downloads).

Settings are in [Configuration](#configuration); read the [Security model](#security-model)
before exposing the service.

## Running locally

```sh
make web      # frontend assets; needs Node 26 (see .nvmrc)
make build    # also runs `make web`
./bin/safeftp serve -config <your config>
```

`make web` runs `npm ci --ignore-scripts` and bundles the CSS, TypeScript and fonts into
`web/dist`, which the Go binary embeds. Node is a build-time tool only; the binary and the
runtime image contain no Node. `make web-repro` checks that the build is reproducible.

The browser tests (`make e2e`, `make lhci`) need Playwright browsers once:
`npx playwright install chromium webkit`.

The example config (`examples/config.yaml.example`) points at `/data/...`; those directories
must exist (or edit the paths). The example uses `listen: ":5803"` for containers; for local
runs set `listen: 127.0.0.1:5803` in your config. Then check it responds:

```sh
curl -I http://127.0.0.1:5803/
```

The server speaks plain HTTP. In production it must sit behind a TLS-terminating reverse
proxy such as nginx; see [Behind nginx](#behind-nginx).

## Deploy with Docker Compose

The image is `ghcr.io/saddemu/safeftp` (distroless, runs as uid/gid 65532, no shell). The
supplied `compose.yaml` runs it read-only and publishes the port on `127.0.0.1` only; a
reverse proxy on the host terminates TLS.

1. Copy `compose.yaml` and `examples/config.container.yaml` to a directory on the host and
   rename the config to `config.yaml`. Set `base_url` and the sections; the paths in the
   config are paths inside the container. The container runs as uid 65532, so the file must
   be readable by it (for example `chmod 0644 config.yaml`); compose `configs` keep the host
   file mode and owner.
2. Add one read-only mount per source in `compose.yaml`. Always keep the `:ro` suffix:

   ```yaml
   volumes:
     - cache:/var/cache/safeftp
     - /srv/iso:/data/iso:ro
     - /mnt/data/media:/data/media:ro
   ```

   A writable data mount makes the server log a warning; with `strict: true` it refuses to
   start.
3. `docker compose up -d` pulls `ghcr.io/saddemu/safeftp:${SAFEFTP_TAG:-latest}`. Pin
   `SAFEFTP_TAG` to a release (for example `v1.2.3`), or build locally with
   `docker compose up -d --build`. Then check `curl -I http://127.0.0.1:5803/`.

Things to know:

- **Permissions.** The process runs as uid 65532 and needs read access to the data. Prefer
  granting it through a group (uncomment `group_add` in `compose.yaml` and give the numeric
  gid that owns the data) over making the files world-readable. Never run it as root.
- **Cache volume.** The named volume `cache` at `/var/cache/safeftp` is the only writable
  path besides the 8 MB tmpfs on `/tmp`; it holds the hash cache and checkpoints. The image
  ships that directory empty, mode `0700`, owned by 65532, so a new volume inherits the
  right owner. Keep the volume across upgrades to avoid rehashing everything. If you
  replace it with a bind mount, `chown 65532:65532` it yourself.
- **Real client IP.** nginx on the host reaches the app through Docker's userland proxy, so
  the app sees the compose network gateway as the peer. The network therefore has a fixed
  subnet `172.30.53.0/24` and the config trusts only its gateway: `trusted_proxies:
  ["172.30.53.1/32"]`. Keep both in sync. Do not trust a wider range: any trusted peer can
  set the client IP through `X-Forwarded-For`. If the subnet clashes with one of yours,
  change it in `compose.yaml` and `trusted_proxies` together.
- **Signing key.** Enable the `secrets:` entries in `compose.yaml` and set
  `signing.key_file: /run/secrets/minisign.key`. A compose file secret keeps the host
  file's owner and mode, so prepare the key on the host or the app logs a key-mode warning:
  `sudo chown 65532:65532 secrets/minisign.key && sudo chmod 0400 secrets/minisign.key`. The key
  must never be in the repository or the image.
- **Resource limits.** Defaults: `mem_limit: 128m` (with `memswap_limit: 128m`, so no swap),
  `GOMEMLIMIT=100MiB`, `cpus: 1.0`, `pids_limit: 256`. They fit the ~1,000-file design point.
  The index costs about 0.4 KB per file (see Search), and a rescan briefly holds the old and
  the new index. For a large tree raise both values together and keep `GOMEMLIMIT` about 20%
  below `mem_limit`: at the 200,000-file cap `mem_limit: 512m` with `GOMEMLIMIT=400MiB` (384m
  / 320MiB is the measured minimum: at 200,000 files with 30 s rescans the anon peak was 300.9
  MiB; see [Recommended hardware](#recommended-hardware)).
- **Shutdown.** `stop_grace_period: 75s` covers the worst-case drain (HTTP, scanner and
  hasher, about 70 s). Docker's default of 10 s would kill a long download or hash.
- **Docker versions.** The healthcheck uses `start_interval`, which needs Docker Engine 25
  or newer. The repository's smoke scripts (not `compose.yaml` itself) need Compose 2.24 or
  newer.
- **Egress.** The container has network egress (a published port rules out an `internal`
  network). If you do not want that, drop outbound traffic from `172.30.53.0/24` with a rule in
  Docker's `DOCKER-USER` chain (threat-model R5).
- **Logs.** The `local` log driver rotates at 10 MB x 5 files.

## Behind nginx

`examples/nginx.conf.example` is a complete, commented configuration for nginx on the
host: TLS with `http2` (optional `http3`), an HTTP to HTTPS redirect, and a
file-friendly proxy setup. Copy it to `/etc/nginx/conf.d/`, replace `files.example.com`,
point `ssl_certificate` at your certificate, and run `nginx -t`. The points that matter:

- **Streaming, never spooling.** `proxy_buffering off`, `proxy_request_buffering off` and
  `proxy_max_temp_file_size 0`, and `gzip off`, so a 50 GB ISO does not touch nginx's disk. `Range`
  and `If-Range` pass through, so resumes work.
- **Long transfers.** `proxy_read_timeout` and `proxy_send_timeout` are 1 hour;
  `proxy_connect_timeout 5s` makes an unreachable app fail fast. They are not a real bound on
  a hung filesystem (threat-model R11): the app's own listing deadline is the primary
  protection, and with a 1 h `proxy_read_timeout` nginx would only drop such a request after
  an hour. Tighten it if your files are small.
- **Stalled clients.** `send_timeout 60s` is the time between two successful writes to the
  client, not a limit on the transfer: a slow but progressing download is never cut, while a
  client that accepts no data for 60 s is dropped, which frees its download slot in the app.
  Keep it at 60 s or less. The app has no write timeout of its own and relies on it (R3);
  `scripts/nginx-check.sh` fails if the example sets more, and checks on Linux that a client
  that stops reading loses its slot. **Run nginx on Linux.** On BSD and macOS TCP stacks the
  zero-window probes sent to a stalled reader count as progress, so nginx may never fire
  `send_timeout` and a stalled client keeps its slot (a review reproduction held one for
  143 s with `send_timeout 60s`). Linux hosts are the supported deployment.
- **Connections per client.** `limit_conn` allows 32 concurrent requests per client address
  (with HTTP/2 every stream counts), answered with `429` beyond that. It sits above the app's
  16 downloads per address, so page assets still load next to a multi-connection download;
  raise it together with `limits.downloads_per_ip`.
- **Client IP.** `X-Forwarded-For` is overwritten with `$remote_addr`, never appended. The app
  trusts only the compose gateway (see above). No HSTS in nginx: the app emits it
  (`hsts: true`).
- **GET and HEAD only.** Anything else gets `405` with `Allow: GET, HEAD`.
- **Search privacy (R14).** nginx's `combined` format logs `$request`, including `?q=`
  search terms. The example logs `$uri` instead (format `safeftp_nosearch`) for the search
  routes and for server-level errors. Keep nginx's `error_log` at `error` or above, and
  restrict who can read the logs, if search privacy matters.
- **Rate limiting (R10).** A commented `limit_req` setup keys IPv6 clients by /48. The
  app has its own per-IP limits, but a flood from many addresses is best stopped at the
  edge. Tune the rates before enabling it.
- **Cloudflare.** A commented `real_ip_header CF-Connecting-IP` block is included. Enable it
  only if nginx accepts connections exclusively from Cloudflare's published ranges (firewall
  them); otherwise anyone can forge the header.

## Verifying release images

Every release image is built by the `release` workflow, signed with cosign (keyless) and has
an SPDX SBOM and SLSA build provenance attached. The workflow prints the digests in the
`Build and push multi-arch image` step of the run: the index digest (`Published ...@sha256:...`)
and one `Platform digest linux/<arch>` line per architecture. Verify the index (needs
cosign 3 or newer and a recent `gh`):

```sh
cosign verify ghcr.io/saddemu/safeftp@<index-digest> \
  --certificate-identity-regexp '^https://github\.com/saddemu/SafeFTP/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/saddemu/safeftp@<index-digest> -R saddemu/SafeFTP \
  --signer-workflow saddemu/SafeFTP/.github/workflows/release.yml
```

The SBOMs are attested to each platform manifest, so use the platform digest for them:

```sh
gh attestation verify oci://ghcr.io/saddemu/safeftp@<platform-digest> -R saddemu/SafeFTP \
  --signer-workflow saddemu/SafeFTP/.github/workflows/release.yml \
  --predicate-type https://spdx.dev/Document/v2.3
```

Add `--source-ref refs/tags/vX.Y.Z` to pin a specific release. To see the digest of a tag you
pulled: `docker buildx imagetools inspect ghcr.io/saddemu/safeftp:vX.Y.Z`. Deploy by digest
(`image: ghcr.io/saddemu/safeftp@sha256:...`) if you want to run exactly what you verified.

## Upgrading

```sh
docker compose pull          # or set SAFEFTP_TAG to the new release first
docker compose up -d
```

Read `CHANGELOG.md` first. The cache volume is kept, so unchanged files are not rehashed. The
container is replaced after a graceful stop of up to 75 s. To roll back, set `SAFEFTP_TAG` to
the previous version and run `docker compose up -d` again.

## Search

Press `/` on any page (or use the search box) to search every listed file (regular, non-hidden) by
name and relative path. Matching is case- and accent-insensitive, so `cafe` finds
`Café.txt`. Words separated by spaces are ANDed: every word must appear in the path. At most
8 words are used. Queries are 2 to 100 characters. There is no regex or glob: every
character, including `*`, `.` and `[`, is matched literally. At most 200 results are shown,
grouped by section; narrow the query when the page says the list is truncated.

With JavaScript, results appear as you type (after a 150 ms pause); Enter opens the full
results page. Without JavaScript the form submits to `/-/search`.

The index lives in memory and is built in the background when the server starts (search says
it is being built until the first scan ends). It is refreshed every `rescan_interval`
(default `10m`, minimum `30s`); a new or deleted file shows up after the next rescan. The
index holds at most 200,000 files; sections fill in config order, so when the cap is hit
later sections may be unsearchable (the only signal is a warning in the log on each rescan).
A file the server cannot read is hidden from listings and `SHA256SUMS` as soon as the
background hasher fails to open or read it, and from search after the next rescan. It
reappears once it is readable again (each rescan re-checks it). Right after a restart it may
be listed until the hasher's first attempt; a download of it returns 404. Search
queries are not logged by SafeFTP unless you set `log.queries: true` (a reverse proxy may
log them, see the threat model).

Memory: each indexed file retains about 0.4 KB of heap, path strings included (measured
384 bytes per file for ~95-character paths), so a full index of 200,000 files is about
77 MB. During a rescan the old and the new index coexist briefly, so budget about twice
that (roughly 150 MB for the index, plus the Go runtime and the scan's transient garbage)
when setting a container memory limit for a library near the cap.

## Configuration

SafeFTP reads one YAML file (`safeftp serve -config <file>`). Unknown keys are an error, and
every problem found is reported at once. Only `site_name`, `base_url` and `sections` are
required. Durations use Go syntax (`10m`, `30s`). Start from
[`examples/config.container.yaml`](examples/config.container.yaml) (the short file for
Docker Compose) or the fully commented
[`examples/config.yaml.example`](examples/config.yaml.example); the defaults below match
that file and were checked against the measurements in
[docs/benchmarks.md](docs/benchmarks.md#defaults-review).

A minimal config:

```yaml
site_name: "Example Files"
base_url: "https://files.example.com"
sections:
  - name: iso
    sources:
      - name: linux
        path: /data/iso
```

<!-- config-reference:start -->

| Key | Type | Default | Notes and validation |
|---|---|---|---|
| `site_name` | string | none | Required. Shown in the page header and title. |
| `base_url` | string | none | Required. Public origin only: scheme and host (optional port), no path, query, fragment or credentials. Must be `https` unless `allow_insecure_base_url`. Non-ASCII hosts must be given as punycode (`xn--`). Scheme and host are lower-cased and a default port is dropped. All absolute links come from it; the `Host` header is never used. |
| `allow_insecure_base_url` | bool | `false` | Allows an `http://` `base_url`. For local testing only. |
| `listen` | string | `":5803"` | `host:port` to bind; port 1-65535. Use `127.0.0.1:5803` outside a container. The service speaks plain HTTP: keep it on loopback and put a TLS proxy in front. |
| `language` | string | `auto` | `auto`, `en` or `it`. See [Interface language](#interface-language). |
| `timezone` | string | `UTC` | IANA zone name used to display times (the timezone database is built in). Must not be empty. |
| `sections[].name` | string | none | Top-level URL folder. At least one section is required. Must match `^[a-z0-9][a-z0-9_-]{0,63}$` and be unique. |
| `sections[].sources[].name` | string | none | Folder below the section. A section needs at least one source. Same name rule; unique within the section. |
| `sections[].sources[].path` | string | none | Directory to serve, absolute, as seen by the process (inside the container when you use one). Must exist and be a directory. Mount it read-only: a writable directory logs a warning, or stops startup with `strict: true`. URLs never contain it. |
| `hidden_patterns` | list of strings | `[]` | `path.Match` globs, tested against each file or directory name (not the whole path). Negated character classes such as `[^a]` are rejected at startup (not safe under case folding). Matching entries are hidden from listings, search, sums and downloads. Names starting with `.` are always hidden, and matching ignores case and Unicode normalisation. An invalid glob is rejected. The examples use `[".*", "*.part", "Thumbs.db"]`. |
| `follow_symlinks` | bool | `false` | Serve symlinks whose target is a regular file or directory inside the same source. Read the [warning](#symlinks) before enabling. |
| `strict` | bool | `false` | Makes a writable source directory a startup error instead of a warning. It gates nothing else. |
| `hsts` | bool | `false` | Send `Strict-Transport-Security: max-age=63072000; includeSubDomains`. Set it only when the site is served over TLS; see [Security model](#security-model). |
| `trusted_proxies` | list of strings | `[]` | Peers whose `X-Forwarded-For` is believed. Each entry is a single IP or a CIDR; IPv4-mapped IPv6 forms are accepted and zoned addresses (`fe80::1%eth0`) are rejected. List only the proxy that connects to the app (the Compose gateway `172.30.53.1/32`); see [Security model](#security-model). Empty means the socket peer is the client. |
| `cache_dir` | string | `/var/cache/safeftp` | Absolute, writable. Holds the hash cache, checkpoints and the download-ETag key (`etag.key`); deleting that key changes every ETag once. Must not be inside a source. |
| `rescan_interval` | duration | `10m` | How often the tree is rescanned for new files. Minimum `30s`. |
| `page_size` | int | `500` | Directory entries per listing page, 1-5000. |
| `limits.downloads_per_ip` | int | `16` | Concurrent downloads per client address (IPv4 /32, IPv6 /64); the /64s of one IPv6 /48 share twice this. Greater than 0. |
| `limits.downloads_total` | int | `128` | Concurrent downloads overall. Greater than 0. With Compose keep `pids_limit` above this by about 32. |
| `limits.html_rps` | int | `10` | Sustained requests per second per client address for pages, search and sums (IPv4 /32, IPv6 /64). Greater than 0. |
| `limits.html_burst` | int | `20` | Burst size of that limiter. Greater than 0. |
| `limits.max_ranges` | int | `8` | Most byte ranges accepted in one `Range` header; more, or overlapping ranges, give `416`. Greater than 0. |
| `limits.handler_timeout` | duration | `10s` | Deadline for page, search and sum handlers, including the wait for a free work slot; downloads are not subject to it. Greater than 0. |
| `hash.workers` | int | `1` | Concurrent checksum workers. Greater than 0. |
| `hash.max_mb_per_s` | int | `200` | Hashing throughput cap, in MB (1,000,000 bytes) per second. Greater than 0. |
| `hash.busy_mb_per_s` | int | `25` | Lower cap while downloads are running. Greater than 0. |
| `signing.key_file` | string | empty | Unencrypted minisign secret key (`minisign -G -W`), for example the Docker secret `/run/secrets/minisign.key`. Checked at startup: missing, unreadable, encrypted or malformed means the server does not start. Empty disables signing. See [Signing key](#signing-key). |
| `signing.public_key` | string | empty | The matching minisign public key, shown in the page footer. Must be valid and match `key_file`. If only `key_file` is set, the public key is derived and logged. |
| `log.level` | string | `info` | `debug`, `info`, `warn` or `error`. |
| `log.anonymize_ip` | bool | `false` | Log client addresses truncated to IPv4 /24 and IPv6 /48. |
| `log.queries` | bool | `false` | Log search queries (at most 100 runes, search routes only). Off by default for privacy; a reverse proxy may still log them. |

<!-- config-reference:end -->

A fuller example, with every section, is
[`examples/config.yaml.example`](examples/config.yaml.example). The reference table above is
checked against the config struct by `go test ./internal/config`, so a key added in code
fails the test until it is documented here.

### Interface language

The UI is available in English and Italian. `language: auto` (the default) picks one per
request from `Accept-Language` and falls back to English. Set `language: en` or
`language: it` to force one for every visitor. With `auto`, HTML responses carry
`Vary: Accept-Language`.

## Downloading

Every file has a plain URL, for example
`https://files.example.com/iso/linux/debian.iso`. Downloads are always sent as
`application/octet-stream` attachments (never rendered in the browser), uncompressed.

**Browser.** Click the file name; the browser resumes interrupted downloads by itself when it can.

**curl.** `-C -` resumes a partial file; `-O` keeps the remote name; `-f` fails on HTTP
errors instead of saving an error page:

```sh
curl -fLO -C - https://files.example.com/iso/linux/debian.iso
```

**wget.** `-c` continues a partial file:

```sh
wget -c https://files.example.com/iso/linux/debian.iso
```

**aria2.** Several connections, resumable. All connections of one address (or NAT) share
the per-address limit below (default 16), and more connections than
`limits.downloads_per_ip` get `429`; `-x8 -s8` leaves room for a second download:

```sh
aria2c -x8 -s8 https://files.example.com/iso/linux/debian.iso
```

### Limits

- **Concurrent downloads.** Each client address may run `limits.downloads_per_ip` downloads
  at once (default 16). All IPv6 /64s of one /48 share twice that (default 32), so a single
  allocation cannot take every slot; there is no separate setting. The server runs at most
  `limits.downloads_total` (default 128). Beyond any of these, the answer is
  `429 Too Many Requests` with `Retry-After: 5`. A slot is held until the transfer ends, so
  wait for running downloads, or lower the connection count of your tool. Some mobile
  carriers give each device its own /64 out of a shared /48; if many `429`s come from one
  /48, raise `downloads_per_ip`, which also raises the /48 share.
- **Pages, search and sums.** A per-address token bucket (`html_rps`, `html_burst`) answers
  `429` with a `Retry-After` giving the wait. Downloads are not part of it.
- **Addresses.** Limits count clients by IPv4 address (/32) and IPv6 /64, so rotating
  addresses inside one /64 does not help.
- **Server busy.** At most `max(8, 4 × CPUs)` listings, searches and `SHA256SUMS` run at
  once, whoever asks. A request that finds them all busy waits up to
  `limits.handler_timeout` and then gets `503` with `Retry-After: 5`.
- **503.** `SHA256SUMS` answers `503` with `Retry-After: 30` until every file in the
  directory is hashed (see [Verifying downloads](#verifying-downloads)). A listing or
  `SHA256SUMS` that exceeds `limits.handler_timeout`, like a request that finds no free work
  slot, answers `503` with `Retry-After: 5`.

### Resuming and ranges

- Responses carry `Accept-Ranges: bytes`. `Range` requests for one or several byte ranges
  are answered `206 Partial Content`; HEAD requests and `If-None-Match` revalidation
  (`304`) work as usual.
- The `ETag` is strong and identifies the file as it is on disk: a keyed hash (HMAC with a
  random key kept in `<cache_dir>/etag.key`) of the file's inode, size and modification
  time, not of its content, so it reveals none of them. It changes when the file is replaced
  or its size or mtime changes; content rewritten in place with the same size and mtime
  keeps it (threat-model R16). It survives restarts and remounts; deleting the cache volume
  (and with it the key) changes every ETag once.
- `If-Range` is honoured with that ETag or the `Last-Modified` date. If the file changed
  since the partial download, the server ignores the range and sends the whole new file
  with `200`, so a resumed download never splices two versions (for a client that sends
  `If-Range`). Verify a resumed file with `sha256sum` either way.
- More than `limits.max_ranges` ranges, overlapping or unsorted ranges, a suffix range
  (`-N`) inside a multi-range request, an open-ended range that is not last, and `bytes=-0`
  are refused with `416 Range Not Satisfiable` and `Content-Range: bytes */<size>`.
- When the SHA-256 is already known, the response carries
  `Repr-Digest: sha-256=:<base64>:`. It is sent only if the hash was computed for exactly
  the file being served.

## Verifying downloads

Every directory inside a source has a `SHA256SUMS` file at
`/-/sums/<section>/<source>/<path>/SHA256SUMS`; the page footer links to it. It lists the
files directly in that directory, in the GNU format `sha256sum -c` reads. Download it next
to the files and check them:

```sh
curl -fLO https://files.example.com/-/sums/iso/linux/SHA256SUMS
curl -fLO https://files.example.com/iso/linux/debian.iso
sha256sum -c --ignore-missing SHA256SUMS
```

Hashes are computed in the background, throttled so downloads keep the disk
(`hash.max_mb_per_s`, and `hash.busy_mb_per_s` while downloads are running). Until every
file in the directory has been hashed, `SHA256SUMS` answers `503` with `Retry-After: 30`
and a page saying checksums are in progress: you never get a partial list that would make
`sha256sum -c` skip files. A file the server cannot read is hidden from the listing,
search and `SHA256SUMS`. The home page and section pages have no `SHA256SUMS`, and neither
does a directory reached through a symlink.

Resuming works with any client that sends `Range`: `curl -C - -O <url>` or `wget -c <url>`. The
ETag is stable for the life of the file (also across restarts that keep the cache volume), so
`If-Range` keeps working across a long transfer. When the server knows the SHA-256 of the exact
file it opened, it also sends `Repr-Digest: sha-256=:<base64>:` (RFC 9530) on `200`, `206` and
`HEAD`, so a client can check what it received, even after a resume, against the digest of the
whole file.

### Signature or checksum?

A checksum fetched over the same HTTPS channel as the file protects against corruption
(a flaky disk, a broken resume) and tampering in transit. It does not protect against a
compromised server or a hostile mirror: whoever changes the file can change the sums too.
A minisign signature checked against a public key you got elsewhere protects against
tampering in transit and on mirrors or caches that serve copies. SafeFTP signs on request
with an online key held on the server, so it does not protect against a compromised
SafeFTP host. SafeFTP cannot serve an offline signature itself. An operator who wants
that protection signs `SHA256SUMS` offline and publishes their own `SHA256SUMS` and
`.minisig` as ordinary files in the tree, or distributes them out of band. SafeFTP's own
`.minisig` is then a convenience, not a trust anchor.
When signing is on, `SHA256SUMS.minisig` is served next to the sums:

```sh
curl -fLO https://files.example.com/-/sums/iso/linux/SHA256SUMS.minisig
minisign -Vm SHA256SUMS -P <public key>
sha256sum -c --ignore-missing SHA256SUMS
```

The signature carries a trusted comment with a timestamp and the sums URL. That is only
useful if you read what `minisign -V` prints and check the URL: minisign does not check
it for you. The signature proves that whoever held the key signed that content; it cannot
protect against a compromise of the signing host itself (see the threat model, R4 and
R18).

### Signing key

Create an unencrypted key with `minisign -G -W` (the server cannot ask for a password),
keep it out of the repository and the image, and mount it as a Docker secret:

```yaml
signing:
  key_file: /run/secrets/minisign.key
  public_key: "RWQ..."   # optional; shown in the footer
```

The key must exist and be readable at startup, or the server refuses to start. Make it
readable only by the service user (mode `0400`; with compose, `chown 65532:65532` on the
host too, see Deploy with Docker Compose). Without `public_key`, the key is
derived and logged at startup; if you set it, it must match `key_file`. The public key
is shown in the footer only when `signing.public_key` is set. Without `key_file` there is
no `.minisig` route.

### Re-checking files on disk: `safeftp verify`

`safeftp verify [-config path] [-update]` re-reads every eligible file and compares it with
the cache. Output is one line per difference, then a summary:

- `MISMATCH`: same inode, size and mtime, but different content (bit rot, or a file
  rewritten with its old mtime restored);
- `CHANGED`: the file's stat differs from the cache (the server will rehash it);
- `MISSING`: not in the cache yet;
- `GONE`: in the cache, no longer on disk;
- `UNREADABLE`: could not be opened or changed while being read.

Exit codes: `0` clean; `1` on any `MISMATCH` or on a config or cache error; `2` when files
were `UNREADABLE` (including read errors from a failing disk) and there was no `MISMATCH` (`1`
wins), when `-update` is refused because a server holds the cache lock, or on a usage error.
With `-update` it exits `0` even when there are mismatches or unreadable files, unless the
lock is refused or an error occurs: it rewrites the cache and prints a warning on stderr for
each `MISMATCH` baseline it overwrites. If the walk was incomplete (an unreadable subtree),
`GONE` lines are marked as unreliable and nothing is pruned. Run `-update` only with the
server stopped, because both use the same cache file, and never use it for alerting. A weekly
read-only cron job is enough:

```sh
0 3 * * 0  cd /path/to/compose-dir && docker compose run --rm safeftp verify -config /etc/safeftp/config.yaml || echo "safeftp verify failed (exit 1: mismatch or error, exit 2: unreadable files or usage error)" | mail -s "safeftp verify failed" root
```

## Security model

SafeFTP is meant to face the Internet, read-only, with no accounts, uploads or admin
interface. The full analysis is [docs/threat-model.md](docs/threat-model.md); vulnerability
reports go through [SECURITY.md](SECURITY.md). In short:

**What is defended**

- **Files outside the served roots and host paths.** Requests are resolved through
  `os.Root`, with strict path validation (traversal, encodings, Unicode tricks) and
  per-segment symlink checks. Special files are refused, errors are generic and URLs use
  section and source names only, never host paths.
- **Hostile file names.** Escaped HTML, a strict CSP, `attachment` downloads with `nosniff`, and
  names with control characters are not served. Bidi controls inside a name are shown as
  `⟨U+202E⟩`, so `invoice⟨U+202E⟩fdp.exe` cannot pass for a PDF. Hidden patterns and dotfiles
  never appear in listings, search, sums or downloads.
- **Abuse.** Per-address request and download limits (IPv4 /32, IPv6 /64, plus a download
  cap per IPv6 /48), a global bound on concurrent listings, searches and sums, a bounded
  search index (200,000 files, 200 results), a range cap, header and read timeouts, and
  hashing throttled so it cannot starve downloads. Clients that stop reading are dropped by
  the reverse proxy's `send_timeout`.
- **Integrity.** Per-directory `SHA256SUMS` with optional minisign signatures, and
  `safeftp verify` to re-hash the tree from cron.
- **Privacy.** No cookies, accounts or tracking. Search queries are not logged by default,
  and `log.anonymize_ip` truncates logged addresses to IPv4 /24 and IPv6 /48.
- **Supply chain.** Signed, reproducible images with SBOM and provenance
  ([Verifying release images](#verifying-release-images)).

**What is not defended** (residual risks in the threat model)

- **Volumetric and distributed floods.** Per-address limits do not stop a botnet; use nginx
  `limit_req` or a CDN (R2, R10).
- **Malicious file content.** SafeFTP serves bytes; signatures prove origin, not safety
  (R6).
- **A compromised host.** Someone who controls the server can change files and sums, and
  re-sign them if the key is online. Only an offline signature helps (R4, R18).
- **Someone who can write to the served tree** can race symlink checks (R1) and rewrite
  files in place without changing their stat identity, which keeps a stale hash until
  `safeftp verify` or a `touch` (R16). Mount sources `:ro`.
- **Running without a reverse proxy.** The app has no write timeout: published directly, a
  client that stops reading keeps its download slot indefinitely, and a few such clients can
  take all slots (R3). Always put a proxy with a short `send_timeout` in front.
- **Hung mounts** can hold requests past `handler_timeout` (R11), and the reverse proxy
  logs what you configure it to log, search terms included unless you use the shipped
  nginx example (R14).
- **Container egress.** The container can reach the network (R5); firewall it if that
  matters.

### Symlinks

`follow_symlinks` is `false` by default, and every symlink is refused. Setting it to `true`
lets a link created by the operator expose what the link points to inside the same source.
Hidden patterns are checked on the link name, not on its target, so a link such as
`pub -> .git` publishes a directory that would otherwise be hidden, and a link into a hidden
directory is listed, downloadable and searchable (R7, R12). Links that point outside the
source never work. Enable it only on trees you control, and audit the links.

### HTTPS and HSTS

SafeFTP itself speaks plain HTTP and must be published only on loopback behind a TLS
reverse proxy (the supplied `compose.yaml` binds `127.0.0.1:5803`). Set `hsts: true` only
when the public site really is served over HTTPS: browsers then refuse plain HTTP for two
years, including for subdomains. The app emits the header, so nginx must not add its own
(the shipped example does not). Leave `hsts` at `false` for local testing over HTTP.

### Trusted proxies

The app believes `X-Forwarded-For` only when the connecting peer is in `trusted_proxies`.
List the proxy that connects to the app and nothing wider. In the Compose setup that is the
network gateway, `172.30.53.1/32`, because the host's nginx reaches the container through
Docker's port forwarding. If the list is too wide, or contains an address a client can
reach, anyone can send a forged header and choose their own client address, dodging the
per-address limits and poisoning the logs. Your proxy must also overwrite, not append to,
`X-Forwarded-For` (the nginx example sets it to `$remote_addr`). `CF-Connecting-IP` is
ignored by the app. Leave the list empty when nothing sits in front.

## Recommended hardware

SafeFTP is I/O bound: idle CPU was 0.00 % in every measured tier with rescans every hour, so the
sizing below is driven by the file count (memory) and by how many downloads
you serve at once (CPU, network, disk). Figures are from the idle benchmark on an Apple M4
under Docker (OrbStack VM); see [docs/benchmarks.md](docs/benchmarks.md) for the raw tables,
host lines and caveats.

Two different memory figures appear below, and they must not be mixed up. "cgroup usage" is
what `docker stats` reports against `mem_limit`: anonymous memory plus active page cache and
kernel caches charged to the container, so it includes reclaimable caches. "Anon" is the
anonymous part, which is the figure comparable to `GOMEMLIMIT` (Go heap, stacks and runtime).
Only the large tier was broken down into anon, file cache and slab.

| Tier | Files | RAM (host) | vCPU | `mem_limit` / `GOMEMLIMIT` | Measured (cgroup usage, median / max) | Disk |
|---|---|---|---|---|---|---|
| Small | up to 10,000 | 512 MiB | 1 | 128m / 100MiB (default) | 1,000 files: 8.6 / 16.1 MiB; 50,000: 57.5 / 83.0 MiB | Any |
| Medium | up to 100,000 | 1 GiB | 2 | 256m / 200MiB | not measured; linear between the 50,000 and 200,000 peaks gives about 160 MiB, rounded up for margin | Cache on SSD; data on anything that streams |
| Large | up to 200,000 (the scan cap) | 2 GiB | 2 | 512m / 400MiB (384m / 320MiB is the measured minimum) | rescans every hour: 306.6 / 312.2 MiB; every 30 s: 301.9 / 313.6 MiB | Cache on SSD; first hash pass of cold data is disk-bound |

- **Large tier.** Use `mem_limit: 512m` with `GOMEMLIMIT=400MiB` near the 200,000-file cap.
  384m / 320MiB is the measured minimum: with 200,000 synthetic 16-byte files with short
  names and `rescan_interval: 30s` (about ten rescans in 300 s, mean CPU 5.19 %), anon peaked
  at 300.9 MiB (94 % of `GOMEMLIMIT`) and cgroup usage at 313.6 MiB (82 % of 384m), with no
  OOM kill. At 94 % the garbage collector runs close to its limit, and the live heap was not
  measured, so the margin for longer real path names is unknown. The test VM did not charge
  kernel slab to the container; on a Linux host the dentry and inode cache for the tree is
  charged as well (reclaimable, but it competes with the heap). With rescans every hour the
  cgroup peak was about the same (312.2 MiB). 512m / 400MiB is a judgement, not a
  measurement.
- **Small tier.** At 50,000 files the cgroup peak was 83.0 of 128 MiB (65 %), so the default
  fits well beyond 10,000 files. Cgroup usage there includes reclaimable page cache and was
  not broken down.
- **Medium row.** No 100,000-file run was made. 256m / 200MiB keeps `GOMEMLIMIT` about 20 %
  below `mem_limit` and is above the interpolated cgroup peak.
- **Start-up.** Ready (scanned, all `SHA256SUMS` built, search ready) took 5 s, 14 s and 47 s
  for 1,000, 50,000 and 200,000 files of 16 bytes. Real files are hashed at up to
  `hash.max_mb_per_s` (200 MB/s by default, less while downloads run), so a large tree of big
  files needs hours for its first hash pass, not seconds.
- **Large directories.** Every listing request reads and sorts the whole directory (also for a
  `304`), holding about 130 bytes per entry while it runs, and at most `max(8, 4 × CPUs)`
  listings, searches and `SHA256SUMS` run at once (8 with `cpus: 1.0`). With the default
  `GOMEMLIMIT=100MiB` and one CPU, 60 concurrent requests for a 50,000-entry directory peaked
  at 85 MB of heap (native binary on an Apple M4, see the
  [security review](docs/security-review-2026-12.md), M-02); a few requests waited past
  `handler_timeout` and got `503` with `Retry-After: 5`. Split directories much larger than
  that, or raise `mem_limit`, `GOMEMLIMIT` and `cpus` together.
- **vCPU.** Page 1 (500 entries) of a 1,000-entry directory costs about 10 ms of CPU in the Go
  benchmark, so about
  100 listings per second per core; downloads use `sendfile` and are limited by the network and
  the disk, not by the CPU. One vCPU (`cpus: 1.0`) is enough for a small public mirror;
  give a busy one two.
- **Generic tuning (not SafeFTP-specific).** For long fast links raise the kernel TCP buffer
  maxima on the host (for example `net.core.rmem_max`/`wmem_max` and
  `net.ipv4.tcp_rmem`/`tcp_wmem`) so one download can fill a high-latency 10 Gbit/s path. On
  ZFS, set `recordsize=1M` on the dataset that holds large ISO or media files; it reduces
  read amplification for sequential streaming. Test both on your own hardware.

## Dependencies

SafeFTP has two runtime dependencies today, compiled into the binary; a third is used for
signing (M5).

| Module | Why the stdlib is not enough |
|---|---|
| `go.yaml.in/yaml/v3` | The stdlib has no YAML parser; YAML is required for inline `configs:` in compose. |
| `golang.org/x/text` | Unicode NFD and case folding for accent-insensitive search; `Accept-Language` matching. |
| `golang.org/x/crypto` (`blake2b` only) | BLAKE2b-512 is required by the minisign prehashed signature format. |

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
