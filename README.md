# SafeFTP

SafeFTP is a read-only HTTPS file server. Despite the name it does not speak FTP.

Status: pre-alpha — local testing only; not ready for production.

## Quickstart

TODO(M7)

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
- **Resource limits.** Defaults: `mem_limit: 128m` (with `memswap_limit: 128m`, so no
  swap), `GOMEMLIMIT=100MiB`, `cpus: 1.0`, `pids_limit: 256`. They fit the ~1,000-file design
  point. The index costs about 0.4 KB per file (see Search), and a rescan briefly holds the old and the
  new index. For a large tree raise both values together and keep `GOMEMLIMIT` about 20% below
  `mem_limit`: at the 200,000-file cap a rescan peaks around 150 MB of index, so use for example
  `mem_limit: 384m` with `GOMEMLIMIT=320MiB`.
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
- **Long transfers.** `proxy_read_timeout`, `proxy_send_timeout` and `send_timeout` are
  1 hour, so a slow but alive client is not cut off; `proxy_connect_timeout 5s` makes an
  unreachable app fail fast. They are not a real bound on a hung filesystem (threat-model R11):
  the app's own listing deadline is the primary protection, and with a 1 h `proxy_read_timeout`
  nginx would only drop such a request after an hour. Tighten it if your files are small.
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

TODO(M7)

### Interface language

The UI is available in English and Italian. `language: auto` (the default) picks one per
request from `Accept-Language` and falls back to English. Set `language: en` or
`language: it` to force one for every visitor. With `auto`, HTML responses carry
`Vary: Accept-Language`.

## Downloading

TODO(M7)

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

Resuming works with any client that sends `Range`: `curl -C - -O <url>` or `wget -c <url>`.
The ETag is stable for the life of the file, so `If-Range` keeps working across a
long transfer. When the server knows the SHA-256 of the exact file it opened, it also
sends `Repr-Digest: sha-256=:<base64>:` (RFC 9530) on `200`, `206` and `HEAD`, so a
client can check what it received, even after a resume, against the digest of the whole
file.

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

Exit codes: `0` clean; `1` on any `MISMATCH` or on a config or cache error; `2` when
files were `UNREADABLE` (including read errors from a failing disk) and there was no
`MISMATCH` (`1` wins), when `-update` is refused because a server holds the cache lock, or
on a usage error. With `-update` it exits `0` even
when there are mismatches or unreadable files, unless the lock is refused or an error occurs: it rewrites the cache and prints a warning on stderr for each
`MISMATCH` baseline it overwrites. If the walk was incomplete (an unreadable subtree),
`GONE` lines are marked as unreliable and nothing is pruned. Run `-update` only with the
server stopped, because both use the same cache file, and never use it for alerting. A
weekly read-only cron job is enough:

```sh
0 3 * * 0  cd /path/to/compose-dir && docker compose run --rm safeftp verify -config /etc/safeftp/config.yaml || echo "safeftp verify failed (exit 1: mismatch or error, exit 2: unreadable files or usage error)" | mail -s "safeftp verify failed" root
```

## Security model

TODO(M7)

## Recommended hardware

TODO(M7)

## Dependencies

SafeFTP has two runtime dependencies today, compiled into the binary; a third is used for signing (M5).

| Module | Why the stdlib is not enough |
|---|---|
| `go.yaml.in/yaml/v3` | The stdlib has no YAML parser; YAML is required for inline `configs:` in compose. |
| `golang.org/x/text` | Unicode NFD and case folding for accent-insensitive search; `Accept-Language` matching. |
| `golang.org/x/crypto` (`blake2b` only) | BLAKE2b-512 is required by the minisign prehashed signature format. |

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
