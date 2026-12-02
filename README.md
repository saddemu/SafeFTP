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
proxy such as nginx (examples will land in `examples/` in M6).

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
A file the server cannot read is still listed and found; its download returns 404. Search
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
readable only by the service user (mode `0400`). Without `public_key`, the key is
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

Exit codes: without `-update` it exits `1` on any `MISMATCH` (and on a config or cache
error), otherwise `0`. `UNREADABLE` files (including read errors from a failing disk) are
counted in the summary but do not change the exit code. With `-update` it exits `0` even
when there are mismatches: it rewrites the cache and prints a warning on stderr for each
`MISMATCH` baseline it overwrites. If the walk was incomplete (an unreadable subtree),
`GONE` lines are marked as unreliable and nothing is pruned. Run `-update` only with the
server stopped, because both use the same cache file, and never use it for alerting. A
weekly read-only cron job is enough:

```sh
0 3 * * 0  docker compose run --rm safeftp verify -config /etc/safeftp/config.yaml || echo "safeftp: hash mismatch" | mail -s safeftp root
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
