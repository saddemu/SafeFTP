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

## Verifying

TODO(M7)

## Security model

TODO(M7)

## Recommended hardware

TODO(M7)

## Dependencies

SafeFTP has two runtime dependencies today, compiled into the binary; a third arrives with signing (M5).

| Module | Why the stdlib is not enough |
|---|---|
| `go.yaml.in/yaml/v3` | The stdlib has no YAML parser; YAML is required for inline `configs:` in compose. |
| `golang.org/x/text` | Unicode NFD and case folding for accent-insensitive search; `Accept-Language` matching. |
| `golang.org/x/crypto` (`blake2b` only), planned (M5) | BLAKE2b-512 is required by the minisign prehashed signature format. |

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
