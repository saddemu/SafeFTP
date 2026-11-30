# SafeFTP

SafeFTP is a read-only HTTPS file server. Despite the name it does not speak FTP.

Status: pre-alpha — local testing only; not ready for production.

## Quickstart

TODO(M7)

## Running locally

```sh
make build
./bin/safeftp serve -config <your config>
```

The example config (`examples/config.yaml.example`) points at `/data/...`; those directories
must exist (or edit the paths). The example uses `listen: ":5803"` for containers; for local
runs set `listen: 127.0.0.1:5803` in your config. Then check it responds:

```sh
curl -I http://127.0.0.1:5803/
```

The server speaks plain HTTP. In production it must sit behind a TLS-terminating reverse
proxy such as nginx (examples will land in `examples/` in M6).

## Configuration

TODO(M7)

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
