# SafeFTP

SafeFTP is a read-only HTTPS file server. Despite the name it does not speak FTP.

Status: pre-alpha — under active development, nothing is usable yet.

## Quickstart

TODO(M7)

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
