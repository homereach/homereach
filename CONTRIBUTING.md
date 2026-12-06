# Contributing

Issues and pull requests are welcome. Security problems go through [`SECURITY.md`](SECURITY.md), not issues.

## Before you start

- **Protocol changes** ([`SPEC.md`](SPEC.md)): open an issue first. Every device implementation depends on
  the spec, so changes are discussed before code.
- **Larger features**: an issue first too, to agree on the shape.
- Bug fixes and small improvements: a pull request is enough.

## Build and test

Go, at the version in `go.mod`.

```sh
go build ./cmd/...
go test -race ./...
```

CI also runs `gofmt`, `go mod tidy -diff`, `go vet`, staticcheck and govulncheck, and cross-builds for
every release target ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)). A pull request is ready
once CI passes.

A device implementation in another language can check itself against the spec with the
[conformance suite](docs/conformance.md).

## Pull requests

- One change per pull request, with tests for new behaviour. Spec rules have tests in `*/spec_test.go`.
- Commit messages: `Area: what changed and why`, one line if it fits (e.g. `Relay: per-device bandwidth limit`).
- No new dependencies without a reason in the pull request.

## License

Contributions are accepted under the [MIT license](LICENSE), the same as the project.
