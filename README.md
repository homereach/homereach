# Homereach

Reach your devices, not their cloud.

Homereach is an open protocol and reference implementation that makes IoT devices reachable from any browser
through a relay that can't read the traffic. The device dials out to the relay, so no port opens on the
router, and browser TLS ends on the device itself: the relay only forwards encrypted bytes, routed by SNI.

```
browser ──TLS──▶ relay (SNI routing, no keys) ══mTLS session══ device (holds the TLS key)
```

**Status: early development.** The protocol draft, a Go relay and the `homereach` command (device side for desktops and hubs) work end to end,
including Let's Encrypt certificates for devices (the relay orders them from a device CSR; the key stays on
the device). Not done yet: the ESP32 library.

## Layout

| Path | What |
|---|---|
| [`SPEC.md`](SPEC.md) | Wire protocol v1 (draft): names, trust model, pairing, framing, relay behaviour |
| `go/mux` | Session and stream multiplexing shared by relay and device |
| `go/relay`, `go/cmd/homereach-relay` | The relay |
| `go/device`, `go/cmd/homereach` | Device side for desktops and hubs: exposes a local HTTP server |
| `go/conform`, `go/cmd/homereach-conform` | [Conformance suite](docs/conformance.md) for device implementations |
| [`deploy/`](deploy/README.md) | systemd unit and deploy script for a relay on a VM |

## Run your own relay

You need a domain `D` with `connect.D` and `*.D` pointing at the server, and TCP 443 open.

```sh
cd go && go build ./cmd/homereach-relay

# Gets a Let's Encrypt certificate for connect.D by itself (TLS-ALPN-01, no port 80).
# Or pass -cert/-key to use your own.
homereach-relay -domain D -data /var/lib/homereach

# Single-use pairing link, valid 15 minutes
homereach-relay pair -domain D -data /var/lib/homereach
```

## Expose a local web server

```sh
cd go && go build ./cmd/homereach

HOMEREACH_AUTH=me:secret homereach -target localhost:8080 -pair https://connect.D/pair/<token>
# online: https://<device-id>.D
```

The pairing link is needed on the first run only; identity and relay are kept in the state directory.
Basic auth is required unless you pass `-no-auth`.

## Develop

```sh
cd go && go vet ./... && go test -race ./...
```

## License

[MIT](LICENSE)
