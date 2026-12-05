# Homereach

Reach your devices, not their cloud.

Homereach™ is an open protocol and reference implementation that makes IoT devices reachable from any browser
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
| `mux` | Session and stream multiplexing shared by relay and device |
| `relay`, `cmd/homereach-relay` | The relay |
| `device`, `cmd/homereach` | Device side for desktops and hubs: exposes a local HTTP server |
| `conform`, `cmd/homereach-conform` | [Conformance suite](docs/conformance.md) for device implementations |
| [`deploy/`](deploy/README.md) | systemd unit and deploy script for a relay on a VM |

## Run your own relay

You need a domain `D` with `connect.D` and `*.D` pointing at the server, and TCP 443 open.

```sh
go build ./cmd/homereach-relay

# Gets a Let's Encrypt certificate for connect.D by itself (TLS-ALPN-01, no port 80).
# Or pass -cert/-key to use your own.
homereach-relay -domain D -data /var/lib/homereach

# Single-use pairing link, valid 15 minutes
homereach-relay pair -domain D -data /var/lib/homereach
```

## Expose a local web server

```sh
go build ./cmd/homereach

homereach 8080 -pair https://connect.D/pair/<token>
# user: me
# password: <generated>   (generated; `homereach password` shows it again)
# online: https://<device-id>.D → localhost:8080
```

The pairing link is needed on the first run only; identity, relay and password are kept in the state
directory, so later runs are just `homereach 8080`. A bare port means `localhost:<port>`; `host:port`
works too. Basic auth is always on: a password is generated per tunnel unless you pass
`-auth user:pass` (or `HOMEREACH_AUTH`) or explicitly `-no-auth`.

Several tunnels on one machine: `homereach 3000 -name blog` (with its own `-pair` link on first run)
gets its own identity, URL and password; `homereach password -name blog` shows it.

## Develop

```sh
go vet ./... && go test -race ./...
```

## License

[MIT](LICENSE). The code is MIT; the name is not: Homereach™ is a trademark of Clement Jacob. Forks and other relays are welcome under a different name.
