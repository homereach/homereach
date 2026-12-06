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

## Install

Binaries for Linux, macOS, Windows and the BSDs are on the [releases page](https://github.com/homereach/homereach/releases).
On macOS and Linux: `brew install homereach/tap/homereach`.
Or the install script (Linux, macOS, BSD; checks the SHA-256):
`curl -fsSL https://github.com/homereach/homereach/releases/latest/download/install.sh | sh`.
Or build from source (Go, see `go.mod` for the version): `go build ./cmd/...`.

## Run your own relay

You need a domain `D` with `connect.D` and `*.D` pointing at the server, and TCP 443 open.

```sh
# Gets a Let's Encrypt certificate for connect.D by itself (TLS-ALPN-01, no port 80).
# Or pass -cert/-key to use your own.
homereach-relay -domain D -data /var/lib/homereach

# Single-use pairing link, valid 15 minutes
homereach-relay pair -domain D -data /var/lib/homereach
```

## Expose a local web server

```sh
homereach 8080                                         # hosted service: approve the code it shows
homereach 8080 -pair https://connect.D/pair/<token>    # your own relay
# user: me
# password: <generated>   (generated; `homereach password` shows it again)
# online: https://<device-id>.D → localhost:8080
```

Pairing is needed on the first run only; identity, relay and password are kept in the state
directory, so later runs are just `homereach 8080`. A bare port means `localhost:<port>`; `host:port`
works too. Basic auth is always on: a password is generated per tunnel unless you pass
`-auth user:pass` (or `HOMEREACH_AUTH`) or explicitly `-no-auth`.

Several tunnels on one machine: `homereach 3000 -name blog` (with its own `-pair` link on first run)
gets its own identity, URL and password; `homereach password -name blog` shows it.

### Keep your tunnel's URL: keep its state folder

The URL is derived from the tunnel's key, which never leaves the state folder. Lose the folder and the
tunnel is gone: pairing again gives a new key, a new URL, and spends a new certificate. Keep it in your
backups, and copy it to move a tunnel, URL included, to another computer.

| OS | State folder (`-state` to change it) |
|---|---|
| macOS | `~/Library/Application Support/homereach` (Time Machine and Migration Assistant carry it over) |
| Linux, BSD | `~/.config/homereach` (or `$XDG_CONFIG_HOME/homereach`) |
| Windows | `%AppData%\homereach` |

Named tunnels live in `tunnels/<name>` inside it. The folder holds the tunnel's private key: treat it like
an SSH key.

## Develop

```sh
go vet ./... && go test -race ./...
```

## License

[MIT](LICENSE). The code is MIT; the name is not: Homereach™ is a trademark of Clement Jacob. Forks and other relays are welcome under a different name.
