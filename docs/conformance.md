# Conformance suite

`homereach-conform` checks a device implementation (C core, ESPHome component, Rust library, Go device…)
against [SPEC.md](../SPEC.md). It has two modes:

- **`relay`**: the suite plays the relay *and* the browser. The device under test connects to it on your
  machine; no DNS, public CA or hosted relay involved. This is the main mode: it reproduces conditions a
  real relay produces only by chance.
- **`tunnel`**: an end-to-end byte check through a real relay, for a device that is already online.

```sh
go build ./cmd/homereach-conform
```

## Test routes

The device's target (the HTTP server it exposes) must serve, behind the device's usual auth:

| Route | Response |
|---|---|
| `GET /big` | 200, exactly 1 MiB (1,048,576 bytes) where byte *i* is `i % 251`, with `Content-Length` |
| `POST /mirror` | 200, the request body unchanged (0 B to 1 MiB) |
| `GET /` | 200, any small body |

Requests carry `Connection: close`; the server must honour it. Test firmware ships these routes; production
firmware does not need them. `conform.Routes()` is a Go implementation.

## `relay` mode

```sh
./homereach-conform relay -auth user:pass        # or -no-auth if the device was explicitly started without
```

It prints what the device needs:

- **pairing link**: `https://connect.test.local/pair/…` (any token is accepted);
- **dial address**: connect there instead of `connect.test.local:443`;
- **trust**: `conform-state/ca.pem`, the test CA for the relay certificate.

Start the device with **fresh state**, so it pairs and requests a certificate. The suite issues
certificates from the same test CA, kept in `-state` between runs.

Cases run under three profiles. The device reconnects between them, after a `GOAWAY normal`.

| Profile | Relay declares | Link |
|---|---|---|
| `baseline` | window 256 KiB, max_frame 16 KiB | clean |
| `tight` | window 2 KiB, max_frame 8 KiB (the minimum) | clean |
| `rough` | window 256 KiB, max_frame 16 KiB | TLS records split across TCP segments at random; 64 KiB socket buffers and a relay that reads slowly, so the device's queues fill up |

| Case | Spec | Checks |
|---|---|---|
| hello | §5.2 | HELLO is valid; `tls` is `device` |
| certificate | §6 | CSR for the serve key with exactly one SAN; the device installs the chain from a JSON reply with escaped newlines |
| browser TLS | §8 | ECDSA P-256 serve cert for `<id>.D`, ALPN `http/1.1` |
| resumption | §8 | a second browser handshake resumes (session tickets) |
| auth | §8 | 401 without and with wrong credentials |
| origin | §8 | cross-origin POST rejected (4xx), same-origin accepted |
| integrity | §5.4 | 2 × `/big`, `/mirror` at 0, 1, 8191–8193, 16 KiB, 64 KiB+1, 300 KB and 1 MiB: every byte |
| parallel | §5.3 | `min(max_streams, 8)` streams at once, 4 requests each, every byte |
| over max_streams | §5.3 | the stream past `max_streams` gets RST; slots free once the others close |
| reset download / upload | §5.3 | `min(max_streams, 8) + 1` streams aborted with RST mid-transfer, then a request still succeeds |
| unknown CTRL | §6 | an unknown `op` is ignored, the session survives |
| ping | §5.5 | a relay PING gets a PING with the ACK flag and the same value |
| over max_frame | §5.1 | a CTRL one byte over the device's `max_frame` ends the session with `GOAWAY protocol_error`; the device reconnects |
| unknown frame type | §5.1 | the same for an unknown frame type |
| handshake timeout | §8 | a stream that never sends a ClientHello ends within 15 s (SHOULD about 10 s) |
| keep-alive idle | §8 | an idle keep-alive connection closes within 12 s, or 3 s with `max_streams` ≤ 2 (SHOULD 5–10 s, about 1 s) |
| renewal | §6 | the first certificate lives 45 s; the device asks again when a third is left, gets `rate_limited`, and keeps its session and certificate. Later requests get 90-day certificates |
| reconnect | §5.5 | a new session after `GOAWAY normal` |

Every request also checks that the stream ends with a mux `FIN` or `RST` within 5 s of the response. The
relay frees the device's slot on that, not on TLS `close_notify`. A device that loses it stops
answering once its few slots are held.

A missed SHOULD is reported as WARN, not FAIL. Exit status is 1 if any case fails. `go test ./conform` runs the whole suite against the Go device.

### What it caught

Against the Rust library spike, with each bug reintroduced:

- the certificate reply was dropped (escaped PEM newlines): **certificate** fails;
- reads and writes were not cancel-safe under mbedtls-rs, which polls them once: **parallel** fails with
  `bad record MAC`;
- a FIN was dropped when the outgoing queue was full: **integrity** and **parallel** fail on the end-of-stream check;
- 1 in 128 identity certificates had a serial with a leading zero byte, which Go rejects: **connect** fails.
- on a protocol error the session closed without GOAWAY (the writer was dropped before sending it):
  **over max_frame** fails. Found by the case itself, not reintroduced.

## `tunnel` mode

```sh
./homereach-conform tunnel -url https://<id>.d.homereach.app -auth user:pass -n 300
```

Alternates `GET /big` and `POST /mirror` with random bodies (up to `-max`, default 512 KiB), each on a new
TLS connection, `-c` at a time. The default `-rps 6` stays under the hosted relay's per-IP limit (100 new
connections per 10 s). Reports corrupt responses with the first differing byte, and groups errors.

## Not covered yet

- Protocol errors still untested: DATA over the stream's credit (hard to trigger reliably, because the device
  returns credit as it reads) and an unknown `ver`.
- Certificate error replies other than `rate_limited`: `busy` and `ca_error` should behave the same; `unsupported`
  (the device keeps its self-signed certificate and stops asking) needs a relay that refuses the first request.
