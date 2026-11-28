# Homereach wire protocol — v1 (draft)

Homereach lets a device (ESP32 first) be reachable from the internet through a relay **without the relay seeing plaintext**. The device dials out to the relay; browsers connect to the relay; the relay pipes encrypted bytes between them.

Key words MUST / SHOULD / MAY as in RFC 2119.

## 1. Roles and names

- **Device**: runs the Homereach library and an HTTP server (the *target*). Holds all private keys.
- **Relay**: public server owning a domain `D`. Hosted (cheap paid service) or self-hosted (Go binary).
- **Browser**: any TLS client.

Hostnames under `D`:

| Host | Purpose |
|---|---|
| `connect.D` | Device control connections, pairing page |
| `<device-id>.D` | Public address of one device |

`device-id` = first 26 chars of lowercase base32 (no padding) of `SHA-256(identity SPKI DER)`.

## 2. Trust model

The relay is **honest-but-curious** and must not be able to read traffic.

- Browser TLS terminates **on the device** (SNI passthrough). The relay never holds a device's serving key.
- The relay sees **metadata**: SNI (which device), client IP, timing, byte counts.
- Known gap: the relay controls DNS for `D`, so a malicious relay could obtain its own certificate for `<device-id>.D` and MITM. This is **detectable** via Certificate Transparency logs (any cert for the hostname not issued from the device's CSR). Users needing more bring their own domain (out of scope for v1).

## 3. Keys

The device generates two ECDSA P-256 keypairs on first boot and stores them in NVS (encrypted flash SHOULD be enabled):

- **identity key**: authenticates the device to the relay (mTLS). Never rotates except on factory reset. A self-signed cert over it is used as the TLS client certificate; the relay authenticates by SPKI hash, not by CA.
- **serve key**: key of the public TLS certificate for `<device-id>.D`. MAY be rotated at renewal.

Factory reset MUST delete both keys.

Keys MUST be generated from a cryptographically secure RNG with real entropy. On ESP32 the hardware RNG only has it while Wi-Fi/Bluetooth is running or after `bootloader_random_enable()`; generating keys at first boot before that can give devices identical or predictable keys, hence the same `device-id`, and lets anyone who can reproduce the RNG state impersonate the device or decrypt its traffic. The relay cannot detect this.

## 4. Pairing

1. The user gets a **pairing URL** from the relay (web UI on the hosted relay, `homereach-relay pair` CLI when self-hosted):
   `https://connect.D/pair/<token>`
   `token`: 128 bits random, base32, single use, expires after 15 min.
2. The user pastes it into the device dashboard ("Reach via Homereach: ____"). The device stores `connect.D` and keeps the token only until pairing succeeds.
3. The device connects (§5) and sends `pair: <token>` in its HELLO. The relay binds the identity SPKI hash to the token's owner and consumes the token.
4. Later connections omit `pair`; the relay recognises the SPKI hash.

Unpairing: the owner deletes the device on the relay. A live session SHOULD end within a minute with `GOAWAY unauthorized`, and so does any later connection; the device then stops reconnecting until it is paired again.

## 5. Device ↔ relay session

- TCP to `connect.D:443`, TLS 1.2+ (1.3 SHOULD), ALPN `homereach/1`, device presents its identity client cert.
- Device verifies the relay cert against the normal WebPKI roots (self-hosted MAY pin).
- Exactly one session per device. A new authenticated session replaces the old one (relay sends `GOAWAY replaced` to the old one).
- Both sides send HELLO as their first frame, then may send anything else.

### 5.1 Frame

12-byte header, big-endian, then `length` bytes of payload for types that carry one:

```
 0       1       2               4                               8                              12
+-------+-------+---------------+-------------------------------+-------------------------------+
|  ver  | type  |     flags     |           stream_id           |            length             |
+-------+-------+---------------+-------------------------------+-------------------------------+
```

`ver` = 1. Unknown `ver` or `type` → `GOAWAY protocol_error`.

| type | name | stream_id | `length` means | payload |
|---|---|---|---|---|
| 0 | DATA | ≠0 | payload size | stream bytes |
| 1 | WINDOW | ≠0 | credit increment | none |
| 2 | PING | 0 | opaque value | none |
| 3 | GOAWAY | 0 | error code | none |
| 4 | HELLO | 0 | payload size | JSON |
| 5 | OPEN | ≠0 | payload size | JSON |
| 6 | CTRL | 0 | payload size | JSON |

Flags: `ACK=0x1` (PING reply), `FIN=0x2` (half-close, on DATA, payload may be empty), `RST=0x4` (abort stream, on DATA with empty payload).

GOAWAY codes: `0 normal`, `1 protocol_error`, `2 unauthorized`, `3 replaced`, `4 internal`.

### 5.2 HELLO

```json
// device → relay
{"window": 8192, "max_streams": 4, "max_frame": 4096, "tls": "device", "pair": "OPTIONAL-TOKEN", "sw": "optional free text"}
// relay → device
{"window": 262144, "max_streams": 1024, "max_frame": 16384, "hostname": "<device-id>.D"}
```

- `window`: initial per-stream receive credit, in bytes, granted to the peer.
- `max_streams`: max concurrently open streams the sender accepts.
- `max_frame`: max DATA payload the sender accepts in one frame.
- `tls`: `"device"` (default, passthrough) or `"relay"` (see §7).

The relay replies `GOAWAY unauthorized` instead of HELLO if the SPKI is unknown and `pair` is missing or invalid.

### 5.3 Streams

- **Only the relay opens streams**, one per incoming browser TCP connection. Stream ids are relay-chosen, nonzero, never reused within a session.
- Open: `OPEN` with `{"remote": "203.0.113.5:51234"}` (browser address). DATA may follow immediately.
- The device MUST answer an OPEN beyond its `max_streams`, or one it cannot serve (e.g. no cert yet), with `RST`. The relay MUST NOT exceed the device's `max_streams` and SHOULD close excess browser connections rather than queue them for long.
- Close: each direction ends with `FIN`. The stream is gone when both FINs are seen, or after either side's `RST`.

### 5.4 Flow control

- Per-stream credit only. Each side starts with the peer's HELLO `window` for every stream.
- Sending DATA consumes credit equal to its payload. A sender MUST NOT exceed its credit or the peer's `max_frame`.
- The receiver returns credit with `WINDOW` once it has consumed data.
- Exceeding credit → `GOAWAY protocol_error`.

Consequence: the device's worst-case receive buffering is `max_streams × window`, known at HELLO time.

### 5.5 Liveness

- Either side sends `PING` after 30 s without receiving anything. The peer answers with `PING|ACK` and the same value.
- No frame received for 90 s → close the session.
- Device reconnects with exponential backoff from 1 s to 5 min, ±20 % jitter. Open streams die with the session.

## 6. Public certificate (CTRL)

CTRL payloads are JSON objects with `op` and an `id` chosen by the requester; replies echo `id`.

```json
// device → relay
{"op": "cert", "id": 1, "csr": "<base64 DER PKCS#10>"}
// relay → device
{"op": "cert", "id": 1, "chain": "<PEM, leaf first>"}
{"op": "error", "id": 1, "code": "bad_csr", "msg": "..."}
```

- The CSR MUST be for the serve key (ECDSA P-256) with exactly one SAN: `<device-id>.D`. The relay rejects anything else.
- The relay obtains the cert from an ACME CA with the **TLS-ALPN-01** challenge, answered by the relay itself: it already reads the ClientHello of every connection to `<device-id>.D`, so a connection offering ALPN `acme-tls/1` while an order is pending gets the relay's challenge certificate (§7). No DNS API, no port 80, and the serve key never leaves the device. This may take a minute; the reply is asynchronous.
- Error codes: `bad_csr`, `busy` (an order for this device is in flight), `rate_limited` (relays SHOULD cap issuance per device, e.g. one per 24 h, so one device cannot burn the domain's CA quota), `ca_error`, `unsupported` (relay does not issue certs; the device keeps a self-signed one).
- The device requests a cert after first HELLO if it has none, and renews when less than 1/3 of the lifetime remains.
- Unknown `op` → `{"op":"error","code":"unknown_op"}`, never GOAWAY.

## 7. Relay behaviour on :443

The relay reads the TLS ClientHello SNI without terminating:

| SNI | Action |
|---|---|
| `connect.D` | Terminate TLS: device control session (ALPN `homereach/1`) or pairing web UI |
| `<device-id>.D` with ALPN `acme-tls/1` | Terminate with the pending TLS-ALPN-01 challenge cert (§6), else close. Never forwarded |
| `<device-id>.D`, device online | OPEN a stream, pipe raw bytes both ways (including the ClientHello already read) |
| anything else / offline / none | Close the TCP connection |

Port 80 only redirects to https.

Names under `D`: a device ID is always exactly 26 characters of `[a-z2-7]`; no other label under `D` may have that shape. The relay MUST NOT request or accept a wildcard certificate for `*.D`: it would also be valid for `connect.D` and let its holder impersonate the control endpoint to devices.

**`tls: "relay"` mode** (self-hosted only): the relay terminates browser TLS with its own cert for `<device-id>.D` and streams carry plaintext HTTP. Hosted relays MUST refuse it (`GOAWAY unauthorized`). That is what keeps "we never see plaintext" true.

## 8. Device requirements

- TLS server on streams: ECDSA P-256 serve cert, session tickets/resumption enabled, ALPN `http/1.1`.
- The library MUST NOT expose the target unauthenticated by default. It ships an auth hook (HTTP basic auth at minimum) that integrators can replace or explicitly disable.
- Tunneled requests are distinguishable from LAN requests (they arrive on a stream with a `remote` address), so integrators can require auth only for tunneled traffic.
- Integrator surface: one setting ("Reach via Homereach: <pairing URL>") and an on/off switch.
- Every `<device-id>.D` is the same *site* to browsers until `D` is on the Public Suffix List, and on relays that never get listed. A page on another device can then set cookies for `.D`, and its requests to this device count as same-site, so `SameSite` cookies give no protection. Therefore:
  - Session cookies set by the library MUST use the `__Host-` prefix (`Secure`, `Path=/`, no `Domain`), which browsers do not let other subdomains set or overwrite. Integrator docs SHOULD say the same for their own cookies.
  - State-changing requests (anything but GET/HEAD/OPTIONS) MUST be rejected unless the `Origin` header is absent or equals `https://<device-id>.D` (or an alias of this device). This applies whatever the auth method: browsers attach cached basic-auth credentials to cross-site form posts just as they do cookies.

## 9. Not in v1

- QUIC / WebSocket transports (stream semantics above are transport-independent).
- HTTP/2 on the device.
- Custom user domains.
- Aliases (§11).
- Relay-side auth, allowlists beyond TCP-level rate limiting.

## 10. Open issues

- **Let's Encrypt rate limits**: certs per registered domain per week cap device count. Put `D` on the Public Suffix List early.
- **Abuse**: a phishing page on one device can get all of `D` flagged by browsers. PSL also helps; relay needs a per-device kill switch.
- **CT monitoring**: who watches the logs for rogue certs (relay-independent tool? device dashboard?).

## 11. Aliases (planned extension)

An alias is an optional, human-chosen name for a device on a hosted relay, e.g. `greenhouse.D`. It is added on top of `<device-id>.D`, which never goes away.

- **Format**: 3–25 characters of `[a-z0-9-]`, not starting or ending with `-`. The length keeps aliases disjoint from device IDs (§7).
- **Reserved**: `connect`, `www`, `api`, `admin`, `mail`, `status`, `relay`, and any name the operator lists.
- **Routing**: the relay maps alias → device ID before the SNI lookup in §7. One device MAY have several aliases; an alias points to exactly one device.
- **Certificates**: each alias needs its own certificate, requested by the device like its ID name (§6), so TLS still terminates on the device.
- **No reuse**: a released alias is never assigned to another device (or only after a long operator-defined hold). Otherwise the new holder receives old bookmarks and possibly typed credentials.
- **Trust**: the ID name is bound to the device key (§1); an alias is only relay state. Clients that need key binding use the ID name.
- **Privacy**: every certificate is public in CT logs, so an alias publishes its name. Random IDs stay the default; UIs MUST say this before an alias is created.
- **Abuse**: operators need a blocklist of deceptive names (brands, "login", "secure"…) and a takedown process. Do not offer aliases on a relay domain that is not on the PSL.
- **Delivery to the device**: TBD (a HELLO field, or a CTRL op pushed when aliases change).
