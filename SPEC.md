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

The relay SHOULD also revoke the device's public certificate (§6) through the ACME account that ordered it, with reason `cessationOfOperation`, best effort. Otherwise a sold or compromised device keeps a certificate for `<device-id>.D` until it expires, usable by anyone who can redirect browsers away from the relay. Relays therefore keep the last certificate issued to each device. Revocation reaches clients that check CRLs and Certificate Transparency monitors, not every browser.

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

Every frame payload (DATA, OPEN, CTRL) MUST fit the receiver's `max_frame`. A sender writes each frame with its own TLS write and never coalesces frames into one record, so no TLS record on the session carries more than `12 + max_frame` bytes of plaintext. Receivers MAY size their TLS input buffer to that instead of 16 KB.

Flags: `ACK=0x1` (PING reply), `FIN=0x2` (half-close, on DATA, payload may be empty), `RST=0x4` (abort stream, on DATA with empty payload).

GOAWAY codes: `0 normal`, `1 protocol_error`, `2 unauthorized`, `3 replaced`, `4 internal`.

### 5.2 HELLO

```json
// device → relay
{"window": 8192, "max_streams": 4, "max_frame": 8192, "tls": "device", "pair": "OPTIONAL-TOKEN", "sw": "optional free text"}
// relay → device
{"window": 262144, "max_streams": 1024, "max_frame": 16384, "hostname": "<device-id>.D"}
```

- `window`: initial per-stream receive credit, in bytes, granted to the peer.
- `max_streams`: max concurrently open streams the sender accepts.
- `max_frame`: max payload of any frame the sender accepts. MUST be at least 8192: a CTRL reply carries a certificate chain (Let's Encrypt's default chain with cross-signs is about 5 KB of PEM). A HELLO with less is a protocol error.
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

- The CSR MUST be for the serve key (ECDSA P-256) with exactly one SAN: `<device-id>.D`, or the device's verified custom domain (§11). The relay rejects anything else.
- The relay obtains the cert from an ACME CA with the **TLS-ALPN-01** challenge, answered by the relay itself: it already reads the ClientHello of every connection to `<device-id>.D`, so a connection offering ALPN `acme-tls/1` while an order is pending gets the relay's challenge certificate (§7). No DNS API, no port 80, and the serve key never leaves the device. This may take a minute; the reply is asynchronous.
- If the reply would exceed the device's `max_frame`, the relay sends `ca_error` instead.
- Error codes: `bad_csr`, `busy` (an order for this device is in flight), `rate_limited` (relays SHOULD cap issuance per device, e.g. one per 48 h: Let's Encrypt allows 5 certificates per exact set of names per 7 days, and a device's renewals are exactly that set), `ca_error`, `unsupported` (relay does not issue certs; the device keeps a self-signed one).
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

Relays SHOULD bound what one client or device can cost, using only what they can see: new connections per source IP, open browser connections per source IP, new browser connections per device (small devices have few streams), total open connections, and an idle timeout on browser streams (no bytes either way; the reference relay uses 2 min). Over-limit connections are closed before any TLS work.

When a device already has `max_streams` streams open, the relay SHOULD hold further browser connections and OPEN them as streams free up (the reference relay waits up to 10 s), rather than refuse them. A queued connection costs the relay almost nothing, and the device never sees more concurrent TLS sessions than it declared; on the LAN it would have to refuse them. Since TLS is end to end, this bounds concurrency, not the number of requests. A freed slot SHOULD go to the waiting connection whose source IP holds the fewest slots, so a lone client can use every slot while a newcomer is served next. This is fairness for ordinary contention, not a security boundary: a client that keeps all its streams busy still blocks others until they end.

Names under `D`: a device ID is always exactly 26 characters of `[a-z2-7]`; no other label under `D` may have that shape. The relay MUST NOT request or accept a wildcard certificate for `*.D`: it would also be valid for `connect.D` and let its holder impersonate the control endpoint to devices.

**`tls: "relay"` mode** (self-hosted only): the relay terminates browser TLS with its own cert for `<device-id>.D` and streams carry plaintext HTTP. Hosted relays MUST refuse it (`GOAWAY unauthorized`). That is what keeps "we never see plaintext" true.

## 8. Device requirements

- TLS server on streams: ECDSA P-256 serve cert, session tickets/resumption enabled, ALPN `http/1.1`.
- The library MUST NOT expose the target unauthenticated by default. It ships an auth hook (HTTP basic auth at minimum) that integrators can replace or explicitly disable.
- Tunneled requests are distinguishable from LAN requests (they arrive on a stream with a `remote` address), so integrators can require auth only for tunneled traffic.
- Small devices: each browser stream is a full TLS server session on the device. With mbedTLS that is about 25–30 KB (a 16 KB input buffer, because browsers do not negotiate smaller records, plus output buffer and context), on top of about 27 KB for the relay session (its input buffer can be 8 KB, §5.1). A plain ESP32 with Wi-Fi up fits 2–3 streams; with PSRAM, 8–16. Declare `max_streams` from that budget and the relay queues the rest. Devices SHOULD time out TLS handshakes after about 10 s and close idle keep-alive connections after 5–10 s, so slots free up quickly; ESP-IDF's dynamic mbedTLS buffers reduce idle memory.
- `max_streams` MUST NOT exceed what the device's HTTP server can serve at once, whichever is lower of that and the TLS budget: a server handling one client at a time (e.g. Arduino `WebServer`) declares 1, and the relay queues every other browser connection. With few slots, an idle keep-alive blocks other visitors: devices declaring 1 or 2 streams SHOULD close the connection after each response or after about 1 s idle (session tickets keep the extra handshakes cheap), and SHOULD serve pages in few requests (one gzipped HTML with inlined CSS/JS, or static assets from a CDN), since requests are served one after another.
- Where HTTP-level behaviour lives: the relay sees no plaintext, so it can only shape connections (queueing, fairness, rate limits, idle cutoffs, §7); it cannot cache, compress, rewrite headers or answer on the device's behalf. Everything HTTP-aware belongs in the device library, which terminates TLS and sees plaintext before the app's HTTP server: keep-alive policy (enforced even if the server ignores it), auth, `Origin` checks, security headers, serving static assets from flash, and serialising requests to a single-worker server.
- Integrator surface: one setting ("Reach via Homereach: <pairing URL>") and an on/off switch.
- Every `<device-id>.D` is the same *site* to browsers until `D` is on the Public Suffix List, and on relays that never get listed. A page on another device can then set cookies for `.D`, and its requests to this device count as same-site, so `SameSite` cookies give no protection. Therefore:
  - Session cookies set by the library MUST use the `__Host-` prefix (`Secure`, `Path=/`, no `Domain`), which browsers do not let other subdomains set or overwrite. Integrator docs SHOULD say the same for their own cookies.
  - State-changing requests (anything but GET/HEAD/OPTIONS) MUST be rejected unless the `Origin` header is absent or equals `https://<device-id>.D` or `https://` + the device's custom domain (§11). This applies whatever the auth method: browsers attach cached basic-auth credentials to cross-site form posts just as they do cookies.

## 9. Not in v1

- QUIC / WebSocket transports (stream semantics above are transport-independent).
- HTTP/2 on the device (planned for v2). It is the only way to cut the per-connection cost: one TLS session per visitor instead of one per browser connection (about 25–30 KB each, §8), requests multiplexed inside it. The library can bridge h2 to sequential HTTP/1.1 requests to a single-worker server, so the app server stays unchanged. nghttp2 with reduced HPACK tables costs roughly 15–25 KB, less than one extra TLS session.
- Custom domains (§11).
- Relay-side auth, allowlists beyond TCP-level rate limiting.

## 10. Open issues

- **Let's Encrypt rate limits**: certs per registered domain per week cap device count. Put `D` on the Public Suffix List early.
- **Abuse**: a phishing page on one device can get all of `D` flagged by browsers. PSL also helps; relay needs a per-device kill switch.
- **CT monitoring**: who watches the logs for rogue certs (relay-independent tool? device dashboard?).
- **Tunnels are enumerable**: every device name is in the CT logs, so anyone can list every tunnel ever paired on `D`, when, which still renew (alive) and which were revoked (unpaired). Probing the relay adds only "online or not": it closes connections for unknown, offline and refused devices on the same path, with the same timing, and only an online device completes a handshake. Unavoidable while each device has its own public certificate (a wildcard would put the key on the relay). A device URL is never a secret: auth stays on by default (§8). Relays SHOULD NOT reveal more, e.g. by answering differently for unknown and offline devices.
- **Quota exhaustion**: the relay cannot see the device's auth, so rejected requests cost the device's traffic like accepted ones. A relay that cuts devices off at a quota lets anyone who knows the URL take a device down; prefer per-source-address shares or throttling over a hard cut-off.

## 11. Custom domains (planned extension)

A custom domain is a name the device owner controls, e.g. `cam.alice.com`, added on top of `<device-id>.D`, which never goes away. A device has at most one custom domain, and a custom domain points to exactly one device.

There are no human-chosen names under `D`: they would need a naming policy (squatting, reserved and deceptive names, never reusing released names), would put readable names of users' devices in CT logs under `D`, and would share cookies and reputation with every other device until `D` is on the PSL. Friendly names ("Greenhouse") belong in the relay operator's dashboard as account data linking to the ID name, not in DNS.

- **Setup**: the owner creates `cam.alice.com CNAME <device-id>.D` and registers the name with the relay for that device. Apex names, which cannot be CNAMEs, use an A/AAAA record to the relay plus `_homereach.alice.com TXT "<device-id>"`.
- **Proof of control**: the DNS record itself. Before routing or requesting a cert, the relay MUST resolve the name and check that it points at this device (CNAME target `<device-id>.D`, or the TXT value). Only someone who controls the zone can create it.
- **Re-checks**: at every cert request and periodically (e.g. every 6 h). If the record no longer points at the device, the relay stops routing the name and refuses certs for it.
- **Routing**: SNI `cam.alice.com` → device ID via the relay's table, then passthrough as in §7. TLS still terminates on the device.
- **Certificates**: two, never one with both names. The device keeps its `<device-id>.D` certificate (§6) and requests a second one with a separate `cert` request whose CSR has exactly one SAN, the custom domain, for the same serve key. Under §6 the relay accepts that SAN only for the custom domain it has verified for this device. It answers TLS-ALPN-01 for it (§6), since the name resolves to the relay. A CA counts a certificate against every registered domain it names, so a combined certificate would spend `D`'s budget on every custom-domain issuance; the separate one counts only against the owner's domain. The device serves the certificate that matches the browser's SNI, and the `<device-id>.D` one for anything else. Each certificate renews on its own (§6).
- **Why it is safe**: cookies, same-site rules (§8) and reputation are scoped to the owner's domain. A dangling CNAME cannot be taken over, because `<device-id>` is derived from the device key and nobody else can obtain it.
- **Delivery to the device**: TBD (a HELLO field, or a CTRL op pushed when the custom domain changes). A list field, like the `alias` list in Nabu Casa's SniTun session token, keeps room for more names per device later. The device then requests the custom domain's certificate; that request MUST NOT count against the relay's per-device issuance cap, which protects `D`'s budget only. When the custom domain is removed or changed, the device drops its certificate, and the relay revokes it as on unpair (§4).
- **Privacy**: the custom domain appears in CT logs like any certificate name; that is the owner's choice for their own domain.
