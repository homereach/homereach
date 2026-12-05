# Device platforms

Where the device side of Homereach runs, in priority order. Ranked by reach for the effort.

## Architecture: one contract, several libraries

The contract is [SPEC.md](../SPEC.md) plus the [conformance suite](conformance.md), not shared code. The
protocol core (multiplexing, HELLO, pairing, the CTRL certificate request) is small, about 20 KB, so
it is implemented natively where integrators live, and each implementation must pass the suite:

- **Go** (`device`): desktops, hubs and the reference behaviour.
- **Rust** (`homereach/homereach-embedded`, started first): `no_std` with Embassy on ESP32, mbedtls-rs,
  validated against the live relay and the suite. Also `std` for Linux products.
- **C** (later): for the C/C++ platforms below, built on each platform's own mbedTLS rather than a second
  copy (about 300 KB of flash). It does no I/O itself, and each platform supplies a small adapter:

| Adapter piece | Example on ESP-IDF |
|---|---|
| TCP sockets | lwIP sockets |
| TLS client (relay session) and server (browser streams) | mbedTLS |
| Key and state storage | NVS, encrypted flash recommended (SPEC §3) |
| RNG with real entropy | hardware RNG with Wi-Fi up or `bootloader_random_enable()` (SPEC §3) |
| Timers | esp_timer / FreeRTOS |

After ESP32, each new C platform is an adapter of a few hundred lines instead of a port.

What one implementation learns goes into the spec or a conformance case, not only into its own code: the
three bugs found in the Rust spike are now suite cases every library must pass.

## Priorities

| # | Platform | Why | Effort |
|---|---|---|---|
| 1 | **ESP32 family (ESP-IDF)** + an **Arduino-ESP32 wrapper** | Largest maker and hobbyist base. S3 with PSRAM for richer UIs; C3/C6 as cheap RISC-V parts (C6: Wi-Fi 6, Thread). The Arduino wrapper reaches the hobbyist long tail almost for free. | Large: builds the C library |
| 1b | **ESPHome external component** (wraps the ESP-IDF library) | How the Home Assistant crowd builds ESP32 devices. Gives remote access to the device's own `web_server` UI with no Home Assistant and no port forwarding. ESP32 only (ESP8266 lacks the RAM for a TLS server per stream); ESPHome configs often run BLE and displays too, so expect `max_streams` 1–2 on plain ESP32, more on S3 with PSRAM. Does not carry ESPHome's native API (port 6053); Home Assistant users reach that through the add-on (1c). Ship as an external component first; upstreaming into ESPHome core comes later, once there's usage, arguing open protocol and self-hostable relay. | Small: YAML schema + thin C++ wrapper |
| 1c | **Home Assistant add-on** (the Go `homereach` binary) | 2.28M+ active households, the right audience for a local-first home. Remote access to Home Assistant itself, and to the ESPHome devices through it, without port forwarding; competes head-on with Nabu Casa's remote access, with an open protocol and a self-hostable relay. The device sets `X-Forwarded-For`, so Home Assistant needs `use_x_forwarded_for` with the add-on in `trusted_proxies` (it answers 400 otherwise). Run with `-no-auth` and rely on Home Assistant's own login: its mobile app cannot pass basic auth. | Small: the code exists, plus the add-on packaging |
| 2 | **Linux devices** via the Go `homereach` binary | Raspberry Pi, NAS, OpenWrt routers, industrial gateways. Work is cross-compiling (arm, arm64, mips) and packaging: Docker image, `.deb`, and OpenWrt package. The Home Assistant add-on is 1c. | Small: the code exists |
| 3 | **Raspberry Pi Pico W / Pico 2 W** (pico-sdk) | Big hobbyist presence; lwIP and mbedTLS ship with the SDK; Pico 2 W's 520 KB RAM is comfortable. | Adapter on the C core |
| 4 | **Zephyr RTOS** | One adapter covers Nordic (nRF7002 Wi-Fi), NXP, ST and more. Where professional makers building commercial products are: the paying segment. | Adapter on the C core |
| 5 | **Rust crate** | Already started (see above): Embassy on ESP32 now; `std` for Linux products embedding it in their own software. | Medium: finish §8, publish |

Plan for 1 (then 1b) and 1c in parallel: the ESP32 library is the product; the Home Assistant add-on is cheap
and puts Homereach in front of the right audience while the ESP32 library matures. The rest of 2 follows.

## Later, on demand

- **STM32 + Ethernet** (lwIP + mbedTLS): industrial and building automation.
- **Nordic nRF91 (cellular)**: outbound tunnels suit carrier NAT well, but data cost and battery life clash
  with an always-open session and 30 s PINGs; needs a sleep-friendly mode first.
- **Cheap Wi-Fi SoCs** (Beken BK72xx, Realtek RTL87xx via LibreTiny): Tuya-class plugs, mostly for
  hobbyists who re-flash them.
- **MicroPython**: a C module on the core, for the ESP32 and Pico crowd.

## Sizing reminder

Each browser stream is a full TLS server session on the device (SPEC §8): about 25–30 KB with mbedTLS,
plus about 27 KB for the relay session (an 8 KB input buffer, SPEC §5.1). A plain ESP32 fits 2–3 streams, with PSRAM 8–16. Devices declare
`max_streams` from that budget; the relay queues the rest. These are estimates until the ESP32 library
measures them.

Also cap `max_streams` at what the HTTP server can serve at once (SPEC §8):

| Server | Concurrency | `max_streams` | Keep-alive idle |
|---|---|---|---|
| Arduino `WebServer` | one client at a time | 1 | close after each response (or ~1 s) |
| ESP-IDF `esp_http_server` | one task, several sockets, requests serialized | 2–3 (TLS budget) | ~5 s |
| `ESPAsyncWebServer` | many connections | TLS budget | fine |

The device library owns these timers (handshake ~10 s, keep-alive idle) with its own timers, so they work
whatever the HTTP server supports. Single-slot devices should bundle pages into few requests: one gzipped
HTML with inlined CSS/JS, or static assets from a CDN.
