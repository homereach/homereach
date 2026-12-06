# Security

## Reporting a vulnerability

Report privately, never in a public issue:

- GitHub: **Security → Report a vulnerability** on this repository, or
- email **security@homereach.dev**.

Include what is affected (spec, relay, device, mux), steps to reproduce and the impact. You get an
answer within a few days. Please give us time to ship a fix before disclosing; we credit reporters
unless asked not to.

## Scope

In scope: the protocol ([`SPEC.md`](SPEC.md)) and the code in this repository, notably anything that
lets a relay read or alter traffic, lets someone impersonate or take over a device, or bypasses
pairing, auth or the relay's limits.

Known limitations listed in [SPEC §10](SPEC.md#10-open-issues) are not new reports, but better
mitigations are welcome.

## Supported versions

Early development: only the latest `main` gets fixes.
