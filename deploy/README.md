# Deploying the hosted relay

Target: one DigitalOcean Droplet (Debian/Ubuntu, amd64) serving `d.homereach.app`.

## Once, in the DigitalOcean console

1. Droplet in FRA1 or AMS3, smallest size. Attach a **reserved IP** before publishing DNS:
   device hostnames depend on it never changing.
2. Cloud Firewall: inbound TCP 443 from anywhere, TCP 22 from your IP only. Nothing else (no port 80).
3. DNS, both pointing at the reserved IP:
   `connect.d.homereach.app  A` and `*.d.homereach.app  A`.

## Certificate

Nothing to do. The relay gets the `connect.d.homereach.app` certificate from Let's Encrypt itself
(TLS-ALPN-01 on port 443), caches it in `/var/lib/homereach/acme` and renews it without a restart.
DNS must point at the reserved IP **before** the first start: failed validations count against
Let's Encrypt's rate limits. `journalctl -u homereach-relay` shows `acme: certificate ready` when done.

## Every release, from your machine

```sh
deploy/deploy.sh root@<reserved-ip>
```

## Operating

```sh
# pairing link for a new device
sudo -u homereach homereach-relay pair -domain d.homereach.app -data /var/lib/homereach

# remove a device (ID or full hostname); its live session ends within a minute
sudo -u homereach homereach-relay unpair -data /var/lib/homereach <device-id>

journalctl -u homereach-relay -f
```

Back up `/var/lib/homereach`: it holds the paired-device list, pending tokens and the ACME account and certificate
(Droplet backups are enough). Losing it means every device must pair again.

A restart (deploy) drops all device sessions; devices reconnect within a few seconds.
