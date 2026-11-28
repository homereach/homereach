#!/bin/sh
# Build the relay for linux/amd64, install it and its unit on the Droplet, restart.
# Usage: deploy/deploy.sh root@<reserved-ip>
set -eu
host=${1:?usage: deploy/deploy.sh user@host}
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

(cd "$here/../go" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o "$out/homereach-relay" ./cmd/homereach-relay)
scp "$out/homereach-relay" "$here/homereach-relay.service" "$host:/tmp/"
ssh "$host" 'set -e
install -m 755 /tmp/homereach-relay /usr/local/bin/homereach-relay
install -m 644 /tmp/homereach-relay.service /etc/systemd/system/homereach-relay.service
rm /tmp/homereach-relay /tmp/homereach-relay.service
id homereach >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin homereach
systemctl daemon-reload
systemctl enable homereach-relay
systemctl restart homereach-relay
systemctl --no-pager status homereach-relay | head -5'
