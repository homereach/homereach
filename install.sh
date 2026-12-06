#!/bin/sh
# Installs the homereach command from GitHub Releases, after checking its SHA-256.
#
#   curl -fsSL https://github.com/homereach/homereach/releases/latest/download/install.sh | sh
#   wget -qO- https://github.com/homereach/homereach/releases/latest/download/install.sh | sh
#
# HOMEREACH_VERSION=v0.1.1 pins a release; HOMEREACH_DIR sets where the binary goes
# (default: /usr/local/bin as root, ~/.local/bin otherwise). POSIX sh, so it also runs on
# BusyBox (OpenWrt, Alpine).
set -eu

repo=https://github.com/homereach/homereach
dir=${HOMEREACH_DIR:-}
if [ -z "$dir" ]; then
	if [ "$(id -u)" = 0 ]; then dir=/usr/local/bin; else dir=$HOME/.local/bin; fi
fi

die() { echo "homereach install: $*" >&2; exit 1; }

if command -v curl >/dev/null 2>&1; then
	get() { curl -fsSL -o "$2" "$1"; }
	latest() { curl -fsSLI -o /dev/null -w '%{url_effective}' "$repo/releases/latest"; }
elif command -v wget >/dev/null 2>&1; then
	get() { wget -qO "$2" "$1"; }
	# BusyBox wget can't print the final URL: read the tag from the redirect header.
	latest() { wget -S --spider "$repo/releases/latest" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r'; }
else
	die "needs curl or wget"
fi

if command -v sha256sum >/dev/null 2>&1; then
	sha() { sha256sum "$1" | cut -d ' ' -f 1; }
elif command -v shasum >/dev/null 2>&1; then
	sha() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
elif command -v sha256 >/dev/null 2>&1; then
	sha() { sha256 -q "$1"; } # BSD
else
	die "needs sha256sum, shasum or sha256 to check the download"
fi

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case $os in
linux | darwin | freebsd | openbsd | netbsd) ;;
*) die "no build for $os; on Windows, download the zip from $repo/releases" ;;
esac

case $(uname -m) in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
armv6* | armv7* | armv8l) arch=armv6 ;;
mips)
	# Same uname for both endiannesses: only little-endian is built.
	[ "$(printf '\1\0' | od -An -tu2 | tr -d ' ')" = 1 ] || die "big-endian MIPS has no build"
	arch=mipsle ;;
*) die "no build for $(uname -m)" ;;
esac

version=${HOMEREACH_VERSION:-}
if [ -z "$version" ]; then
	version=$(latest) || die "cannot reach $repo"
	version=${version##*/}
fi
case $version in v*) ;; *) die "cannot find the latest release (got '$version')" ;; esac

name=homereach_${version#v}_${os}_${arch}.tar.gz
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "Downloading homereach $version for $os/$arch"
get "$repo/releases/download/$version/$name" "$tmp/$name" || die "download failed: $name"
get "$repo/releases/download/$version/checksums.txt" "$tmp/checksums.txt" || die "download failed: checksums.txt"

want=$(awk -v n="$name" '$2 == n { print $1 }' "$tmp/checksums.txt")
[ -n "$want" ] || die "$name is not in checksums.txt"
[ "$(sha "$tmp/$name")" = "$want" ] || die "checksum mismatch for $name"

tar -xzf "$tmp/$name" -C "$tmp" homereach
mkdir -p "$dir"
# Write next to the target, then rename: replacing a running binary in place can fail ("text file busy").
cp "$tmp/homereach" "$dir/.homereach.new"
chmod 755 "$dir/.homereach.new"
mv -f "$dir/.homereach.new" "$dir/homereach"

echo "Installed $dir/homereach ($version)"
case ":$PATH:" in
*":$dir:"*) ;;
*) echo "Add $dir to your PATH, e.g.: export PATH=\"$dir:\$PATH\"" ;;
esac
echo "Next: homereach <port>, e.g. homereach 8080"
