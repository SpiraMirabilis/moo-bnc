#!/bin/sh
# Install the latest mbnc release on Linux or macOS:
#   curl -fsSL https://github.com/__GITHUB_REPO__/releases/latest/download/install.sh | sh
#
# Installs `mbnc` and `mbnc-cli` into ~/.local/bin (or /usr/local/bin when
# run as root). Set MBNC_INSTALL_DIR to choose another directory, and
# MBNC_VERSION (e.g. v0.2.0) to pick a release, or MBNC_BASE_URL to
# download from a mirror.
set -eu

REPO="${MBNC_REPO:-__GITHUB_REPO__}"
VERSION="${MBNC_VERSION:-latest}"

say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

case "$(uname -s)" in
    Linux) os=unknown-linux-musl ;;
    Darwin) os=apple-darwin ;;
    *) die "unsupported OS $(uname -s); on Windows use install.ps1" ;;
esac
case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) die "unsupported CPU $(uname -m)" ;;
esac
target="$arch-$os"

if [ -n "${MBNC_BASE_URL:-}" ]; then
    base="$MBNC_BASE_URL"
elif [ "$VERSION" = latest ]; then
    base="https://github.com/$REPO/releases/latest/download"
else
    base="https://github.com/$REPO/releases/download/$VERSION"
fi

if [ -n "${MBNC_INSTALL_DIR:-}" ]; then
    dir="$MBNC_INSTALL_DIR"
elif [ "$(id -u)" = 0 ]; then
    dir=/usr/local/bin
else
    dir="$HOME/.local/bin"
fi

if command -v curl >/dev/null 2>&1; then
    fetch() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
    fetch() { wget -qO "$2" "$1"; }
else
    die "needs curl or wget"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
archive="mbnc-$target.tar.gz"
say "Downloading $archive ..."
fetch "$base/$archive" "$tmp/$archive" || die "download failed: $base/$archive"
fetch "$base/$archive.sha256" "$tmp/$archive.sha256" || die "download failed: $base/$archive.sha256"

want="$(cut -d' ' -f1 <"$tmp/$archive.sha256")"
if command -v sha256sum >/dev/null 2>&1; then
    got="$(sha256sum "$tmp/$archive" | cut -d' ' -f1)"
else
    got="$(shasum -a 256 "$tmp/$archive" | cut -d' ' -f1)"
fi
[ "$want" = "$got" ] || die "checksum mismatch for $archive"

tar -xzf "$tmp/$archive" -C "$tmp"
mkdir -p "$dir"
for bin in mbnc mbnc-cli; do
    install -m 0755 "$tmp/mbnc-$target/$bin" "$dir/$bin" 2>/dev/null ||
        { cp "$tmp/mbnc-$target/$bin" "$dir/$bin" && chmod 0755 "$dir/$bin"; }
done
say "Installed mbnc $("$dir/mbnc" --version | cut -d' ' -f2) to $dir."

case ":$PATH:" in
    *":$dir:"*) ;;
    *) say "Note: $dir is not on your PATH. Add it, e.g.:  export PATH=\"$dir:\$PATH\"" ;;
esac

say ""
say "Next:"
say "  mbnc setup             # a few questions; it can also start mbnc at boot"
say "  mbnc info              # how to connect your MUD client"
