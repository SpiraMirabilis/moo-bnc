#!/bin/sh
# On first start, create /data/mbnc.toml from environment variables:
#   MBNC_PASSWORD  the bouncer password (required on first start only)
#   MBNC_ACCESS    internet (default: TLS with a self-signed certificate)
#                  or local (no TLS; only for ports published on 127.0.0.1
#                  or reached over a VPN)
#   MBNC_LETSENCRYPT_DOMAIN  get a Let's Encrypt certificate for this domain
#                  instead (publish port 80 for the challenge), with
#   MBNC_ACCEPT_TERMS=yes    agreeing to https://letsencrypt.org/repository/
#   MBNC_LETSENCRYPT_EMAIL   optional contact address
set -e
CONFIG="${MBNC_CONFIG:-/data/mbnc.toml}"
if [ "$1" = "run" ] && [ ! -f "$CONFIG" ]; then
    if [ -z "$MBNC_PASSWORD" ]; then
        echo "First start: set MBNC_PASSWORD to choose the bouncer password." >&2
        exit 1
    fi
    case "${MBNC_ACCESS:-internet}" in
        # In a container 127.0.0.1 can't be reached from outside, so "local"
        # means no TLS on all interfaces; Docker's port publishing decides who
        # can connect.
        local) tls="--no-tls" ;;
        *) tls="" ;;
    esac
    if [ -n "$MBNC_LETSENCRYPT_DOMAIN" ]; then
        case "$MBNC_ACCEPT_TERMS" in
            yes|true|1) ;;
            *) echo "Let's Encrypt: read https://letsencrypt.org/repository/ and set MBNC_ACCEPT_TERMS=yes." >&2
               exit 1 ;;
        esac
        tls="--letsencrypt $MBNC_LETSENCRYPT_DOMAIN --accept-terms"
        if [ -n "$MBNC_LETSENCRYPT_EMAIL" ]; then
            tls="$tls --email $MBNC_LETSENCRYPT_EMAIL"
        fi
    fi
    mbnc -c "$CONFIG" init --yes --access internet $tls --data-dir "$(dirname "$CONFIG")/state" \
        --listen 0.0.0.0:7777 --telnet-listen 0.0.0.0:7778
    echo "Created $CONFIG. You can now remove MBNC_PASSWORD from the environment." >&2
fi
exec mbnc -c "$CONFIG" "$@"
