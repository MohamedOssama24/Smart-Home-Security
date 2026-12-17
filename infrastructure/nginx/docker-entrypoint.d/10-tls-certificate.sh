#!/bin/sh
# Ensures a TLS certificate exists at /etc/nginx/tls/{fullchain,privkey}.pem (ADR-088).
# Production: mount real certificates (e.g. Let's Encrypt) and leave SHSC_TLS_SELF_SIGNED=false.
# Development/self-hosted: SHSC_TLS_SELF_SIGNED=true issues the server certificate from a local
# CA kept in the tls-certs volume; 20-tls-renewal.sh renews it while nginx runs.
set -eu

status=0
/usr/local/bin/shsc-tls ensure || status=$?
case "$status" in
    0 | 10) exit 0 ;;
    *) exit "$status" ;;
esac
