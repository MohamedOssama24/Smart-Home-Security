#!/bin/sh
# Renews the server certificate of the local CA while nginx runs (ADR-088), only with
# SHSC_TLS_SELF_SIGNED=true. On renewal nginx is reloaded gracefully: open connections
# finish with the previous certificate, new ones get the new one; the CA never changes.
# If this loop stops, the check at every container start still renews, and the healthcheck
# turns unhealthy before the certificate expires.
set -eu

[ "${SHSC_TLS_SELF_SIGNED:-false}" = "true" ] || exit 0

INTERVAL="${SHSC_TLS_CHECK_INTERVAL:-43200}"
case "$INTERVAL" in
    '' | *[!0-9]*) echo "shsc-tls: ERROR SHSC_TLS_CHECK_INTERVAL must be a number of seconds" >&2; exit 1 ;;
esac
[ "$INTERVAL" -ge 60 ] || { echo "shsc-tls: ERROR SHSC_TLS_CHECK_INTERVAL must be at least 60" >&2; exit 1; }

(
    # a failed check must not end the loop: it is retried at the next interval
    set +e
    while :; do
        sleep "$INTERVAL" || sleep 60
        /usr/local/bin/shsc-tls ensure
        status=$?
        case "$status" in
            0) ;;
            10)
                if nginx -s reload; then
                    echo "shsc-tls: nginx reloaded with the renewed certificate"
                else
                    echo "shsc-tls: ERROR nginx reload failed; the renewed certificate is used from the next start" >&2
                fi
                ;;
            *) echo "shsc-tls: ERROR certificate check failed (exit $status); retrying in ${INTERVAL}s" >&2 ;;
        esac
    done
) </dev/null &

echo "shsc-tls: certificate renewal check every ${INTERVAL}s"
