#!/bin/sh
# shsc-tls: development/self-hosted TLS with a local CA (ADR-088).
#
#   shsc-tls ensure    create or renew what is needed; exit 0 = unchanged, 10 = certificate
#                      created or renewed (nginx must reload), 1 = error
#   shsc-tls ca        print the CA certificate (PEM) to add to the agents
#
# With SHSC_TLS_SELF_SIGNED=true:
#   - a local CA is created once in $SHSC_TLS_DIR/ca (ca.pem, ca.key) and is never replaced
#     automatically: agents trust it with `shsc-agent trust add-ca`;
#   - the server certificate (fullchain.pem = server + CA, privkey.pem) is issued by that CA
#     and renewed when it expires within SHSC_TLS_RENEW_DAYS or when its names change;
#   - a self-signed certificate from before ADR-088 (not issued by the CA) is kept until one
#     day before it expires, so the agents can add the CA first;
#   - one run at a time (lock), and an interrupted replacement is completed or redone by the
#     next run: nginx never gets a key that does not match its certificate.
# Otherwise (production) the mounted certificate is only checked, never changed.
set -eu

DIR="${SHSC_TLS_DIR:-/etc/nginx/tls}"
CA_DIR="$DIR/ca"
CERT="$DIR/fullchain.pem"
KEY="$DIR/privkey.pem"
CA_CERT="$CA_DIR/ca.pem"
CA_KEY="$CA_DIR/ca.key"
SANS_FILE="$CA_DIR/server.sans"
# new certificate and key waiting to be installed together (see complete_pending)
PENDING="$DIR/.pending"
LOCK="$DIR/.shsc-tls.lock"
HOST="${SHSC_PUBLIC_HOST:-localhost}"
EXTRA="${SHSC_TLS_EXTRA_SANS:-}"
CA_DAYS="${SHSC_TLS_CA_DAYS:-1825}"
LEAF_DAYS="${SHSC_TLS_LEAF_DAYS:-90}"
RENEW_DAYS="${SHSC_TLS_RENEW_DAYS:-30}"
# seconds to wait for another run, and age after which a lock is left by a dead run
LOCK_WAIT="${SHSC_TLS_LOCK_WAIT:-60}"
LOCK_STALE=600
LOCKED=0

log() { echo "shsc-tls: $*"; }
die() { echo "shsc-tls: ERROR $*" >&2; exit 1; }

is_number() { case "$1" in '' | *[!0-9]*) return 1 ;; *) return 0 ;; esac; }

# expires_within FILE SECONDS: true when the first certificate of FILE expires within SECONDS
expires_within() { ! openssl x509 -checkend "$2" -noout -in "$1" >/dev/null 2>&1; }

fingerprint() { openssl x509 -noout -fingerprint -sha256 -in "$1" | sed 's/^.*=//'; }

not_after() { openssl x509 -noout -enddate -in "$1" | sed 's/^notAfter=//'; }

# pair_matches CERT KEY: true when the first certificate of CERT has the public key of KEY
pair_matches() {
    cert_pub=$(openssl x509 -noout -pubkey -in "$1" 2>/dev/null </dev/null) || return 1
    key_pub=$(openssl pkey -pubout -passin pass: -in "$2" 2>/dev/null </dev/null) || return 1
    [ -n "$cert_pub" ] && [ "$cert_pub" = "$key_pub" ]
}

release_lock() {
    if [ "$LOCKED" = 1 ]; then
        rmdir "$LOCK" 2>/dev/null || true
        LOCKED=0
    fi
}

# acquire_lock: one run at a time (mkdir is atomic); a lock older than LOCK_STALE seconds
# was left by a run that died and is removed
acquire_lock() {
    waited=0
    while ! mkdir "$LOCK" 2>/dev/null; do
        since=$(date -r "$LOCK" +%s 2>/dev/null || true)
        if [ -n "$since" ] && [ $(($(date +%s) - since)) -gt "$LOCK_STALE" ]; then
            log "removing a stale lock left by an interrupted run"
            rmdir "$LOCK" 2>/dev/null || [ ! -d "$LOCK" ] || die "cannot remove the stale lock $LOCK"
            continue
        fi
        [ "$waited" -lt "$LOCK_WAIT" ] || die "another shsc-tls run holds $LOCK (waited ${LOCK_WAIT}s)"
        sleep 1
        waited=$((waited + 1))
    done
    LOCKED=1
    trap release_lock EXIT
    trap 'exit 1' INT TERM HUP
}

# san_entry NAME: DNS:name or IP:address, rejecting anything else
san_entry() {
    case "$1" in
        DNS:*) value="${1#DNS:}"; kind=DNS ;;
        IP:*) value="${1#IP:}"; kind=IP ;;
        *[!0-9.]*)
            case "$1" in *:*) value="$1"; kind=IP ;; *) value="$1"; kind=DNS ;; esac ;;
        *) value="$1"; kind=IP ;;
    esac
    if [ "$kind" = DNS ]; then
        echo "$value" | grep -Eq '^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$' \
            || die "invalid DNS name in the certificate names: '$value'"
    else
        echo "$value" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$|^[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*$' \
            || die "invalid IP address in the certificate names: '$value'"
    fi
    echo "$kind:$value"
}

# wanted_sans: the subjectAltName list, sorted and without duplicates
wanted_sans() {
    {
        san_entry "$HOST"
        echo "DNS:localhost"
        echo "IP:127.0.0.1"
        echo "IP:::1"
        old_ifs="$IFS"
        IFS=','
        for entry in $EXTRA; do
            entry=$(echo "$entry" | sed 's/^ *//; s/ *$//')
            [ -n "$entry" ] && san_entry "$entry"
        done
        IFS="$old_ifs"
    } | sort -u | awk 'BEGIN { ORS = "" } { if (NR > 1) print ","; print }'
}

check_settings() {
    for n in "$CA_DAYS" "$LEAF_DAYS" "$RENEW_DAYS" "$LOCK_WAIT"; do
        is_number "$n" || die "SHSC_TLS_CA_DAYS, SHSC_TLS_LEAF_DAYS, SHSC_TLS_RENEW_DAYS and SHSC_TLS_LOCK_WAIT must be whole numbers"
    done
    [ "$LEAF_DAYS" -ge 2 ] && [ "$LEAF_DAYS" -le 397 ] || die "SHSC_TLS_LEAF_DAYS must be between 2 and 397"
    [ "$RENEW_DAYS" -lt "$LEAF_DAYS" ] || die "SHSC_TLS_RENEW_DAYS must be lower than SHSC_TLS_LEAF_DAYS"
    [ "$CA_DAYS" -gt "$LEAF_DAYS" ] || die "SHSC_TLS_CA_DAYS must be greater than SHSC_TLS_LEAF_DAYS"
    # validated here, in this shell: inside wanted_sans an error would only end a subshell
    san_entry "$HOST" >/dev/null
    old_ifs="$IFS"
    IFS=','
    for entry in $EXTRA; do
        entry=$(echo "$entry" | sed 's/^ *//; s/ *$//')
        if [ -n "$entry" ]; then san_entry "$entry" >/dev/null; fi
    done
    IFS="$old_ifs"
}

create_ca() {
    work=$(mktemp -d "$DIR/.work.XXXXXX")
    cat >"$work/ca.cnf" <<EOF
[req]
prompt = no
distinguished_name = dn
x509_extensions = ca_ext
[dn]
CN = SHSC local CA ($HOST)
[ca_ext]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF
    openssl req -x509 -config "$work/ca.cnf" -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -days "$CA_DAYS" -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null \
        || { rm -rf "$work"; die "cannot create the local CA"; }
    rm -f "$work/ca.cnf"
    chmod 600 "$work/ca.key"
    chmod 700 "$work"
    if [ -d "$CA_DIR" ]; then
        # leftover directory without CA files: the key first, so a CA certificate never
        # exists without its key
        mv "$work/ca.key" "$CA_KEY"
        mv "$work/ca.pem" "$CA_CERT"
        rm -rf "$work"
    else
        # one rename: the CA appears complete or not at all
        mv "$work" "$CA_DIR"
    fi
    log "created the local CA (valid until $(not_after "$CA_CERT"), SHA-256 $(fingerprint "$CA_CERT"))"
    log "agents must trust it once: shsc-agent trust add-ca --ca-file <copy of $CA_CERT>"
}

# complete_pending: installs the certificate and key prepared in $PENDING when they match
# (the key first, then the certificate); a run interrupted between the two renames is
# completed here by the next run. An unusable $PENDING is discarded. True when installed.
complete_pending() {
    [ -d "$PENDING" ] || return 1
    pending_key="$PENDING/privkey.pem"
    [ -s "$pending_key" ] || pending_key="$KEY"
    if [ -s "$PENDING/fullchain.pem" ] && [ -s "$pending_key" ] &&
        pair_matches "$PENDING/fullchain.pem" "$pending_key"; then
        if [ "$pending_key" != "$KEY" ]; then mv "$pending_key" "$KEY"; fi
        mv "$PENDING/fullchain.pem" "$CERT"
        if [ -s "$PENDING/server.sans" ]; then mv "$PENDING/server.sans" "$SANS_FILE"; fi
        rm -rf "$PENDING"
        return 0
    fi
    rm -rf "$PENDING"
    return 1
}

issue_server() {
    sans="$1"
    work=$(mktemp -d "$DIR/.work.XXXXXX")
    cat >"$work/server.cnf" <<EOF
[req]
prompt = no
distinguished_name = dn
[dn]
CN = $HOST
[server_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = $sans
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
    serial="0x$(openssl rand -hex 16)"
    if ! openssl req -new -config "$work/server.cnf" -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
            -keyout "$work/privkey.pem" -out "$work/server.csr" 2>/dev/null ||
        ! openssl x509 -req -in "$work/server.csr" -CA "$CA_CERT" -CAkey "$CA_KEY" -set_serial "$serial" \
            -days "$LEAF_DAYS" -extfile "$work/server.cnf" -extensions server_ext -out "$work/server.pem" 2>/dev/null; then
        rm -rf "$work"
        die "cannot issue the server certificate"
    fi
    cat "$work/server.pem" "$CA_CERT" >"$work/fullchain.pem"
    chmod 600 "$work/privkey.pem"
    printf '%s\n' "$sans" >"$work/server.sans"
    rm -f "$work/server.cnf" "$work/server.csr" "$work/server.pem"
    rm -rf "$PENDING"
    mv "$work" "$PENDING"
    complete_pending || die "the new server certificate does not match its key; nothing installed"
    log "server certificate issued by the local CA for $sans (valid until $(not_after "$CERT"))"
}

ensure_production() {
    if [ -s "$CERT" ] && [ -s "$KEY" ]; then
        log "using the TLS certificate from $DIR"
        if expires_within "$CERT" $((RENEW_DAYS * 86400)); then
            echo "shsc-tls: WARNING the certificate in $DIR expires on $(not_after "$CERT"): renew it" >&2
        fi
        if ! pair_matches "$CERT" "$KEY"; then
            echo "shsc-tls: WARNING the certificate and the key in $DIR do not seem to match: nginx may refuse them" >&2
        fi
        return 0
    fi
    die "no TLS certificate in $DIR and SHSC_TLS_SELF_SIGNED is not true"
}

ensure_self_signed() {
    check_settings
    sans=$(wanted_sans)
    mkdir -p "$DIR"
    acquire_lock
    # leftovers of interrupted runs: no other run is active while the lock is held
    rm -rf "$DIR"/.work.*
    changed=0
    if complete_pending; then
        log "completed a certificate replacement interrupted by a previous run"
        changed=10
    fi

    if [ -s "$CA_CERT" ] && [ -s "$CA_KEY" ]; then
        if expires_within "$CA_CERT" $((RENEW_DAYS * 86400)); then
            echo "shsc-tls: WARNING the local CA expires on $(not_after "$CA_CERT"): it is never replaced automatically (see ADR-088)" >&2
        fi
    elif [ -e "$CA_CERT" ] || [ -e "$CA_KEY" ]; then
        die "incomplete local CA in $CA_DIR (ca.pem and ca.key are both required); not replacing it automatically"
    else
        create_ca
    fi

    if [ ! -s "$CERT" ] || [ ! -s "$KEY" ]; then
        issue_server "$sans"
        return 10
    fi
    if ! pair_matches "$CERT" "$KEY"; then
        log "the certificate does not match the key (interrupted replacement): issuing a new one"
        issue_server "$sans"
        return 10
    fi
    if ! openssl verify -CAfile "$CA_CERT" "$CERT" >/dev/null 2>&1; then
        # not issued by the local CA (certificate from before ADR-088) or already expired
        if expires_within "$CERT" 86400; then
            log "replacing the previous certificate (expires on $(not_after "$CERT"))"
            issue_server "$sans"
            return 10
        fi
        log "keeping the previous certificate until $(not_after "$CERT"): add the local CA to the agents before then"
        return "$changed"
    fi
    if expires_within "$CERT" $((RENEW_DAYS * 86400)); then
        issue_server "$sans"
        return 10
    fi
    if [ "$(cat "$SANS_FILE" 2>/dev/null || true)" != "$sans" ]; then
        log "certificate names changed"
        issue_server "$sans"
        return 10
    fi
    return "$changed"
}

case "${1:-}" in
    ensure)
        if [ "${SHSC_TLS_SELF_SIGNED:-false}" = "true" ]; then
            ensure_self_signed
        else
            ensure_production
        fi
        ;;
    ca)
        [ -s "$CA_CERT" ] || die "no local CA in $CA_DIR"
        cat "$CA_CERT"
        ;;
    *)
        echo "usage: shsc-tls ensure | ca" >&2
        exit 2
        ;;
esac
