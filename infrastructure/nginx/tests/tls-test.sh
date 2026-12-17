#!/bin/sh
# Tests of shsc-tls (ADR-088). Runs in the nginx image (CI) or any POSIX shell with openssl:
#   SHSC_TLS_BIN=infrastructure/nginx/shsc-tls.sh sh infrastructure/nginx/tests/tls-test.sh
# Only temporary directories are used; no real certificate is touched.
set -eu

BIN="${SHSC_TLS_BIN:-/usr/local/bin/shsc-tls}"
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT
PASSED=0

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { PASSED=$((PASSED + 1)); echo "ok - $*"; }

# run DIR [VAR=value...]: runs ensure in DIR, prints the exit status
run() {
    dir="$1"
    shift
    status=0
    env SHSC_TLS_DIR="$dir" SHSC_TLS_SELF_SIGNED=true SHSC_PUBLIC_HOST=localhost "$@" sh "$BIN" ensure \
        >"$dir.log" 2>&1 || status=$?
    echo "$status"
}

fp() { openssl x509 -noout -fingerprint -sha256 -in "$1"; }
sans_of() { openssl x509 -noout -text -in "$1" | grep -A1 'Subject Alternative Name' | tail -1 | tr -d ' '; }

# 1. empty volume: CA and server certificate are created; the server certificate is issued by the CA
d="$ROOT/t1"
[ "$(run "$d")" = 10 ] || fail "first run must create the certificates: $(cat "$d.log")"
[ -s "$d/ca/ca.pem" ] && [ -s "$d/ca/ca.key" ] && [ -s "$d/fullchain.pem" ] && [ -s "$d/privkey.pem" ] || fail "files missing"
openssl verify -CAfile "$d/ca/ca.pem" "$d/fullchain.pem" >/dev/null || fail "server certificate not issued by the CA"
openssl x509 -noout -text -in "$d/ca/ca.pem" | grep -q 'CA:TRUE, pathlen:0' || fail "CA without CA:TRUE"
openssl x509 -noout -text -in "$d/ca/ca.pem" | grep -q 'Certificate Sign' || fail "CA without keyCertSign"
openssl x509 -noout -text -in "$d/fullchain.pem" | grep -q 'CA:FALSE' || fail "server certificate must not be a CA"
openssl x509 -noout -text -in "$d/fullchain.pem" | grep -q 'TLS Web Server Authentication' || fail "serverAuth missing"
[ "$(grep -c 'BEGIN CERTIFICATE' "$d/fullchain.pem")" = 2 ] || fail "fullchain must hold server + CA"
s=$(sans_of "$d/fullchain.pem")
for want in DNS:localhost IPAddress:127.0.0.1; do
    case "$s" in *"$want"*) ;; *) fail "SAN $want missing in $s" ;; esac
done
# ::1 is printed in full by OpenSSL 1.1 and may be printed compressed by OpenSSL 3
case "$s" in *IPAddress:0:0:0:0:0:0:0:1* | *IPAddress:::1*) ;; *) fail "SAN ::1 missing in $s" ;; esac
case "$(ls -ld "$d/ca" | cut -c1-10)" in drwx------) ;; *) [ "$(uname -o 2>/dev/null)" = Msys ] || fail "CA directory must be 0700" ;; esac
ok "empty volume: local CA and server certificate created"

# 2. second run: nothing changes
ca1=$(fp "$d/ca/ca.pem")
leaf1=$(fp "$d/fullchain.pem")
[ "$(run "$d")" = 0 ] || fail "second run must not change anything: $(cat "$d.log")"
[ "$(fp "$d/fullchain.pem")" = "$leaf1" ] || fail "server certificate changed without reason"
ok "second run: unchanged"

# 3. server certificate expiring within the renewal window: renewed, CA unchanged
d="$ROOT/t3"
run "$d" SHSC_TLS_LEAF_DAYS=10 SHSC_TLS_RENEW_DAYS=5 >/dev/null
ca3=$(fp "$d/ca/ca.pem")
leaf3=$(fp "$d/fullchain.pem")
[ "$(run "$d" SHSC_TLS_LEAF_DAYS=90 SHSC_TLS_RENEW_DAYS=30)" = 10 ] || fail "expiring certificate not renewed: $(cat "$d.log")"
[ "$(fp "$d/ca/ca.pem")" = "$ca3" ] || fail "renewal must keep the CA"
[ "$(fp "$d/fullchain.pem")" != "$leaf3" ] || fail "server certificate not replaced"
openssl verify -CAfile "$d/ca/ca.pem" "$d/fullchain.pem" >/dev/null || fail "renewed certificate not issued by the same CA"
ok "renewal: new server certificate from the same CA"

# 4. names changed (SHSC_TLS_EXTRA_SANS): renewed with the new names, CA unchanged
d="$ROOT/t1"
[ "$(run "$d" SHSC_TLS_EXTRA_SANS='IP:172.20.204.10, DNS:shsc.lan')" = 10 ] || fail "new names not applied: $(cat "$d.log")"
[ "$(fp "$d/ca/ca.pem")" = "$ca1" ] || fail "names change must keep the CA"
s=$(sans_of "$d/fullchain.pem")
case "$s" in *IPAddress:172.20.204.10*DNS:shsc.lan* | *DNS:shsc.lan*IPAddress:172.20.204.10*) ;; *) fail "extra names missing: $s" ;; esac
[ "$(run "$d" SHSC_TLS_EXTRA_SANS='DNS:shsc.lan,IP:172.20.204.10')" = 0 ] || fail "same names in another order must not renew"
ok "names: extra SAN applied, order does not matter"

# 5. invalid names are rejected and nothing is written
d="$ROOT/t5"
[ "$(run "$d" SHSC_TLS_EXTRA_SANS='DNS:bad name')" = 1 ] || fail "invalid DNS name accepted"
[ "$(run "$d" SHSC_TLS_EXTRA_SANS='IP:1.2.3.4/24')" = 1 ] || fail "invalid IP accepted"
[ "$(run "$d" SHSC_TLS_EXTRA_SANS='URI:http://x')" = 1 ] || fail "unknown SAN type accepted"
[ ! -e "$d/fullchain.pem" ] || fail "files written despite invalid names"
ok "invalid names rejected"

# 6. certificate from before ADR-088 (self-signed, not from the CA): kept while valid for more than a day
d="$ROOT/t6"
mkdir -p "$d"
cat >"$ROOT/legacy.cnf" <<EOF
[req]
prompt = no
distinguished_name = dn
x509_extensions = ext
[dn]
CN = localhost
[ext]
subjectAltName = DNS:localhost,IP:127.0.0.1
EOF
openssl req -x509 -config "$ROOT/legacy.cnf" -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 20 \
    -keyout "$d/privkey.pem" -out "$d/fullchain.pem" 2>/dev/null
legacy=$(fp "$d/fullchain.pem")
[ "$(run "$d")" = 0 ] || fail "legacy certificate must be kept: $(cat "$d.log")"
[ "$(fp "$d/fullchain.pem")" = "$legacy" ] || fail "legacy certificate replaced too early"
[ -s "$d/ca/ca.pem" ] || fail "the CA must be created at once, so it can be added to the agents"
grep -q 'keeping the previous certificate' "$d.log" || fail "missing notice about the legacy certificate"
ok "legacy certificate kept, CA created for the agents"

# 7. legacy certificate expiring within a day: replaced by one from the CA
openssl req -x509 -config "$ROOT/legacy.cnf" -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -keyout "$d/privkey.pem" -out "$d/fullchain.pem" 2>/dev/null
ca6=$(fp "$d/ca/ca.pem")
[ "$(run "$d")" = 10 ] || fail "expiring legacy certificate not replaced: $(cat "$d.log")"
openssl verify -CAfile "$d/ca/ca.pem" "$d/fullchain.pem" >/dev/null || fail "replacement not issued by the CA"
[ "$(fp "$d/ca/ca.pem")" = "$ca6" ] || fail "the CA must not change"
ok "expiring legacy certificate replaced by the CA"

# 8. incomplete CA: error, nothing replaced
d="$ROOT/t8"
run "$d" >/dev/null
rm "$d/ca/ca.key"
leaf8=$(fp "$d/fullchain.pem")
[ "$(run "$d")" = 1 ] || fail "incomplete CA must be an error"
[ ! -e "$d/ca/ca.key" ] && [ "$(fp "$d/fullchain.pem")" = "$leaf8" ] || fail "nothing must be replaced"
ok "incomplete CA: error, nothing replaced"

# 9. production (SHSC_TLS_SELF_SIGNED=false): mounted certificate untouched; none: error
d="$ROOT/t9"
mkdir -p "$d"
cp "$ROOT/t6/fullchain.pem" "$ROOT/t6/privkey.pem" "$d/"
prod=$(fp "$d/fullchain.pem")
status=0
env SHSC_TLS_DIR="$d" SHSC_TLS_SELF_SIGNED=false sh "$BIN" ensure >/dev/null 2>&1 || status=$?
[ "$status" = 0 ] && [ "$(fp "$d/fullchain.pem")" = "$prod" ] && [ ! -e "$d/ca" ] || fail "production certificate must be untouched"
status=0
env SHSC_TLS_DIR="$ROOT/t9-empty" SHSC_TLS_SELF_SIGNED=false sh "$BIN" ensure >/dev/null 2>&1 || status=$?
[ "$status" = 1 ] || fail "production without certificate must be an error"
ok "production: mounted certificate untouched, missing certificate is an error"

# 10. shsc-tls ca prints the CA to give to the agents
env SHSC_TLS_DIR="$ROOT/t1" sh "$BIN" ca | openssl x509 -noout >/dev/null || fail "ca must print a PEM certificate"
ok "ca prints the local CA"

pub_cert() { openssl x509 -noout -pubkey -in "$1"; }
pub_key() { openssl pkey -pubout -in "$1"; }
matches() { [ "$(pub_cert "$1")" = "$(pub_key "$2")" ]; }

# a second pair issued by the same CA with other names: what an interrupted renewal leaves
d="$ROOT/t11"
run "$d" >/dev/null
cp -R "$d" "$ROOT/t11-next"
run "$ROOT/t11-next" SHSC_TLS_EXTRA_SANS='DNS:next.lan' >/dev/null
next=$(fp "$ROOT/t11-next/fullchain.pem")

# 11. key replaced but certificate not (interruption without the pending files): new pair
cp "$ROOT/t11-next/privkey.pem" "$d/privkey.pem"
matches "$d/fullchain.pem" "$d/privkey.pem" && fail "test setup: the pair should not match"
[ "$(run "$d")" = 10 ] || fail "mismatching key and certificate not repaired: $(cat "$d.log")"
matches "$d/fullchain.pem" "$d/privkey.pem" || fail "certificate and key still do not match"
openssl verify -CAfile "$d/ca/ca.pem" "$d/fullchain.pem" >/dev/null || fail "repaired certificate not issued by the CA"
grep -q 'does not match the key' "$d.log" || fail "missing notice about the mismatch"
ok "mismatching key and certificate: new pair issued"

# 12. interrupted between the two renames (key installed, certificate still pending): completed
mkdir "$d/.pending"
cp "$ROOT/t11-next/fullchain.pem" "$d/.pending/fullchain.pem"
cp "$ROOT/t11-next/ca/server.sans" "$d/.pending/server.sans"
cp "$ROOT/t11-next/privkey.pem" "$d/privkey.pem"
[ "$(run "$d" SHSC_TLS_EXTRA_SANS='DNS:next.lan')" = 10 ] || fail "interrupted replacement not completed: $(cat "$d.log")"
[ "$(fp "$d/fullchain.pem")" = "$next" ] || fail "the pending certificate must be installed, not a new one"
matches "$d/fullchain.pem" "$d/privkey.pem" || fail "completed pair does not match"
[ ! -e "$d/.pending" ] || fail "pending files left behind"
[ "$(run "$d" SHSC_TLS_EXTRA_SANS='DNS:next.lan')" = 0 ] || fail "after completion nothing must change"
ok "interrupted replacement completed by the next run"

# 13. unusable pending files (certificate without a matching key) are discarded
mkdir "$d/.pending"
cp "$ROOT/t1/fullchain.pem" "$d/.pending/fullchain.pem"
installed=$(fp "$d/fullchain.pem")
[ "$(run "$d" SHSC_TLS_EXTRA_SANS='DNS:next.lan')" = 0 ] || fail "unusable pending files must be ignored: $(cat "$d.log")"
[ "$(fp "$d/fullchain.pem")" = "$installed" ] && [ ! -e "$d/.pending" ] || fail "unusable pending files must be discarded"
ok "unusable pending files discarded"

# 14. leftovers of an interrupted run (temporary key material) are removed
mkdir "$d/.work.abc123"
echo "MOCK private key" >"$d/.work.abc123/privkey.pem"
run "$d" SHSC_TLS_EXTRA_SANS='DNS:next.lan' >/dev/null
[ ! -e "$d/.work.abc123" ] || fail "temporary files of an interrupted run not removed"
ok "temporary files of interrupted runs removed"

# 15. lock: a run waits for another one, then gives up; a stale lock is removed
mkdir "$d/.shsc-tls.lock"
[ "$(run "$d" SHSC_TLS_LOCK_WAIT=2)" = 1 ] || fail "a held lock must stop the run"
grep -q 'another shsc-tls run holds' "$d.log" || fail "missing lock message"
touch -t 200001010000 "$d/.shsc-tls.lock"
[ "$(run "$d" SHSC_TLS_LOCK_WAIT=2 SHSC_TLS_EXTRA_SANS='DNS:next.lan')" = 0 ] || fail "a stale lock must be removed: $(cat "$d.log")"
[ ! -e "$d/.shsc-tls.lock" ] || fail "lock not released"
ok "lock: held lock waited for, stale lock removed, lock released"

# 16. concurrent runs on an empty volume: one CA, one matching pair, every run succeeds
d="$ROOT/t16"
mkdir -p "$d"
for i in 1 2 3 4; do
    (run "$d" >"$ROOT/t16.status.$i") &
done
wait
for i in 1 2 3 4; do
    case "$(cat "$ROOT/t16.status.$i")" in 0 | 10) ;; *) fail "concurrent run $i failed: $(cat "$ROOT/t16.status.$i")" ;; esac
done
[ "$(cat "$ROOT"/t16.status.* | grep -c '^10$')" = 1 ] || fail "exactly one concurrent run must create the certificates"
[ "$(grep -c 'BEGIN CERTIFICATE' "$d/ca/ca.pem")" = 1 ] || fail "concurrent runs must create one CA"
matches "$d/fullchain.pem" "$d/privkey.pem" || fail "concurrent runs left a mismatching pair"
openssl verify -CAfile "$d/ca/ca.pem" "$d/fullchain.pem" >/dev/null || fail "concurrent runs: certificate not issued by the CA"
[ ! -e "$d/.shsc-tls.lock" ] && [ ! -e "$d/.pending" ] || fail "concurrent runs left a lock or pending files"
ok "concurrent runs: serialized by the lock"

# 17. production: a mismatching pair is reported, not changed (nginx decides)
d="$ROOT/t17"
mkdir -p "$d"
cp "$ROOT/t1/fullchain.pem" "$d/fullchain.pem"
cp "$ROOT/t16/privkey.pem" "$d/privkey.pem"
status=0
env SHSC_TLS_DIR="$d" SHSC_TLS_SELF_SIGNED=false sh "$BIN" ensure >"$d.log" 2>&1 || status=$?
[ "$status" = 0 ] && grep -q 'do not seem to match' "$d.log" && [ ! -e "$d/ca" ] || fail "production mismatch must only be reported"
ok "production: mismatching pair reported, nothing changed"

echo "all $PASSED tests passed"
