#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
# Provisions a NetHSM once: one namespace, with its own administrator and
# operator, for each token label. Then writes the configuration of its PKCS#11
# module, where each namespace is a slot. Run again, it unlocks a NetHSM that
# restarted. The passphrases are read from mounted secret files and given to
# curl on its standard input, never as arguments.
set -eu

URL="${NETHSM_URL:?NETHSM_URL is not set}"
CONFIG="${P11NETHSM_CONFIG_FILE:?P11NETHSM_CONFIG_FILE is not set}"
ADMIN="$(cat "${HSM_SO_PIN_FILE:?HSM_SO_PIN_FILE is not set}")"
OPERATOR="$(cat "${HSM_USER_PIN_FILE:?HSM_USER_PIN_FILE is not set}")"
LABELS="${HSM_TOKEN_LABEL:?HSM_TOKEN_LABEL is not set} ${HSM_EXTRA_TOKEN_LABELS:-}"

# call <method> <path> <user or ""> : the body comes from the standard input.
call() {
    { printf 'url = "%s%s"\nrequest = "%s"\n' "$URL" "$2" "$1"
      [ -z "$3" ] || printf 'user = "%s:%s"\n' "$3" "$ADMIN"
      printf 'header = "Content-Type: application/json"\ndata = "%s"\n' "$(sed 's/"/\\"/g')"
    } | curl -fsSk -o /dev/null -K -
}

# Run again after a restart of NetHSM: it is locked then, and this unlocks it, as its operator would.
if [ -s "$CONFIG" ]; then
    tries=0
    until state="$(curl -fsk "$URL/health/state")"; do
        tries=$((tries + 1))
        [ "$tries" -lt 120 ] || { echo "NetHSM does not answer at $URL" >&2; exit 1; }
        sleep 1
    done
    case "$state" in
        *Locked*) printf '{"passphrase":"%s"}' "$ADMIN" | call POST /unlock ""; echo "NetHSM unlocked." ;;
        *) echo "Already provisioned, nothing to do." ;;
    esac
    exit 0
fi

tries=0
until curl -fsk -o /dev/null "$URL/health/alive" || curl -sk "$URL/health/state" | grep -q Unprovisioned; do
    tries=$((tries + 1))
    [ "$tries" -lt 120 ] || { echo "NetHSM does not answer at $URL" >&2; exit 1; }
    sleep 1
done

# The certificate is self-signed: from here on, only this one is accepted.
hostport="${URL#https://}"; hostport="${hostport%%/*}"
openssl s_client -connect "$hostport" </dev/null 2>/dev/null | openssl x509 > /tmp/nethsm.pem
fingerprint="$(openssl x509 -in /tmp/nethsm.pem -noout -fingerprint -sha256 | cut -d= -f2)"

printf '{"unlockPassphrase":"%s","adminPassphrase":"%s","systemTime":"%s"}' "$ADMIN" "$ADMIN" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    | call POST /provision ""

umask 077
{
    echo "log_level: Warn"
    echo "log_file: \"-\""
    echo "slots:"
} > "$CONFIG.new"
for label in $LABELS; do
    printf '{"role":"Administrator","realName":"%s","passphrase":"%s"}' "$label" "$ADMIN"    | call PUT "/users/$label~admin" admin
    printf '{"role":"Operator","realName":"%s","passphrase":"%s"}'      "$label" "$OPERATOR" | call PUT "/users/$label~operator" admin
    : | call PUT "/namespaces/$label" admin
    # Only the administrator of a NetHSM can create and delete keys: the module
    # needs that passphrase. It needs the operator's too: it applies the PIN to
    # the session it was typed in, not to the others as PKCS#11 says, and the
    # crypto tokens sign from several sessions. It still checks the PIN.
    cat >> "$CONFIG.new" <<SLOT
  - label: $label
    operator:
      username: "$label~operator"
      password: "$OPERATOR"
    administrator:
      username: "$label~admin"
      password: "$ADMIN"
    instances:
      - url: "$URL"
        sha256_fingerprints:
          - "$fingerprint"
SLOT
    echo "Namespace '$label' created."
done
mv "$CONFIG.new" "$CONFIG"
