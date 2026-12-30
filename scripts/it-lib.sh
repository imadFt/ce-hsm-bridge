# SPDX-License-Identifier: LGPL-2.1-or-later
# Shared helpers for the end-to-end test scripts. Source this file after
# setting IT_NAME (used for the work directory) and, to use another Compose
# file of docker/, IT_COMPOSE_FILE; do not run it.
#
# Requirements on the host: docker (with compose), openssl, python3, curl.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$ROOT/.work/${IT_NAME:?IT_NAME is not set}"
export SECRETS_DIR="$WORK/secrets"
export HSM_TOKEN_LABEL="ce-hsm-bridge-it"
export EJBCA_HTTP_PORT="${EJBCA_HTTP_PORT:-18080}"
COMPOSE=(docker compose -f "$ROOT/docker/${IT_COMPOSE_FILE:-compose.test.yaml}")
P11_LIB="/usr/lib64/pkcs11/libsofthsm2.so"
# The CA the helpers talk to: a service of the Compose file. The cluster stage has two.
CA_SERVICE=ejbca
# shellcheck source=scripts/build-lib.sh
source "$ROOT/scripts/build-lib.sh"
KEEP=0
[[ "${1:-}" == "--keep" ]] && KEEP=1

log()  { printf '\n== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

cleanup() {
    if [[ $KEEP -eq 0 ]]; then
        "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT

random_secret() { openssl rand -hex 12; }

cli()        { "${COMPOSE[@]}" exec -T "$CA_SERVICE" /opt/keyfactor/bin/ejbca.sh "$@"; }
# Runs a CLI command that prompts for the HSM user PIN; the PIN is typed at the prompt.
cli_pin()    { python3 "$ROOT/scripts/answer-prompt.py" --secret-file "$SECRETS_DIR/hsm_user_pin" -- \
                   "${COMPOSE[@]}" exec "$CA_SERVICE" /opt/keyfactor/bin/ejbca-tty.sh "$@"; }
to_container()   { "${COMPOSE[@]}" exec -T "$CA_SERVICE" sh -c "cat > '$1'"; }
from_container() { "${COMPOSE[@]}" exec -T "$CA_SERVICE" cat "$1"; }

wait_for_ejbca() {
    local deadline=$((SECONDS + 600))
    until curl -s -o /dev/null "http://127.0.0.1:${CA_PORT:-$EJBCA_HTTP_PORT}/ejbca/publicweb/healthcheck/ejbcahealth"; do
        (( SECONDS < deadline )) || fail "EJBCA did not come up in time"
        "${COMPOSE[@]}" ps --status running --services | grep -qx "$CA_SERVICE" || fail "the $CA_SERVICE container is not running"
        sleep 5
    done
    # The HTTP listener answers slightly before the application is deployed.
    until cli cryptotoken list >/dev/null 2>&1; do
        (( SECONDS < deadline )) || fail "EJBCA CLI did not become available in time"
        sleep 5
    done
}

# Generates fresh PINs, then builds and starts the environment from scratch.
start_environment() {
    rm -rf "$WORK"
    mkdir -p "$SECRETS_DIR"
    ( umask 077; random_secret > "$SECRETS_DIR/hsm_so_pin"; random_secret > "$SECRETS_DIR/hsm_user_pin" )
    # The HSM init container runs with another UID and must be able to read the PIN files.
    chmod 644 "$SECRETS_DIR"/hsm_*_pin

    log "building and starting the environment"
    "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
    build_images "${COMPOSE[@]}" build
    "${COMPOSE[@]}" up -d --quiet-pull
    wait_for_ejbca
}

# Issues an end entity certificate from a CA for an RSA key made on the host.
# issue_end_entity <ca name> <user name> <output directory>
issue_end_entity() {
    local ca="$1" user="$2" dir="$3"
    # One-time enrolment code of a throwaway test entity (not an HSM PIN).
    random_secret > "$dir/enrol-code"
    python3 "$ROOT/scripts/answer-prompt.py" --secret-file "$dir/enrol-code" -- \
        "${COMPOSE[@]}" exec "$CA_SERVICE" /opt/keyfactor/bin/ejbca-tty.sh ra addendentity \
        --username "$user" --dn "CN=$user" --caname "$ca" --type 1 --token USERGENERATED
    openssl req -new -newkey rsa:2048 -nodes -keyout "$dir/ee.key" -subj "/CN=$user" -out "$dir/ee.csr" 2>/dev/null \
        || fail "openssl req does not work on this machine: no openssl.cnf?"
    to_container "/tmp/$user.csr" < "$dir/ee.csr"
    # createcert has no prompt for the enrolment code; it is read from a file inside the container.
    to_container "/tmp/$user.code" < "$dir/enrol-code"
    "${COMPOSE[@]}" exec -T "$CA_SERVICE" sh -c \
        "/opt/keyfactor/bin/ejbca.sh createcert --username '$user' --password \"\$(cat /tmp/$user.code)\" -c /tmp/$user.csr -f /tmp/$user.pem; rc=\$?; rm -f /tmp/$user.code; exit \$rc"
    from_container "/tmp/$user.pem" > "$dir/ee.pem"
}

# Creates a CRL for a CA and copies it to the host.
# fetch_new_crl <ca name> <output file>
fetch_new_crl() {
    cli ca createcrl --caname "$1"
    cli ca getcrl --caname "$1" -f "/tmp/$1.crl" -pem
    from_container "/tmp/$1.crl" > "$2"
}

# Lists the private key objects of the HSM token into a file.
list_hsm_private_keys() {
    "${COMPOSE[@]}" run --rm -T --entrypoint sh hsm-init -c \
        'HSM_USER_PIN="$(cat /run/secrets/hsm_user_pin)"; export HSM_USER_PIN;
         pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so --token-label "$HSM_TOKEN_LABEL" --login --pin env:HSM_USER_PIN --list-objects --type privkey' \
        > "$1"
}

# same_private_keys <list before> <list after>: the same objects with the same
# attributes, in any order (PKCS#11 does not fix the order of a search).
same_private_keys() {
    local list
    for list in "$1" "$2"; do
        awk '/^[^ ]/ && object != "" { print object; object = "" }
             { object = object $0 "|" }
             END { if (object != "") print object }' "$list" | LC_ALL=C sort > "$list.sorted"
    done
    diff "$1.sorted" "$2.sorted"
}

check_no_pin_leak() {
    log "checking that no PIN leaked into logs or command output"
    "${COMPOSE[@]}" logs --no-color > "$WORK/container.log" 2>&1
    for secret_file in "$SECRETS_DIR"/hsm_so_pin "$SECRETS_DIR"/hsm_user_pin; do
        if grep -qF -f "$secret_file" "$WORK/container.log"; then fail "a PIN appears in the container logs"; fi
        if [[ -n "${IT_OUTPUT_LOG:-}" ]] && grep -qF -f "$secret_file" "$IT_OUTPUT_LOG"; then fail "a PIN appears in the test output"; fi
    done
    if [[ -n "${IT_OUTPUT_LOG:-}" ]] && grep -q "<hidden>" "$IT_OUTPUT_LOG"; then fail "a PIN was echoed by the terminal"; fi
}
