# SPDX-License-Identifier: LGPL-2.1-or-later
# Machinery of the test suite: cases, environments and common steps.
# Sourced by scripts/suite.sh after scripts/it-lib.sh; do not run it.
#
# A case is a shell function run in its own subshell. It passes when the
# function returns 0, is skipped when it calls "skip <reason>", and fails
# otherwise. Its output goes to a log file of its own, and one line is added
# to results.tsv: id, status, seconds, message.
#
# A case id has the form <stage>/<group>/<name>.

SKIP_STATUS=77

# skip <reason>: ends the current case as skipped (not applicable here).
skip() { printf 'SKIP: %s\n' "$*"; exit "$SKIP_STATUS"; }

case_selected() {
    local id="$1" quick="$2"
    [[ "$SUITE_LEVEL" == "full" || "$quick" -eq 1 ]] || return 1
    [[ -z "$SUITE_FILTER" ]] && return 0
    printf '%s\n' "$id" | grep -E -q -- "$SUITE_FILTER"
}

# case_run [-q] <id> <function> [arguments...]
#   -q marks the case as part of the quick level too.
case_run() {
    local quick=0
    if [[ "$1" == "-q" ]]; then quick=1; shift; fi
    local id="$1"; shift
    # SUITE_FORCE=1 runs the case whatever the level and the filter (environment setup).
    [[ "${SUITE_FORCE:-0}" -eq 1 ]] || case_selected "$id" "$quick" || return 0
    if [[ "$SUITE_MODE" == "list" ]]; then
        printf '%s\n' "$id" >> "$SUITE_LIST"
        return 0
    fi
    local log="$RESULTS/logs/$(printf '%s' "$id" | tr -c 'A-Za-z0-9._-' '_').log"
    local started=$SECONDS rc status message=""
    export CASE_DIR="$RESULTS/work/$(printf '%s' "$id" | tr -c 'A-Za-z0-9._-' '_')"
    mkdir -p "$CASE_DIR"
    # In the background, so that "set -e" is effective inside the case: it is
    # ignored in a function called as the condition of an "if".
    ( set -euo pipefail; "$@" ) > "$log" 2>&1 < /dev/null &
    wait $! && rc=0 || rc=$?
    case "$rc" in
        0) status=PASS ;;
        "$SKIP_STATUS") status=SKIP; message="$(sed -n 's/^SKIP: //p' "$log" | tail -1)" ;;
        *) status=FAIL; message="$(sed -n 's/^FAIL: //p' "$log" | tail -1)"
           [[ -n "$message" ]] || message="exit status $rc, see the log" ;;
    esac
    printf '%s\t%s\t%s\t%s\n' "$id" "$status" "$((SECONDS - started))" "$message" >> "$RESULTS/results.tsv"
    printf '%-5s %4ss  %s%s\n' "$status" "$((SECONDS - started))" "$id" "${message:+  -- $message}"
    # Secrets must never reach a case log.
    local secret_file
    for secret_file in "$SECRETS_DIR"/*; do
        if grep -qF -f "$secret_file" "$log"; then
            printf '%s\t%s\t%s\t%s\n' "$id [secret check]" FAIL 0 "$(basename "$secret_file") appears in the case log" >> "$RESULTS/results.tsv"
            printf 'FAIL          %s [secret check]\n' "$id"
        fi
    done
    return 0
}

# ---------------------------------------------------------------------------
# Environments. One is up at a time.

# image_for_platform <image:tag> : the same image by digest for $DOCKER_DEFAULT_PLATFORM.
# Pulling "image:tag" for another platform would move the local tag, and with
# it what the other projects on this machine get; a digest leaves the tag alone.
image_for_platform() {
    docker manifest inspect "$1" | python3 -c '
import json, sys
os_name, arch = sys.argv[2].split("/")[:2]
for m in json.load(sys.stdin).get("manifests", []):
    p = m.get("platform", {})
    if p.get("os") == os_name and p.get("architecture") == arch:
        print(sys.argv[1].split(":")[0] + "@" + m["digest"]); break
else:
    sys.exit("no %s image for %s" % (sys.argv[2], sys.argv[1]))
' "$1" "$DOCKER_DEFAULT_PLATFORM"
}

# env_up <compose file in docker/> : fresh secrets, build, start, wait.
env_up() {
    if [[ -n "${DOCKER_DEFAULT_PLATFORM:-}" && -z "${MARIADB_IMAGE:-}" ]]; then
        MARIADB_IMAGE="$(image_for_platform mariadb:11.4)"; POSTGRES_IMAGE="$(image_for_platform postgres:17)"
        export MARIADB_IMAGE POSTGRES_IMAGE
    fi
    COMPOSE=(docker compose -f "$ROOT/docker/$1")
    printf '\n== environment: %s %s\n' "$1" "${EJBCA_TARGET:-}"
    # The compose files refuse to be read without a database password, even to
    # tear down what an interrupted run left: any value will do for that.
    DB_PASSWORD="${DB_PASSWORD:-unused}" "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$SECRETS_DIR"; mkdir -p "$SECRETS_DIR"
    ( umask 077; for name in hsm_so_pin hsm_user_pin db_password db_root_password; do random_secret > "$SECRETS_DIR/$name"; done
      # A smart card limits the length of its PINs: SUITE_USER_PIN_BYTES and SUITE_SO_PIN_BYTES (two characters per byte).
      [[ -z "${SUITE_USER_PIN_BYTES:-}" ]] || openssl rand -hex "$SUITE_USER_PIN_BYTES" > "$SECRETS_DIR/hsm_user_pin"
      [[ -z "${SUITE_SO_PIN_BYTES:-}" ]] || openssl rand -hex "$SUITE_SO_PIN_BYTES" > "$SECRETS_DIR/hsm_so_pin" )
    chmod 644 "$SECRETS_DIR"/*
    DB_PASSWORD="$(cat "$SECRETS_DIR/db_password")"; export DB_PASSWORD
    build_images "${COMPOSE[@]}" build
    "${COMPOSE[@]}" up -d --quiet-pull >/dev/null 2>&1
    wait_for_ejbca
    # What the CA really runs on: under emulation this is not the host's architecture.
    local machine; machine="$("${COMPOSE[@]}" exec -T ejbca uname -m 2>/dev/null | tr -d '\r')"
    printf 'container architecture: %s\n' "$machine" | tee -a "$RESULTS/run-info.txt"
    case "${DOCKER_DEFAULT_PLATFORM:-}" in
        */amd64) [[ "$machine" == x86_64 ]] ;;
        */arm64) [[ "$machine" == aarch64 ]] ;;
    esac
}

env_down() {
    "${COMPOSE[@]}" logs --no-color > "$RESULTS/logs/environment-$1.log" 2>&1 || true
    local secret_file
    for secret_file in "$SECRETS_DIR"/hsm_so_pin "$SECRETS_DIR"/hsm_user_pin; do
        if grep -qF -f "$secret_file" "$RESULTS/logs/environment-$1.log"; then
            printf '%s\t%s\t%s\t%s\n' "$1/security/no-pin-in-container-logs" FAIL 0 "$(basename "$secret_file") appears in the container logs" >> "$RESULTS/results.tsv"
        fi
    done
    [[ "$SUITE_KEEP" -eq 1 ]] || "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
}

# ---------------------------------------------------------------------------
# Common steps, used inside cases.

# The work directory of another case, by its id.
case_dir_of() { printf '%s/work/%s' "$RESULTS" "$(printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '_')"; }

# Quiet command line: output only to the case log.
q()        { "$@" >> "$CASE_DIR/commands.log" 2>&1; }
# The text of the command line's log lines, without date, level and class.
cli_text() { cli "$@" 2>&1 | sed -n 's/^[0-9-]* [0-9:,+]* *[A-Z]* *\[[^]]*\] (main) //p'; }

# create_token <name> <type> [autoactivate] [slot label]
create_token() {
    cli_pin cryptotoken create --token "$1" --pin null --autoactivate "${3:-false}" \
        --type "$2" --lib "$P11_LIB" --slotlabeltype SLOT_LABEL --slotlabel "${4:-$HSM_TOKEN_LABEL}"
    cli cryptotoken list | grep "\"$1\"" | grep -q "$2" || fail "crypto token $1 was not created as $2"
}

# init_ca <ca name> <token> <sign key alias> <default key alias> <key spec> <signature algorithm> <validity days> [extra arguments]
# Prints the id of the new CA on the last line of $CASE_DIR/<ca name>.init.log.
init_ca() {
    local ca="$1" token="$2" sign="$3" default="$4" keyspec="$5" sigalg="$6" days="$7"; shift 7
    printf 'certSignKey %s\ncrlSignKey %s\ndefaultKey %s\ntestKey %s\n' "$sign" "$sign" "$default" "$default" \
        | to_container "/tmp/catoken-$ca.properties"
    cli_pin ca init --caname "$ca" --dn "CN=$ca,O=ce-hsm-bridge suite" \
        --tokenName "$token" --tokenPass prompt --tokenprop "/tmp/catoken-$ca.properties" \
        --keyspec "$keyspec" -s "$sigalg" -v "$days" --policy null "$@" | tee "$CASE_DIR/$ca.init.log"
    grep -q "CAId for created CA" "$CASE_DIR/$ca.init.log" || fail "CA $ca was not created"
}
ca_id() { sed -n 's/.*CAId for created CA: *\(-\{0,1\}[0-9]*\).*/\1/p' "$CASE_DIR/$1.init.log" | tr -d '\r' | head -1; }

# fetch_ca_cert <ca name> <output file>
fetch_ca_cert() {
    cli ca getcacert --caname "$1" -f "/tmp/$1.pem"
    from_container "/tmp/$1.pem" > "$2"
    [[ -s "$2" ]] || fail "the certificate of CA $1 could not be exported"
}

cert_serial() { openssl x509 -in "$1" -noout -serial | cut -d= -f2; }
sig_alg()     { openssl "$1" -in "$2" -noout -text | sed -n 's/^ *Signature Algorithm: *//p' | head -1 | sed 's/ *$//'; }

# verify_with_bc <mode> <files...>: runs scripts/suite/BcVerify.java inside the CA container,
# with the Bouncy Castle of the CA and no HSM.
verify_with_bc() {
    local mode="$1" file names=""; shift
    to_container /tmp/BcVerify.java < "$ROOT/scripts/suite/BcVerify.java"
    for file in "$@"; do
        to_container "/tmp/bcv-$(basename "$file")" < "$file"
        names="$names /tmp/bcv-$(basename "$file")"
    done
    "${COMPOSE[@]}" exec -T "$CA_SERVICE" sh -c \
        "L=/opt/keyfactor/ejbca/dist/ejbca.ear/lib; java -cp \"\$(ls \$L/bcprov-*.jar):\$(ls \$L/bcpkix-*.jar):\$(ls \$L/bcutil-*.jar)\" /tmp/BcVerify.java $mode $names"
}

openssl_knows() { openssl list -signature-algorithms 2>/dev/null | grep -i -q -- "$1"; }
