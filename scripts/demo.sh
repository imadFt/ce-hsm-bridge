#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# One-command demo: CE + ce-hsm-bridge + a software HSM (SoftHSM2), with a
# root CA and a subordinate CA in ECDSA and in ML-DSA. All CA keys are
# generated in the HSM through the PKCS#11 3.2 crypto token.
#
#   scripts/demo.sh          build, start, create the CAs, verify, leave it running
#   scripts/demo.sh down     stop the demo and delete its data
#
# The HSM PINs are random, generated at each start in .work/demo/secrets
# (ignored by git). The software HSM makes this a demo, not a deployment.
#
# Requirements on the host: docker (with compose), openssl, python3, curl.
# OpenSSL 3.5 or later is needed to verify the ML-DSA chain; with an older
# one that verification is skipped and reported.
set -euo pipefail

IT_NAME=demo
IT_COMPOSE_FILE=compose.demo.yaml
# shellcheck source=scripts/it-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/it-lib.sh"
export HSM_TOKEN_LABEL="ce-hsm-bridge-demo"
TOKEN="DemoHsmToken"
OUT="$WORK/out"

if [[ "${1:-}" == "down" ]]; then
    exit 0      # the exit handler of it-lib.sh stops the environment and deletes its data
fi
[[ $# -eq 0 ]] || { echo "usage: demo.sh [down]" >&2; KEEP=1; exit 2; }
KEEP=1          # leave the demo running, also when a step fails, so that it can be inspected

HAVE_MLDSA=1
openssl list -signature-algorithms 2>/dev/null | grep -i "ML-DSA-65" >/dev/null || HAVE_MLDSA=0

sigalg() { openssl x509 -in "$1" -noout -text | sed -n 's/^ *Signature Algorithm: *//p' | head -1; }

# Creates a root CA and a subordinate CA on new HSM keys, issues an end entity
# certificate from the subordinate CA and a CRL from both.
# create_hierarchy <label> <key specification> <signature algorithm> [extra "ca init" arguments]
create_hierarchy() {
    local label="$1" keyspec="$2" sigalg="$3"; shift 3
    local root="Demo${label}Root" sub="Demo${label}Sub" dir="$OUT/$label" lower root_id
    lower="$(printf '%s' "$label" | tr '[:upper:]' '[:lower:]')"
    mkdir -p "$dir"

    log "[$label] generating the CA keys in the HSM ($keyspec)"
    cli cryptotoken generatekey --token "$TOKEN" --alias "${lower}RootSign" --keyspec "$keyspec" >/dev/null
    cli cryptotoken generatekey --token "$TOKEN" --alias "${lower}SubSign"  --keyspec "$keyspec" >/dev/null

    log "[$label] creating the root CA $root and the subordinate CA $sub"
    printf 'certSignKey %sRootSign\ncrlSignKey %sRootSign\ndefaultKey demoDefault\ntestKey demoDefault\n' "$lower" "$lower" \
        | to_container "/tmp/catoken-$lower-root.properties"
    cli_pin ca init --caname "$root" --dn "CN=ce-hsm-bridge demo $label Root,O=ce-hsm-bridge demo" \
        --tokenName "$TOKEN" --tokenPass prompt --tokenprop "/tmp/catoken-$lower-root.properties" \
        --keyspec "$keyspec" -s "$sigalg" -v 3650 --policy null "$@" > "$dir/root-init.log" 2>&1 \
        || { cat "$dir/root-init.log"; fail "$label: the root CA could not be created"; }
    root_id="$(sed -n 's/.*CAId for created CA: *\(-\{0,1\}[0-9]*\).*/\1/p' "$dir/root-init.log" | tr -d '\r' | head -1)"
    [[ -n "$root_id" ]] || { cat "$dir/root-init.log"; fail "$label: could not read the id of the root CA"; }
    printf 'certSignKey %sSubSign\ncrlSignKey %sSubSign\ndefaultKey demoDefault\ntestKey demoDefault\n' "$lower" "$lower" \
        | to_container "/tmp/catoken-$lower-sub.properties"
    cli_pin ca init --caname "$sub" --dn "CN=ce-hsm-bridge demo $label Sub,O=ce-hsm-bridge demo" \
        --tokenName "$TOKEN" --tokenPass prompt --tokenprop "/tmp/catoken-$lower-sub.properties" \
        --keyspec "$keyspec" -s "$sigalg" -v 1825 --policy null --signedby "$root_id" "$@" > "$dir/sub-init.log" 2>&1 \
        || { cat "$dir/sub-init.log"; fail "$label: the subordinate CA could not be created"; }
    cli ca getcacert --caname "$root" -f "/tmp/$root.pem" >/dev/null; from_container "/tmp/$root.pem" > "$dir/root.pem"
    cli ca getcacert --caname "$sub"  -f "/tmp/$sub.pem"  >/dev/null; from_container "/tmp/$sub.pem"  > "$dir/sub.pem"

    log "[$label] issuing an end entity certificate and CRLs"
    issue_end_entity "$sub" "demo-$lower-user" "$dir" >/dev/null 2>&1 || fail "$label: the end entity certificate could not be issued"
    fetch_new_crl "$root" "$dir/root.crl" >/dev/null
    fetch_new_crl "$sub"  "$dir/sub.crl"  >/dev/null
    rm -f "$dir/enrol-code"
}

# verify_hierarchy <label>
verify_hierarchy() {
    local dir="$OUT/$1"
    cat "$dir/root.crl" "$dir/sub.crl" > "$dir/crls.pem"
    openssl verify -crl_check_all -CAfile "$dir/root.pem" -untrusted "$dir/sub.pem" -CRLfile "$dir/crls.pem" "$dir/ee.pem" >/dev/null \
        || fail "$1: the chain does not verify with OpenSSL"
    printf '%-8s root: %s, subordinate: %s, end entity: %s -- chain and CRLs verified by OpenSSL\n' \
        "$1" "$(sigalg "$dir/root.pem")" "$(sigalg "$dir/sub.pem")" "$(sigalg "$dir/ee.pem")"
}

# ---------------------------------------------------------------------------
start_environment
mkdir -p "$OUT"

log "creating the PKCS#11 3.2 crypto token on the software HSM"
cli_pin cryptotoken create --token "$TOKEN" --pin null --autoactivate false \
    --type Pkcs11V32CryptoToken --lib "$P11_LIB" --slotlabeltype SLOT_LABEL --slotlabel "$HSM_TOKEN_LABEL" >/dev/null
cli cryptotoken list | grep "$TOKEN" | grep -q "Pkcs11V32CryptoToken" || fail "the crypto token was not created"
cli cryptotoken generatekey --token "$TOKEN" --alias demoDefault --keyspec secp256r1 >/dev/null

create_hierarchy Ecdsa secp256r1 SHA256withECDSA --keytype ECDSA
create_hierarchy MlDsa ML-DSA-65 ML-DSA-65

log "verifying"
verify_hierarchy Ecdsa
if [[ $HAVE_MLDSA -eq 1 ]]; then
    verify_hierarchy MlDsa
else
    echo "MlDsa    NOT verified: the host OpenSSL ($(openssl version)) does not know ML-DSA; 3.5 or later is needed"
fi
list_hsm_private_keys "$WORK/hsm-objects.txt"
printf 'private keys in the HSM: %s, generated on board and never extractable: %s\n' \
    "$(grep -c "Private Key Object" "$WORK/hsm-objects.txt")" "$(grep -c "always sensitive, never extractable, local" "$WORK/hsm-objects.txt")"

cat <<END

The demo is running.
  administration pages    https://127.0.0.1:${EJBCA_HTTPS_PORT:-18443}/ejbca/adminweb/
                          (test certificate: the browser warns; no login: reachable from this machine only)
  certificates and CRLs   .work/demo/out/
  list the CAs            docker compose -p ce-hsm-bridge-demo exec ejbca /opt/keyfactor/bin/ejbca.sh ca listcas
  stop and delete         scripts/demo.sh down
END
