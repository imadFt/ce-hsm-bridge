#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# End-to-end test of the PKCS#11 3.2 crypto token with composite ML-DSA keys.
#
# Builds and starts the test environment, then, for three composite
# algorithms (ML-DSA with ECDSA, with RSA-PSS and with Ed25519):
#   generates the composite key, that is two component keys in the HSM,
#   creates a root CA on it, issues an end entity certificate and a CRL,
#   and verifies all three with Bouncy Castle inside the CA container
#   (OpenSSL does not know the composite algorithms yet).
# It then restarts the CA container, reactivates the token and signs again.
#
# Requirements on the host: see scripts/it-lib.sh.
# Usage: scripts/it-p11v32-composite.sh [--keep]     (--keep leaves the environment up)
set -euo pipefail

IT_NAME=it-p11v32-composite
# shellcheck source=scripts/it-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/it-lib.sh"
TOKEN="ItCompositeToken"
TYPE="Pkcs11V32CryptoToken"
ALGORITHMS=(MLDSA65-ECDSA-P256-SHA512 MLDSA44-RSA2048-PSS-SHA256 MLDSA65-Ed25519-SHA512)
EAR_LIB=/opt/keyfactor/ejbca/dist/ejbca.ear/lib

# verify_with_bc <directory with ca.pem, ee.pem and the CRL> <CRL file name> <algorithm>
verify_with_bc() {
    local dir="$1" crl="$2" algorithm="$3" file
    for file in ca.pem ee.pem "$crl"; do
        to_container "/tmp/verify-$file" < "$dir/$file"
    done
    "${COMPOSE[@]}" exec -T ejbca sh -c \
        "java -cp \"\$(ls $EAR_LIB/bcprov-*.jar):\$(ls $EAR_LIB/bcpkix-*.jar):\$(ls $EAR_LIB/bcutil-*.jar)\" /tmp/VerifyWithBc.java /tmp/verify-ca.pem /tmp/verify-ee.pem '/tmp/verify-$crl' '$algorithm'" \
        || fail "$algorithm: verification with Bouncy Castle failed"
}

# ---------------------------------------------------------------------------
start_environment
to_container /tmp/VerifyWithBc.java < "$ROOT/scripts/VerifyWithBc.java"

log "creating the PKCS#11 3.2 crypto token"
cli_pin cryptotoken create --token "$TOKEN" --pin null --autoactivate false \
    --type "$TYPE" --lib "$P11_LIB" --slotlabeltype SLOT_LABEL --slotlabel "$HSM_TOKEN_LABEL"
cli cryptotoken generatekey --token "$TOKEN" --alias compDefault --keyspec ML-DSA-65

index=0
for algorithm in "${ALGORITHMS[@]}"; do
    index=$((index + 1))
    ca="ItComposite${index}Root"; key="comp${index}-COMPOSITE"; dir="$WORK/$index"
    mkdir -p "$dir"

    log "[$algorithm] generating the composite key: two component keys in the HSM"
    cli cryptotoken generatekey --token "$TOKEN" --alias "$key" --keyspec "$algorithm"
    cli cryptotoken testkey --token "$TOKEN" --alias "$key"

    log "[$algorithm] creating root CA $ca"
    printf 'certSignKey %s\ncrlSignKey %s\ndefaultKey compDefault\ntestKey compDefault\n' "$key" "$key" | to_container "/tmp/catoken-$index.properties"
    cli_pin ca init --caname "$ca" --dn "CN=ce-hsm-bridge IT Composite $index Root,O=ce-hsm-bridge test" \
        --tokenName "$TOKEN" --tokenPass prompt --tokenprop "/tmp/catoken-$index.properties" \
        --keyspec "$algorithm" -s "$algorithm" -v 3650 --policy null
    cli ca getcacert --caname "$ca" -f "/tmp/$ca.pem"
    from_container "/tmp/$ca.pem" > "$dir/ca.pem"

    log "[$algorithm] issuing an end entity certificate and a CRL"
    issue_end_entity "$ca" "it-composite-$index-user" "$dir"
    fetch_new_crl "$ca" "$dir/ca.crl"

    log "[$algorithm] verifying with Bouncy Castle"
    verify_with_bc "$dir" ca.crl "$algorithm"
done

log "checking the key objects in the HSM"
list_hsm_private_keys "$WORK/hsm-objects.txt"
keys="$(grep -c "Private Key Object" "$WORK/hsm-objects.txt")"
locked="$(grep -c "always sensitive, never extractable, local" "$WORK/hsm-objects.txt")"
printf 'private keys in the HSM: %s, generated on board and never extractable: %s\n' "$keys" "$locked"
expected=$((2 * ${#ALGORITHMS[@]} + 1))
[[ "$keys" -eq "$expected" && "$locked" -eq "$expected" ]] || fail "expected $expected non-extractable private keys generated in the HSM"

log "restarting EJBCA"
"${COMPOSE[@]}" restart ejbca >/dev/null
wait_for_ejbca
to_container /tmp/VerifyWithBc.java < "$ROOT/scripts/VerifyWithBc.java"

log "reactivating the token and signing again"
cli_pin cryptotoken activate --token "$TOKEN"
fetch_new_crl ItComposite1Root "$WORK/1/ca-2.crl"
verify_with_bc "$WORK/1" ca-2.crl "${ALGORITHMS[0]}"
cmp -s "$WORK/1/ca.crl" "$WORK/1/ca-2.crl" && fail "no new CRL was issued after restart"

check_no_pin_leak

log "ALL CHECKS PASSED"
