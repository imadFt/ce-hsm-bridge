#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# End-to-end test of the PKCS#11 crypto token against SoftHSM2.
#
# Builds and starts the test environment, then, for RSA and for ECDSA:
#   creates keys in the HSM, creates a root CA on them, issues an end entity
#   certificate, creates a CRL, and verifies everything with OpenSSL.
# It then restarts the CA container to prove that it starts with a PKCS#11
# crypto token in the database, reactivates the token and signs again.
#
# Requirements on the host: see scripts/it-lib.sh.
# Usage: scripts/it-pkcs11.sh [--keep]     (--keep leaves the environment up)
set -euo pipefail

IT_NAME=it-pkcs11
# shellcheck source=scripts/it-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/it-lib.sh"
TOKEN="ItHsmToken"

# create_ca <label> <key spec for generatekey> <signature algorithm> <ca keyspec>
create_ca_and_issue() {
    local label="$1" keyspec="$2" sigalg="$3"
    local ca="It${label}Root" sign_key="sign${label}" user
    user="it-$(printf '%s' "$label" | tr '[:upper:]' '[:lower:]')-user"
    local dir="$WORK/$label"
    mkdir -p "$dir"

    log "[$label] generating CA signing key in the HSM"
    cli cryptotoken generatekey --token "$TOKEN" --alias "$sign_key" --keyspec "$keyspec"

    log "[$label] creating root CA $ca"
    printf 'certSignKey %s\ncrlSignKey %s\ndefaultKey itDefaultKey\ntestKey itTestKey\n' "$sign_key" "$sign_key" \
        | to_container "/tmp/catoken-$label.properties"
    cli_pin ca init --caname "$ca" --dn "CN=ce-hsm-bridge IT $label Root,O=ce-hsm-bridge test" \
        --tokenName "$TOKEN" --tokenPass prompt --tokenprop "/tmp/catoken-$label.properties" \
        --keyspec "$keyspec" --keytype "${4}" -s "$sigalg" -v 3650 --policy null
    cli ca getcacert --caname "$ca" -f "/tmp/$ca.pem"
    from_container "/tmp/$ca.pem" > "$dir/ca.pem"

    log "[$label] issuing an end entity certificate"
    issue_end_entity "$ca" "$user" "$dir"

    log "[$label] creating a CRL"
    fetch_new_crl "$ca" "$dir/ca.crl"

    log "[$label] verifying with OpenSSL"
    openssl verify -CAfile "$dir/ca.pem" "$dir/ca.pem" >/dev/null   || fail "$label: CA certificate is not self-consistent"
    openssl verify -CAfile "$dir/ca.pem" "$dir/ee.pem"              || fail "$label: end entity certificate does not verify"
    openssl crl -in "$dir/ca.crl" -CAfile "$dir/ca.pem" -noout 2>&1 | grep -q "verify OK" || fail "$label: CRL does not verify"
    openssl verify -crl_check -CAfile "$dir/ca.pem" -CRLfile "$dir/ca.crl" "$dir/ee.pem" >/dev/null \
        || fail "$label: certificate does not verify against the CRL"
    openssl x509 -in "$dir/ee.pem" -noout -text | grep -i "Signature Algorithm" | head -1
}

# ---------------------------------------------------------------------------
start_environment

log "creating the PKCS#11 crypto token"
cli_pin cryptotoken create --token "$TOKEN" --pin null --autoactivate false \
    --type PKCS11CryptoToken --lib "$P11_LIB" --slotlabeltype SLOT_LABEL --slotlabel "$HSM_TOKEN_LABEL"
cli cryptotoken list | grep "$TOKEN" | grep -q "PKCS11CryptoToken" || fail "crypto token was not created as PKCS11CryptoToken"

log "generating shared keys in the HSM"
cli cryptotoken generatekey --token "$TOKEN" --alias itDefaultKey --keyspec RSA2048
cli cryptotoken generatekey --token "$TOKEN" --alias itTestKey --keyspec secp256r1

create_ca_and_issue Rsa   RSA2048   SHA256WithRSA   RSA
create_ca_and_issue Ecdsa secp256r1 SHA256withECDSA ECDSA

log "checking that the private keys are in the HSM and not exportable"
list_hsm_private_keys "$WORK/hsm-objects.txt"
# The SunPKCS11 key store records the alias in CKA_ID, shown here in hexadecimal.
for alias in signRsa signEcdsa itDefaultKey itTestKey; do
    id="$(printf '%s' "$alias" | od -An -tx1 | tr -d ' \n')"
    grep -q "ID: *$id\$" "$WORK/hsm-objects.txt" || fail "private key $alias not found in the HSM"
done
keys="$(grep -c "Private Key Object" "$WORK/hsm-objects.txt")"
locked="$(grep -c "always sensitive, never extractable, local" "$WORK/hsm-objects.txt")"
printf 'private keys in the HSM: %s, generated on board and never extractable: %s\n' "$keys" "$locked"
[[ "$keys" -eq 4 && "$locked" -eq 4 ]] || fail "expected 4 non-extractable private keys generated in the HSM"

log "restarting EJBCA with a PKCS#11 crypto token in the database"
"${COMPOSE[@]}" restart ejbca >/dev/null
wait_for_ejbca
[[ "$("${COMPOSE[@]}" logs ejbca 2>/dev/null | grep -c "does not support HSM crypto tokens")" -eq 0 ]] || fail "startup block is still active"
cli cryptotoken list | grep "$TOKEN" | grep -q "PKCS11CryptoToken" || fail "crypto token missing after restart"

log "reactivating the token and signing again"
cli_pin cryptotoken activate --token "$TOKEN"
fetch_new_crl ItRsaRoot "$WORK/Rsa/ca-2.crl"
openssl crl -in "$WORK/Rsa/ca-2.crl" -CAfile "$WORK/Rsa/ca.pem" -noout 2>&1 | grep -q "verify OK" || fail "CRL issued after restart does not verify"
n1="$(openssl crl -in "$WORK/Rsa/ca.crl" -noout -crlnumber)"; n2="$(openssl crl -in "$WORK/Rsa/ca-2.crl" -noout -crlnumber)"
[[ "$n1" != "$n2" ]] || fail "no new CRL was issued after restart"

check_no_pin_leak

log "ALL CHECKS PASSED"
