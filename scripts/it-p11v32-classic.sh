#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# End-to-end test of the PKCS#11 3.2 crypto token with RSA, ECDSA and Ed25519
# keys, including keys that the classic PKCS#11 crypto token created.
#
# Builds and starts the test environment, then:
#   creates keys with the classic PKCS#11 crypto token and deletes that
#   crypto token from the CA, leaving its keys in the HSM;
#   creates a crypto token of the new type on the same slot, which must list
#   and use those keys, and generates RSA, EC and Ed25519 keys of its own;
#   creates a root CA per algorithm (RSA PKCS#1 on a classic-token key, ECDSA
#   on a classic-token key, RSA-PSS, ECDSA P-384 and Ed25519 on new keys),
#   issues an end entity certificate and a CRL from each, and verifies
#   everything with OpenSSL;
#   restarts the CA container, reactivates the token and signs again.
#
# Requirements on the host: see scripts/it-lib.sh.
# Usage: scripts/it-p11v32-classic.sh [--keep]     (--keep leaves the environment up)
set -euo pipefail

IT_NAME=it-p11v32-classic
# shellcheck source=scripts/it-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/it-lib.sh"
OLD_TOKEN="ItClassicToken"
TOKEN="ItV32Token"
TYPE="Pkcs11V32CryptoToken"

sigalg() { openssl "$1" -in "$2" -noout -text | sed -n 's/^ *Signature Algorithm: *//p' | head -1 | sed 's/ *$//'; }

# create_ca_and_issue <label> <signing key alias> <ca keyspec> <signature algorithm> <name OpenSSL prints for it>
create_ca_and_issue() {
    local label="$1" sign_key="$2" keyspec="$3" algorithm="$4" expected="$5"
    local ca="ItV32${label}Root" user dir="$WORK/$label" file kind
    user="it-v32-$(printf '%s' "$label" | tr '[:upper:]' '[:lower:]')-user"
    mkdir -p "$dir"

    log "[$label] creating root CA $ca on key $sign_key"
    printf 'certSignKey %s\ncrlSignKey %s\ndefaultKey %s\ntestKey %s\n' "$sign_key" "$sign_key" "$sign_key" "$sign_key" \
        | to_container "/tmp/catoken-$label.properties"
    cli_pin ca init --caname "$ca" --dn "CN=ce-hsm-bridge IT v32 $label Root,O=ce-hsm-bridge test" \
        --tokenName "$TOKEN" --tokenPass prompt --tokenprop "/tmp/catoken-$label.properties" \
        --keyspec "$keyspec" -s "$algorithm" -v 3650 --policy null
    cli ca getcacert --caname "$ca" -f "/tmp/$ca.pem"
    from_container "/tmp/$ca.pem" > "$dir/ca.pem"

    log "[$label] issuing an end entity certificate and a CRL"
    issue_end_entity "$ca" "$user" "$dir"
    fetch_new_crl "$ca" "$dir/ca.crl"

    log "[$label] verifying with OpenSSL"
    for file in ca.pem ee.pem ca.crl; do
        kind=x509; [[ "$file" == *.crl ]] && kind=crl
        [[ "$(sigalg "$kind" "$dir/$file")" == "$expected" ]] || fail "$label: $file is signed with '$(sigalg "$kind" "$dir/$file")', expected '$expected'"
    done
    openssl verify -CAfile "$dir/ca.pem" "$dir/ca.pem" >/dev/null   || fail "$label: CA certificate is not self-consistent"
    openssl verify -CAfile "$dir/ca.pem" "$dir/ee.pem"              || fail "$label: end entity certificate does not verify"
    openssl crl -in "$dir/ca.crl" -CAfile "$dir/ca.pem" -noout > "$dir/crl-verify.txt" 2>&1 || true
    grep "verify OK" "$dir/crl-verify.txt" >/dev/null || fail "$label: CRL does not verify"
    openssl verify -crl_check -CAfile "$dir/ca.pem" -CRLfile "$dir/ca.crl" "$dir/ee.pem" >/dev/null \
        || fail "$label: certificate does not verify against the CRL"
    echo "[$label] CA, end entity and CRL signed with: $expected"
}

# ---------------------------------------------------------------------------
start_environment

log "creating keys with the classic PKCS#11 crypto token"
cli_pin cryptotoken create --token "$OLD_TOKEN" --pin null --autoactivate false \
    --type PKCS11CryptoToken --lib "$P11_LIB" --slotlabeltype SLOT_LABEL --slotlabel "$HSM_TOKEN_LABEL"
cli cryptotoken generatekey --token "$OLD_TOKEN" --alias legacyRsa --keyspec RSA2048
cli cryptotoken generatekey --token "$OLD_TOKEN" --alias legacyEc --keyspec secp256r1

log "deleting the classic crypto token from the CA; its keys stay in the HSM"
cli cryptotoken delete --token "$OLD_TOKEN"
cli cryptotoken list > "$WORK/tokens.txt"
if grep "$OLD_TOKEN" "$WORK/tokens.txt" >/dev/null; then fail "the classic crypto token was not deleted"; fi

log "creating the PKCS#11 3.2 crypto token on the same slot"
cli_pin cryptotoken create --token "$TOKEN" --pin null --autoactivate false \
    --type "$TYPE" --lib "$P11_LIB" --slotlabeltype SLOT_LABEL --slotlabel "$HSM_TOKEN_LABEL"
cli cryptotoken list > "$WORK/tokens.txt"
grep "$TOKEN" "$WORK/tokens.txt" | grep "$TYPE" >/dev/null || fail "crypto token was not created as $TYPE"

log "the new crypto token must list and use the keys of the classic one"
cli cryptotoken listkeys --token "$TOKEN" > "$WORK/keys.txt"
for alias in legacyRsa legacyEc; do
    grep "$alias" "$WORK/keys.txt" >/dev/null || fail "key $alias of the classic crypto token is not listed"
    cli cryptotoken testkey --token "$TOKEN" --alias "$alias"
done

log "generating RSA, EC and Ed25519 keys with the new crypto token"
cli cryptotoken generatekey --token "$TOKEN" --alias newRsa --keyspec RSA3072
cli cryptotoken generatekey --token "$TOKEN" --alias newEc --keyspec secp384r1
cli cryptotoken generatekey --token "$TOKEN" --alias newEd --keyspec Ed25519
for alias in newRsa newEc newEd; do
    cli cryptotoken testkey --token "$TOKEN" --alias "$alias"
done
cli cryptotoken generatekey --token "$TOKEN" --alias tooSmall --keyspec RSA1024 > "$WORK/too-small.txt" 2>&1 || true
cli cryptotoken listkeys --token "$TOKEN" > "$WORK/keys.txt"
if grep tooSmall "$WORK/keys.txt" >/dev/null; then fail "a 1024-bit RSA key was generated"; fi

create_ca_and_issue LegacyRsa legacyRsa RSA2048   SHA256WithRSA        sha256WithRSAEncryption
create_ca_and_issue LegacyEc  legacyEc  secp256r1 SHA256withECDSA      ecdsa-with-SHA256
create_ca_and_issue Pss       newRsa    RSA3072   SHA256withRSAandMGF1 rsassaPss
create_ca_and_issue Ec384     newEc     secp384r1 SHA384withECDSA      ecdsa-with-SHA384
create_ca_and_issue Ed25519   newEd     Ed25519   Ed25519              ED25519

log "checking the key objects in the HSM"
list_hsm_private_keys "$WORK/hsm-objects.txt"
keys="$(grep -c "Private Key Object" "$WORK/hsm-objects.txt")"
locked="$(grep -c "always sensitive, never extractable, local" "$WORK/hsm-objects.txt")"
printf 'private keys in the HSM: %s, generated on board and never extractable: %s\n' "$keys" "$locked"
[[ "$keys" -eq 5 && "$locked" -eq 5 ]] || fail "expected 5 non-extractable private keys generated in the HSM"

log "restarting EJBCA"
"${COMPOSE[@]}" restart ejbca >/dev/null
wait_for_ejbca

log "reactivating the token and signing again with a classic-token key and a new key"
cli_pin cryptotoken activate --token "$TOKEN"
for label in LegacyRsa Ed25519; do
    fetch_new_crl "ItV32${label}Root" "$WORK/$label/ca-2.crl"
    openssl crl -in "$WORK/$label/ca-2.crl" -CAfile "$WORK/$label/ca.pem" -noout > "$WORK/$label/crl-verify-2.txt" 2>&1 || true
    grep "verify OK" "$WORK/$label/crl-verify-2.txt" >/dev/null || fail "$label: CRL issued after restart does not verify"
    n1="$(openssl crl -in "$WORK/$label/ca.crl" -noout -crlnumber)"; n2="$(openssl crl -in "$WORK/$label/ca-2.crl" -noout -crlnumber)"
    [[ "$n1" != "$n2" ]] || fail "$label: no new CRL was issued after restart"
done

check_no_pin_leak

log "ALL CHECKS PASSED"
