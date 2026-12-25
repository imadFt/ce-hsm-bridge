#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# End-to-end test of the PKCS#11 3.2 crypto token with ML-DSA and SLH-DSA keys.
#
# Builds and starts the test environment, then:
#   creates a crypto token of the new type, generates keys in the HSM,
#   creates an ML-DSA-65 root CA and an ML-DSA-44 subordinate CA on them,
#   issues an end entity certificate and CRLs, and verifies the whole chain
#   with OpenSSL (3.5 or later, which knows ML-DSA and SLH-DSA);
#   then does the same with an SLH-DSA-SHA2-128s root CA.
# It then restarts the CA container, reactivates the token and signs again.
#
# Requirements on the host: see scripts/it-lib.sh.
# Usage: scripts/it-p11v32.sh [--keep]     (--keep leaves the environment up)
set -euo pipefail

IT_NAME=it-p11v32
# shellcheck source=scripts/it-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/it-lib.sh"
TOKEN="ItPqcToken"
TYPE="Pkcs11V32CryptoToken"
ROOT_CA="ItMlDsaRoot"
SUB_CA="ItMlDsaSub"
SLH_CA="ItSlhDsaRoot"
SLH_ALG="SLH-DSA-SHA2-128S"

for algorithm in ML-DSA-65 SLH-DSA-SHA2-128s; do
    if ! openssl list -signature-algorithms 2>/dev/null | grep -i "$algorithm" >/dev/null; then
        fail "the host OpenSSL ($(openssl version)) does not know $algorithm; 3.5 or later is needed to verify"
    fi
done

# ---------------------------------------------------------------------------
start_environment

"${COMPOSE[@]}" logs ejbca > "$WORK/startup.log" 2>&1
grep -q "Registered external PKCS#11 crypto token" "$WORK/startup.log" \
    || fail "the new crypto token type was not registered at startup"

log "creating the PKCS#11 3.2 crypto token"
cli_pin cryptotoken create --token "$TOKEN" --pin null --autoactivate false \
    --type "$TYPE" --lib "$P11_LIB" --slotlabeltype SLOT_LABEL --slotlabel "$HSM_TOKEN_LABEL"
cli cryptotoken list | grep "$TOKEN" | grep -q "$TYPE" || fail "crypto token was not created as $TYPE"

log "generating ML-DSA keys in the HSM"
cli cryptotoken generatekey --token "$TOKEN" --alias rootSign --keyspec ML-DSA-65
cli cryptotoken generatekey --token "$TOKEN" --alias subSign --keyspec ML-DSA-44
cli cryptotoken generatekey --token "$TOKEN" --alias pqcDefault --keyspec ML-DSA-87
cli cryptotoken testkey --token "$TOKEN" --alias rootSign

log "generating an SLH-DSA key in the HSM"
cli cryptotoken generatekey --token "$TOKEN" --alias slhSign --keyspec "$SLH_ALG"
cli cryptotoken testkey --token "$TOKEN" --alias slhSign
log "creating the ML-DSA-65 root CA"
mkdir -p "$WORK/root" "$WORK/sub"
printf 'certSignKey rootSign\ncrlSignKey rootSign\ndefaultKey pqcDefault\ntestKey pqcDefault\n' | to_container /tmp/catoken-root.properties
cli_pin ca init --caname "$ROOT_CA" --dn "CN=ce-hsm-bridge IT ML-DSA Root,O=ce-hsm-bridge test" \
    --tokenName "$TOKEN" --tokenPass prompt --tokenprop /tmp/catoken-root.properties \
    --keyspec ML-DSA-65 -s ML-DSA-65 -v 3650 --policy null | tee "$WORK/root/init.log"
root_id="$(sed -n 's/.*CAId for created CA: *\(-\{0,1\}[0-9]*\).*/\1/p' "$WORK/root/init.log" | tr -d '\r' | head -1)"
[[ -n "$root_id" ]] || fail "could not read the id of the root CA"
cli ca getcacert --caname "$ROOT_CA" -f "/tmp/$ROOT_CA.pem"
from_container "/tmp/$ROOT_CA.pem" > "$WORK/root/ca.pem"

log "creating the ML-DSA-44 subordinate CA, signed by the root"
printf 'certSignKey subSign\ncrlSignKey subSign\ndefaultKey pqcDefault\ntestKey pqcDefault\n' | to_container /tmp/catoken-sub.properties
cli_pin ca init --caname "$SUB_CA" --dn "CN=ce-hsm-bridge IT ML-DSA Sub,O=ce-hsm-bridge test" \
    --tokenName "$TOKEN" --tokenPass prompt --tokenprop /tmp/catoken-sub.properties \
    --keyspec ML-DSA-44 -s ML-DSA-44 -v 1825 --policy null --signedby "$root_id"
cli ca getcacert --caname "$SUB_CA" -f "/tmp/$SUB_CA.pem"
from_container "/tmp/$SUB_CA.pem" > "$WORK/sub/ca.pem"

log "issuing an end entity certificate from the subordinate CA"
issue_end_entity "$SUB_CA" it-mldsa-user "$WORK/sub"

log "creating CRLs"
fetch_new_crl "$ROOT_CA" "$WORK/root/ca.crl"
fetch_new_crl "$SUB_CA" "$WORK/sub/ca.crl"

log "verifying with OpenSSL"
sigalg() { openssl "$1" -in "$2" -noout -text | sed -n 's/^ *Signature Algorithm: *//p' | head -1; }
[[ "$(sigalg x509 "$WORK/root/ca.pem")" == "ML-DSA-65" ]] || fail "root CA certificate is not signed with ML-DSA-65"
[[ "$(sigalg x509 "$WORK/sub/ca.pem")"  == "ML-DSA-65" ]] || fail "subordinate CA certificate is not signed with ML-DSA-65"
[[ "$(sigalg x509 "$WORK/sub/ee.pem")"  == "ML-DSA-44" ]] || fail "end entity certificate is not signed with ML-DSA-44"
[[ "$(sigalg crl  "$WORK/root/ca.crl")" == "ML-DSA-65" ]] || fail "root CRL is not signed with ML-DSA-65"
[[ "$(sigalg crl  "$WORK/sub/ca.crl")"  == "ML-DSA-44" ]] || fail "subordinate CRL is not signed with ML-DSA-44"
openssl verify -CAfile "$WORK/root/ca.pem" "$WORK/root/ca.pem" >/dev/null || fail "root CA certificate is not self-consistent"
openssl verify -CAfile "$WORK/root/ca.pem" "$WORK/sub/ca.pem"              || fail "subordinate CA certificate does not verify"
openssl verify -CAfile "$WORK/root/ca.pem" -untrusted "$WORK/sub/ca.pem" "$WORK/sub/ee.pem" || fail "end entity certificate does not verify"
openssl crl -in "$WORK/root/ca.crl" -CAfile "$WORK/root/ca.pem" -noout 2>&1 | grep -q "verify OK" || fail "root CRL does not verify"
cat "$WORK/root/ca.pem" "$WORK/sub/ca.pem" > "$WORK/chain.pem"
openssl crl -in "$WORK/sub/ca.crl" -CAfile "$WORK/chain.pem" -noout 2>&1 | grep -q "verify OK" || fail "subordinate CRL does not verify"
cat "$WORK/root/ca.crl" "$WORK/sub/ca.crl" > "$WORK/crls.pem"
openssl verify -crl_check_all -CAfile "$WORK/root/ca.pem" -untrusted "$WORK/sub/ca.pem" -CRLfile "$WORK/crls.pem" "$WORK/sub/ee.pem" >/dev/null \
    || fail "the chain does not verify against the CRLs"
echo "root: $(sigalg x509 "$WORK/root/ca.pem"), sub: $(sigalg x509 "$WORK/sub/ca.pem"), end entity: $(sigalg x509 "$WORK/sub/ee.pem")"

log "creating the $SLH_ALG root CA"
mkdir -p "$WORK/slh"
printf 'certSignKey slhSign\ncrlSignKey slhSign\ndefaultKey pqcDefault\ntestKey pqcDefault\n' | to_container /tmp/catoken-slh.properties
cli_pin ca init --caname "$SLH_CA" --dn "CN=ce-hsm-bridge IT SLH-DSA Root,O=ce-hsm-bridge test" \
    --tokenName "$TOKEN" --tokenPass prompt --tokenprop /tmp/catoken-slh.properties \
    --keyspec "$SLH_ALG" -s "$SLH_ALG" -v 3650 --policy null
cli ca getcacert --caname "$SLH_CA" -f "/tmp/$SLH_CA.pem"
from_container "/tmp/$SLH_CA.pem" > "$WORK/slh/ca.pem"

log "issuing an end entity certificate and a CRL from the SLH-DSA CA"
issue_end_entity "$SLH_CA" it-slhdsa-user "$WORK/slh"
fetch_new_crl "$SLH_CA" "$WORK/slh/ca.crl"

log "verifying the SLH-DSA CA with OpenSSL"
check_slh() {
    [[ "$(sigalg "$1" "$2" | tr '[:lower:]' '[:upper:]')" == "$SLH_ALG" ]] || fail "$(basename "$2") is not signed with $SLH_ALG"
}
check_slh x509 "$WORK/slh/ca.pem"
check_slh x509 "$WORK/slh/ee.pem"
check_slh crl "$WORK/slh/ca.crl"
openssl verify -CAfile "$WORK/slh/ca.pem" "$WORK/slh/ca.pem" >/dev/null || fail "SLH-DSA CA certificate is not self-consistent"
openssl verify -CAfile "$WORK/slh/ca.pem" "$WORK/slh/ee.pem"              || fail "SLH-DSA end entity certificate does not verify"
openssl crl -in "$WORK/slh/ca.crl" -CAfile "$WORK/slh/ca.pem" -noout 2>&1 | grep "verify OK" >/dev/null || fail "SLH-DSA CRL does not verify"
openssl verify -crl_check -CAfile "$WORK/slh/ca.pem" -CRLfile "$WORK/slh/ca.crl" "$WORK/slh/ee.pem" >/dev/null \
    || fail "the SLH-DSA certificate does not verify against the CRL"
echo "SLH-DSA root and end entity: $(sigalg x509 "$WORK/slh/ee.pem")"

log "checking the key objects in the HSM"
list_hsm_private_keys "$WORK/hsm-objects.txt"
for alias in rootSign subSign pqcDefault slhSign; do
    id="$(printf '%s' "$alias" | od -An -tx1 | tr -d ' \n')"
    grep -q "ID: *$id\$" "$WORK/hsm-objects.txt" || fail "private key $alias not found in the HSM"
done
keys="$(grep -c "Private Key Object" "$WORK/hsm-objects.txt")"
locked="$(grep -c "always sensitive, never extractable, local" "$WORK/hsm-objects.txt")"
printf 'private keys in the HSM: %s, generated on board and never extractable: %s\n' "$keys" "$locked"
[[ "$keys" -eq 4 && "$locked" -eq 4 ]] || fail "expected 4 non-extractable private keys generated in the HSM"

log "restarting EJBCA with a PKCS#11 3.2 crypto token in the database"
"${COMPOSE[@]}" restart ejbca >/dev/null
wait_for_ejbca
cli cryptotoken list | grep "$TOKEN" | grep -q "$TYPE" || fail "crypto token missing after restart"
if cli ca createcrl --caname "$SUB_CA" >/dev/null 2>&1; then
    fetch_new_crl "$SUB_CA" "$WORK/sub/ca-offline.crl" 2>/dev/null || true
    n0="$(openssl crl -in "$WORK/sub/ca.crl" -noout -crlnumber)"
    n9="$(openssl crl -in "$WORK/sub/ca-offline.crl" -noout -crlnumber 2>/dev/null || echo "$n0")"
    [[ "$n0" == "$n9" ]] || fail "a CRL was signed although the token had not been activated after the restart"
fi

log "reactivating the token and signing again"
cli_pin cryptotoken activate --token "$TOKEN"
fetch_new_crl "$SUB_CA" "$WORK/sub/ca-2.crl"
openssl crl -in "$WORK/sub/ca-2.crl" -CAfile "$WORK/chain.pem" -noout 2>&1 | grep -q "verify OK" || fail "CRL issued after restart does not verify"
n1="$(openssl crl -in "$WORK/sub/ca.crl" -noout -crlnumber)"; n2="$(openssl crl -in "$WORK/sub/ca-2.crl" -noout -crlnumber)"
[[ "$n1" != "$n2" ]] || fail "no new CRL was issued after restart"

check_no_pin_leak

log "ALL CHECKS PASSED"
