# SPDX-License-Identifier: LGPL-2.1-or-later
# Less common ways to set a crypto token up: slot given by number or by index,
# attributes file of the classic token, CA moved from one crypto token to
# another, and the REST API called with a client certificate.
# Sourced by scripts/suite.sh.

# hsm_slots <output file>: what the HSM tools say about the slots.
hsm_slots() {
    "${COMPOSE[@]}" run --rm -T -e HSM_LIB="$P11_LIB" --entrypoint sh hsm-init -c \
        'pkcs11-tool --module "$HSM_LIB" --list-slots' > "$1" 2>"$1.err" || { cat "$1.err"; fail "the HSM slots could not be listed"; }
}
# slot_index_of <slot label> / slot_number_of <slot label>: position in the slot list / slot identifier, in decimal.
slot_line()      { awk -v l="$1" '/^Slot [0-9]+ \(0x/ { line = $0 } /token label/ && $NF == l { print line; exit }' "$CASE_DIR/slots.txt"; }
slot_index_of()  { slot_line "$1" | sed -n 's/^Slot \([0-9]*\) .*/\1/p'; }
slot_number_of() { printf '%d' "$(slot_line "$1" | sed -n 's/^Slot [0-9]* (\(0x[0-9a-fA-F]*\)).*/\1/p')"; }

# slot_reference_case <token type> <slot label> <token name prefix>
#   a crypto token that names its slot by number, and one that names it by
#   index, reach the same HSM slot as the label does.
slot_reference_case() {
    local type="$1" label="$2" name="$3" number index reference token before
    hsm_slots "$CASE_DIR/slots.txt"
    number="$(slot_number_of "$label")"; index="$(slot_index_of "$label")"
    [[ -n "$index" ]] || fail "slot $label not found in the slot list"
    echo "slot $label: number $number, index $index"
    for reference in "SLOT_NUMBER $number" "SLOT_INDEX $index"; do
        set -- $reference
        token="$name$1"
        log "crypto token $token on $1 $2"
        before="$(hsm_private_key_count "$label")"
        # The slot already has a crypto token: CE asks for a confirmation without --forceusedslots.
        cli_pin cryptotoken create --token "$token" --pin null --autoactivate false --type "$type" \
            --lib "$P11_LIB" --slotlabeltype "$1" --slotlabel "$2" --forceusedslots
        [[ "$(token_status "$token")" == "active" ]] || fail "crypto token $token is not active"
        cli cryptotoken generatekey --token "$token" --alias "key$token" --keyspec secp256r1
        cli cryptotoken testkey --token "$token" --alias "key$token" | tee "$CASE_DIR/testkey-$1.log"
        grep -q -i "tested successfully\|test.* success" "$CASE_DIR/testkey-$1.log" || fail "the key test did not succeed"
        [[ "$(hsm_private_key_count "$label")" -eq $((before + 1)) ]] || fail "the key of $token is not in the HSM slot $label"
        cli cryptotoken removekey --token "$token" --alias "key$token"
        [[ "$(hsm_private_key_count "$label")" -eq "$before" ]] || fail "the key of $token was not removed from the HSM slot $label"
    done
    echo "slot by number and by index: both reach the slot $label"
}

# attributes_file_case <slot label> <token name>
#   classic token only. The attributes file takes "decrypt" and "unwrap" away
#   from the private keys; a key generated through the token must show it.
attributes_file_case() {
    local label="$1" token="$2" id
    to_container /tmp/suite-attributes.cfg <<'EOF'
attributes(*, CKO_PUBLIC_KEY, *) = {
  CKA_TOKEN = false
  CKA_ENCRYPT = false
  CKA_VERIFY = true
  CKA_WRAP = false
}
attributes(*, CKO_PRIVATE_KEY, *) = {
  CKA_TOKEN = true
  CKA_PRIVATE = true
  CKA_SENSITIVE = true
  CKA_EXTRACTABLE = false
  CKA_DECRYPT = false
  CKA_SIGN = true
  CKA_UNWRAP = false
}
EOF
    cli_pin cryptotoken create --token "$token" --pin null --autoactivate false --type PKCS11CryptoToken \
        --lib "$P11_LIB" --slotlabeltype SLOT_LABEL --slotlabel "$label" --attr /tmp/suite-attributes.cfg --forceusedslots
    [[ "$(token_status "$token")" == "active" ]] || fail "crypto token $token is not active"
    cli cryptotoken generatekey --token "$token" --alias attrKey --keyspec RSA2048
    cli cryptotoken testkey --token "$token" --alias attrKey | tee "$CASE_DIR/testkey.log"
    grep -q -i "tested successfully\|test.* success" "$CASE_DIR/testkey.log" || fail "the key test did not succeed"
    hsm_private_keys "$label" "$CASE_DIR/objects.txt"
    id="$(printf '%s' attrKey | od -An -tx1 | tr -d ' \n')"
    awk -v id="$id" '/^Private Key Object/ { block = "" } { block = block $0 "\n" } $1 == "ID:" && $2 == id { found = 1 } found && /Access:/ { printf "%s", block; exit }' \
        "$CASE_DIR/objects.txt" | tee "$CASE_DIR/key.txt"
    grep -q "Usage:" "$CASE_DIR/key.txt" || fail "the key attrKey was not found in the HSM slot $label"
    grep "Usage:" "$CASE_DIR/key.txt" | grep -q "sign" || fail "the key cannot sign"
    grep "Usage:" "$CASE_DIR/key.txt" | grep -q "decrypt\|unwrap" && fail "the attributes file was not applied: the key can decrypt or unwrap"
    grep -q "never extractable" "$CASE_DIR/key.txt" || fail "the key is extractable"
    cli cryptotoken removekey --token "$token" --alias attrKey
    echo "attributes file applied: the key signs, and neither decrypts nor unwraps"
}

# change_token_case <classic token the CA starts on> <slot label> <name> <key specification> <signature algorithm>
#   a CA is created on the classic token, then moved (ca changecatoken) to a
#   PKCS#11 3.2 token on the same HSM slot, and back. It must go on signing
#   with the same key: the certificates issued after each move verify with
#   the CA certificate of before.
#   Two crypto tokens on one slot share the login of the slot (PKCS#11 logs a
#   whole application in or out): deactivating one takes the other offline.
change_token_case() {
    local from="$1" label="$2" ca="$3" keyspec="$4" sigalg="$5"
    local to="${3}Target" d="$CASE_DIR" before user
    user="$(printf '%s' "$ca" | tr '[:upper:]' '[:lower:]')"
    [[ "$(token_status "$from")" == "active" ]] || cli_pin cryptotoken activate --token "$from"
    log "1. CA $ca on $from (classic token)"
    cli cryptotoken generatekey --token "$from" --alias "${ca}Key" --keyspec "$keyspec"
    init_ca "$ca" "$from" "${ca}Key" suiteDefault "$keyspec" "$sigalg" 3650
    fetch_ca_cert "$ca" "$d/ca.pem"
    mkdir -p "$d/before" "$d/after" "$d/back"
    issue_end_entity "$ca" "$user-before" "$d/before"
    openssl verify -CAfile "$d/ca.pem" "$d/before/ee.pem" >/dev/null || fail "the certificate issued before the move does not verify"
    before="$(hsm_private_key_count "$label")"

    log "2. PKCS#11 3.2 crypto token $to on the same HSM slot"
    cli_pin cryptotoken create --token "$to" --pin null --autoactivate false --type Pkcs11V32CryptoToken \
        --lib "$P11_LIB" --slotlabeltype SLOT_LABEL --slotlabel "$label" --forceusedslots
    cli_text cryptotoken listkeys --token "$to" | tee "$d/keys-target.txt"
    grep -q "${ca}Key" "$d/keys-target.txt" || fail "the new crypto token does not see the key of the CA"

    log "3. moving the CA"
    cli_text ca changecatoken --caname "$ca" --cryptotoken "$to" | tee "$d/dry-run.txt"
    grep -q "Would change" "$d/dry-run.txt" || fail "the dry run did not describe the change"
    cli_text ca changecatoken --caname "$ca" --cryptotoken "$to" --execute | tee "$d/change.txt"
    grep -q "now references crypto token '$to'" "$d/change.txt" || fail "the CA does not reference $to"

    log "4. the classic token is deactivated: the slot is logged out, the new token needs its PIN again"
    deactivate_token "$from"
    [[ "$(token_status "$from")" != "active" ]] || fail "the classic crypto token is still active"
    [[ "$(token_status "$to")" != "active" ]] || echo "note: $to stayed active after the other token of its slot was deactivated"
    [[ "$(token_status "$to")" == "active" ]] || cli_pin cryptotoken activate --token "$to"
    [[ "$(token_status "$to")" == "active" ]] || fail "the new crypto token could not be activated"

    log "5. the CA signs through the new token"
    issue_end_entity "$ca" "$user-after" "$d/after"
    openssl verify -CAfile "$d/ca.pem" "$d/after/ee.pem" >/dev/null || fail "the certificate issued after the move does not verify with the CA certificate of before"
    fetch_new_crl "$ca" "$d/ca.crl"
    openssl crl -in "$d/ca.crl" -CAfile "$d/ca.pem" -noout 2>&1 | grep -q "verify OK" || fail "the CRL made after the move does not verify"
    [[ "$(sig_alg x509 "$d/after/ee.pem")" == "$(sig_alg x509 "$d/before/ee.pem")" ]] || fail "the signature algorithm changed with the move"
    [[ "$(hsm_private_key_count "$label")" -eq "$before" ]] || fail "the move changed the number of private keys in the HSM"

    log "6. and back to the classic token"
    [[ "$(token_status "$from")" == "active" ]] || cli_pin cryptotoken activate --token "$from"
    cli_text ca changecatoken --caname "$ca" --cryptotoken "$from" --execute | tee "$d/change-back.txt"
    grep -q "now references crypto token '$from'" "$d/change-back.txt" || fail "the CA does not reference $from again"
    issue_end_entity "$ca" "$user-back" "$d/back"
    openssl verify -CAfile "$d/ca.pem" "$d/back/ee.pem" >/dev/null || fail "the certificate issued after the move back does not verify"
    echo "CA $ca moved to the PKCS#11 3.2 token and back: same key, same CA certificate, signs ($(sig_alg x509 "$d/after/ee.pem"))"
}

# v32_key_classic_case <PKCS#11 3.2 token> <slot label> <name>
#   the other direction has a limit: the classic token lists a key only when
#   the HSM also holds a certificate object for it, which the classic token
#   writes itself and the PKCS#11 3.2 token does not. A key generated by the
#   PKCS#11 3.2 token is therefore not usable from a classic token.
v32_key_classic_case() {
    local from="$1" label="$2" to="${3}Classic" alias="${3}Key"
    [[ "$(token_status "$from")" == "active" ]] || cli_pin cryptotoken activate --token "$from"
    cli cryptotoken generatekey --token "$from" --alias "$alias" --keyspec RSA2048
    cli_pin cryptotoken create --token "$to" --pin null --autoactivate false --type PKCS11CryptoToken \
        --lib "$P11_LIB" --slotlabeltype SLOT_LABEL --slotlabel "$label" --forceusedslots
    cli_text cryptotoken listkeys --token "$to" | tee "$CASE_DIR/keys.txt"
    grep -q "$alias" "$CASE_DIR/keys.txt" && fail "the classic token now lists a key made by the PKCS#11 3.2 token: update the documented limit"
    cli cryptotoken removekey --token "$from" --alias "$alias"
    echo "as documented: the classic token does not list a key generated by the PKCS#11 3.2 token"
}

# rest_call <method> <path under /ejbca/ejbca-rest-api> [curl arguments...]: prints the body, then the HTTP status on a last line.
rest_call() {
    local method="$1" path="$2"; shift 2
    "${COMPOSE[@]}" exec -T ejbca curl -sk --cert /tmp/rest-admin.pem --key /tmp/rest-admin.key \
        -X "$method" -w '\n%{http_code}\n' "$@" "https://127.0.0.1:8443/ejbca/ejbca-rest-api$path"
}
rest_status() { tail -1 "$1" | tr -d '\r'; }

# rest_client_cert_case <auto-activated crypto token> <CA name>
#   an administrator whose certificate comes from a CA held in the HSM calls
#   the REST API: lists the CAs, enrols a certificate from a request, reads
#   its status, revokes it. The container builds the trust store of its TLS
#   listener from the CAs it knows when it starts, hence the restart.
rest_client_cert_case() {
    local token="$1" ca="$2" d="$CASE_DIR" admin dn serial body
    admin="$(printf '%s' "$ca" | tr '[:upper:]' '[:lower:]')-admin"
    cli config protocols enable --name "REST Certificate Management"
    cli config protocols enable --name "REST CA Management"

    log "1. CA $ca on the HSM, and an administrator certificate issued by it"
    cli cryptotoken generatekey --token "$token" --alias "${ca}Key" --keyspec secp256r1
    init_ca "$ca" "$token" "${ca}Key" suiteDefault secp256r1 SHA256withECDSA 3650
    fetch_ca_cert "$ca" "$d/ca.pem"
    mkdir -p "$d/admin"
    issue_end_entity "$ca" "$admin" "$d/admin"
    cli roles addrolemember --role "Super Administrator Role" --caname "$ca" --with CertificateAuthenticationToken:WITH_COMMONNAME --value "$admin"
    # A throwaway key of the test administrator, in the throwaway CA container.
    to_container /tmp/rest-admin.pem < "$d/admin/ee.pem"
    to_container /tmp/rest-admin.key < "$d/admin/ee.key"

    log "2. restart, so that the TLS listener trusts the new CA"
    "${COMPOSE[@]}" restart ejbca
    wait_for_ejbca
    [[ "$(token_status "$token")" == "active" ]] || fail "the auto-activated crypto token is not active after the restart"

    log "3. GET /v1/ca"
    rest_call GET /v1/ca > "$d/ca-list.txt"
    [[ "$(rest_status "$d/ca-list.txt")" == "200" ]] || { cat "$d/ca-list.txt"; fail "GET /v1/ca answered $(rest_status "$d/ca-list.txt")"; }
    grep -q "\"name\":\"$ca\"" "$d/ca-list.txt" || fail "the CA list does not show $ca"

    log "4. POST /v1/certificate/pkcs10enroll"
    random_secret > "$d/enrol-code"
    openssl req -new -newkey rsa:2048 -nodes -keyout "$d/rest-ee.key" -subj "/CN=$admin-rest-ee" -out "$d/rest-ee.csr" 2>/dev/null
    python3 - "$d/rest-ee.csr" "$d/enrol-code" "$ca" "$admin-rest-ee" > "$d/enrol.json" <<'EOF'
import json, sys
print(json.dumps({
    "certificate_request": open(sys.argv[1]).read(),
    "certificate_profile_name": "ENDUSER",
    "end_entity_profile_name": "EMPTY",
    "certificate_authority_name": sys.argv[3],
    "username": sys.argv[4],
    "password": open(sys.argv[2]).read().strip(),
    "include_chain": False,
}))
EOF
    to_container /tmp/rest-enrol.json < "$d/enrol.json"
    rest_call POST /v1/certificate/pkcs10enroll -H 'Content-Type: application/json' --data @/tmp/rest-enrol.json > "$d/enrol.txt"
    "${COMPOSE[@]}" exec -T ejbca rm -f /tmp/rest-enrol.json
    [[ "$(rest_status "$d/enrol.txt")" == "201" ]] || { cat "$d/enrol.txt"; fail "the enrolment answered $(rest_status "$d/enrol.txt")"; }
    python3 -c 'import json,sys,base64; b=base64.b64decode(json.loads(sys.stdin.readline())["certificate"]); sys.stdout.buffer.write(b)' \
        < "$d/enrol.txt" > "$d/rest-ee.der"
    openssl x509 -inform DER -in "$d/rest-ee.der" -out "$d/rest-ee.pem" 2>/dev/null || cp "$d/rest-ee.der" "$d/rest-ee.pem"
    openssl verify -CAfile "$d/ca.pem" "$d/rest-ee.pem" >/dev/null || fail "the certificate enrolled through REST does not verify"
    serial="$(cert_serial "$d/rest-ee.pem")"
    dn="CN%3D$ca%2CO%3Dce-hsm-bridge%20suite"

    log "5. revocation status, revocation, revocation status"
    rest_call GET "/v1/certificate/$dn/$serial/revocationstatus" > "$d/status-before.txt"
    grep -q '"revoked":false' "$d/status-before.txt" || { cat "$d/status-before.txt"; fail "the new certificate is not reported as valid"; }
    rest_call PUT "/v1/certificate/$dn/$serial/revoke?reason=KEY_COMPROMISE" > "$d/revoke.txt"
    [[ "$(rest_status "$d/revoke.txt")" == "200" ]] || { cat "$d/revoke.txt"; fail "the revocation answered $(rest_status "$d/revoke.txt")"; }
    rest_call GET "/v1/certificate/$dn/$serial/revocationstatus" > "$d/status-after.txt"
    grep -q '"revoked":true' "$d/status-after.txt" || { cat "$d/status-after.txt"; fail "the certificate is not reported as revoked"; }
    fetch_new_crl "$ca" "$d/ca.crl"
    openssl crl -in "$d/ca.crl" -noout -text | grep -q -i "Serial Number: *0*$serial" || fail "the certificate revoked through REST is not in the CRL"

    log "6. a certificate from another issuer is refused"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$d/stranger.key" -subj "/CN=$admin" -days 1 -out "$d/stranger.pem" 2>/dev/null
    to_container /tmp/rest-stranger.pem < "$d/stranger.pem"
    to_container /tmp/rest-stranger.key < "$d/stranger.key"
    "${COMPOSE[@]}" exec -T ejbca curl -sk --cert /tmp/rest-stranger.pem --key /tmp/rest-stranger.key -o /dev/null -w '%{http_code}' \
        "https://127.0.0.1:8443/ejbca/ejbca-rest-api/v1/ca" > "$d/stranger.txt" || true
    [[ "$(cat "$d/stranger.txt")" != "200" ]] || fail "the REST API accepted a self-signed certificate with the administrator's name"
    "${COMPOSE[@]}" exec -T ejbca rm -f /tmp/rest-admin.key /tmp/rest-admin.pem /tmp/rest-stranger.key /tmp/rest-stranger.pem
    echo "REST with a client certificate: CA list, enrolment, status and revocation; a foreign certificate gets $(cat "$d/stranger.txt")"
}
