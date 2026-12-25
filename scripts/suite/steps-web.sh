# SPDX-License-Identifier: LGPL-2.1-or-later
# The interfaces of CE other than the command line, with HSM crypto tokens behind them:
# the administration pages, the public distribution of CRLs and CA certificates,
# and the REST API. Sourced by scripts/suite.sh.
#
# The test environments run CE in its "simple" TLS mode: the administration
# pages are open on the HTTPS port of the container, without client
# certificates. The pages are read, not driven, except by web_create_token. The REST
# API wants a client certificate or an OAuth token for anything but its status,
# so only its availability and its refusal of anonymous calls are checked.

# admin_page <path under /ejbca/adminweb/>: the page, fetched from inside the CA container.
admin_page() {
    "${COMPOSE[@]}" exec -T ejbca curl -sk --fail "https://127.0.0.1:8443/ejbca/adminweb/$1"
}
token_id() { cli cryptotoken list 2>&1 | sed -n "s/^.*\"$1\" (\\([-0-9]*\\)).*\$/\\1/p" | head -1; }

# web_token_pages <token> <type> <an alias on it>
web_token_pages() {
    local token="$1" type="$2" alias="$3" id d="$CASE_DIR"
    admin_page cryptotoken/cryptotokens.xhtml > "$d/list.html"
    tr '\n' ' ' < "$d/list.html" | sed 's/<tr/\n<tr/g' | grep ">$token<" | sed 's/<[^>]*>/|/g' | tr -s '| ' | cut -d'$' -f1 > "$d/row.txt"
    cat "$d/row.txt"
    [[ -s "$d/row.txt" ]] || fail "the crypto token is not in the list of the administration pages"
    grep -q "PKCS#11" "$d/row.txt" || fail "the crypto token is not shown as a PKCS#11 token"

    id="$(token_id "$token")"
    admin_page "cryptotoken/cryptotoken.xhtml?cryptoTokenId=$id&ref=cryptotokens" > "$d/token.html"
    grep -q "$type" "$d/token.html" || fail "the page of the crypto token does not show its type $type"
    grep -q ">$alias<" "$d/token.html" || fail "the page of the crypto token does not list the key $alias"
    echo "administration pages: $token listed, its page shows type $type and key $alias"
}

# The form that creates a crypto token offers both HSM token types.
web_token_types() {
    admin_page "cryptotoken/cryptotoken.xhtml?cryptoTokenId=0&ref=cryptotokens" | grep -o '<option value="[^"]*CryptoToken"[^>]*>[^<]*' | tee "$CASE_DIR/types.txt"
    grep -q 'value="PKCS11CryptoToken"' "$CASE_DIR/types.txt" || fail "the classic PKCS#11 type is not offered"
    grep -q 'value="Pkcs11V32CryptoToken"' "$CASE_DIR/types.txt" || fail "the PKCS#11 3.2 type is not offered"
}

# web_distribution <life cycle case>: the CRL and the CA certificate served over HTTP are the HSM-signed ones.
web_distribution() {
    local from d="$CASE_DIR" dn url="http://127.0.0.1:${EJBCA_HTTP_PORT}/ejbca/publicweb/webdist/certdist"
    from="$(case_dir_of "$1")"
    [[ -s "$from/ocsp/issuer.pem" ]] || skip "its life cycle case did not complete"
    dn="$(openssl x509 -in "$from/ocsp/issuer.pem" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')"
    curl -s --fail -G --data-urlencode "cmd=crl" --data-urlencode "issuer=$dn" -o "$d/ca.crl.der" "$url" || fail "the CRL is not served"
    curl -s --fail -G --data-urlencode "cmd=cacert" --data-urlencode "issuer=$dn" --data-urlencode "level=0" -o "$d/ca.pem" "$url" || fail "the CA certificate is not served"
    cmp -s <(openssl x509 -in "$d/ca.pem" -outform DER) <(openssl x509 -in "$from/ocsp/issuer.pem" -outform DER) \
        || fail "the CA certificate served over HTTP is not the current one"
    openssl crl -inform DER -in "$d/ca.crl.der" -out "$d/sub.crl"
    cp "$from/root.pem" "$from/root.crl" "$from/ocsp/good/ee.pem" "$d/"
    verify_chain "$d" "$d/ca.pem" false "$2"
    echo "served over HTTP: CA certificate and CRL of $dn"
}

web_rest() {
    local base="https://127.0.0.1:8443/ejbca/ejbca-rest-api/v1"
    cli config protocols enable --name "REST Certificate Management"
    cli config protocols enable --name "REST CA Management"
    "${COMPOSE[@]}" exec -T ejbca curl -sk "$base/certificate/status" | tee "$CASE_DIR/status.json"; echo
    grep -q '"status":"OK"' "$CASE_DIR/status.json" || fail "the REST API does not answer"
    "${COMPOSE[@]}" exec -T ejbca curl -sk -o /dev/null -w '%{http_code}' "$base/ca" > "$CASE_DIR/anonymous.txt"
    [[ "$(cat "$CASE_DIR/anonymous.txt")" == "403" ]] || fail "the REST API answered $(cat "$CASE_DIR/anonymous.txt") to a call without credentials"
    echo "REST API: up, and closed to calls without a client certificate"
}

# web_create_token <name> <type> <library> <slot label>: creates a crypto token
# with the form of the administration pages, step by step as an administrator
# does: the type, then the library and the kind of slot reference, then the slot
# from the list that the HSM gives, and the PIN. The PIN goes from its file to
# the body of the request, never on a command line.
web_create_token() {
    local name="$1" type="$2" library="$3" slot="$4" d="$CASE_DIR" pin="$SECRETS_DIR/hsm_user_pin"
    local page="https://127.0.0.1:8443/ejbca/adminweb/cryptotoken/cryptotoken.xhtml" jar="/tmp/suite-web-$name.jar"
    local form=(python3 "$ROOT/scripts/suite/web-form.py" --form currentCryptoTokenForm)
    local send=("${COMPOSE[@]}" exec -T ejbca curl -sk --fail -L -c "$jar" -b "$jar")
    "${send[@]}" "$page?cryptoTokenId=0&ref=cryptotokens" > "$d/$name-1.html"
    "${form[@]}" --press selectCryptoTokenType --set "selectOneMenuType=$type" < "$d/$name-1.html" \
        | "${send[@]}" --data-binary @- "$page" > "$d/$name-2.html"
    "${form[@]}" --press selectCryptoTokenP11SlotLabelTypeLabel --choose "$library" --choose SLOT_LABEL < "$d/$name-2.html" \
        | "${send[@]}" --data-binary @- "$page" > "$d/$name-3.html"
    local fields=(--set "currentCryptoTokenNameText=$name" --choose "$library" --choose SLOT_LABEL --choose "$slot"
        --secret "currentCryptoTokenSecret1=$pin" --secret "currentCryptoTokenSecret2=$pin")
    "${form[@]}" --press Save "${fields[@]}" < "$d/$name-3.html" | "${send[@]}" --data-binary @- "$page" > "$d/$name-4.html"
    # CE asks to confirm when another crypto token already uses the slot.
    if grep -q 'value="Confirm Save"' "$d/$name-4.html"; then
        echo "the slot $slot is already used by another crypto token: confirmed"
        "${form[@]}" --press "Confirm Save" "${fields[@]}" < "$d/$name-4.html" | "${send[@]}" --data-binary @- "$page" > "$d/$name-5.html"
        mv "$d/$name-5.html" "$d/$name-4.html"
    fi
    "${COMPOSE[@]}" exec -T ejbca rm -f "$jar"
    grep -q "Crypto token created successfully" "$d/$name-4.html" || fail "the form did not create the crypto token $name"
    cli cryptotoken list | grep "\"$name\"" | grep -q "$type, active" || fail "the crypto token $name is not active"
    echo "administration pages: $name created, type $type, slot $slot"
}

# web_change_library <name> <library> <slot label>: points an existing crypto
# token to another path of the PKCS#11 library, with the form of the
# administration pages. The crypto token keeps its id, so nothing else changes.
web_change_library() {
    local name="$1" library="$2" slot="$3" d="$CASE_DIR" pin="$SECRETS_DIR/hsm_user_pin" id
    local dir="https://127.0.0.1:8443/ejbca/adminweb/cryptotoken" jar="/tmp/suite-web-$name.jar"
    local form=(python3 "$ROOT/scripts/suite/web-form.py" --form currentCryptoTokenForm)
    local send=("${COMPOSE[@]}" exec -T ejbca curl -sk --fail -L -c "$jar" -b "$jar")
    id="$(cli_text cryptotoken list | sed -n "s/^ *\"$name\" (\(-*[0-9]*\)).*/\1/p")"
    "${send[@]}" "$dir/cryptotoken.xhtml?cryptoTokenId=$id&ref=default&mode=edit" > "$d/$name-1.html"
    "${form[@]}" --press selectCryptoTokenP11SlotLabelTypeLabel --choose "$library" --choose SLOT_LABEL < "$d/$name-1.html" \
        | "${send[@]}" --data-binary @- "$dir/cryptotoken.xhtml" > "$d/$name-2.html"
    "${form[@]}" --press Save --choose "$library" --choose SLOT_LABEL --choose "$slot" \
        --secret "currentCryptoTokenSecret1=$pin" --secret "currentCryptoTokenSecret2=$pin" < "$d/$name-2.html" \
        | "${send[@]}" --data-binary @- "$dir/cryptotoken.xhtml" > "$d/$name-3.html"
    "${COMPOSE[@]}" exec -T ejbca rm -f "$jar"
    grep -q "Crypto token saved successfully" "$d/$name-3.html" || fail "the form did not save the crypto token $name"
    echo "administration pages: $name now uses $library"
}
