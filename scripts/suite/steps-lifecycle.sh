# SPDX-License-Identifier: LGPL-2.1-or-later
# The life cycle of a CA hierarchy on HSM keys, for one algorithm.
# Sourced by scripts/suite.sh.

OCSP_URL_IN_CONTAINER="http://127.0.0.1:8080/ejbca/publicweb/status/ocsp"

# verify_chain <directory> <sub certificate file> <expected revoked: true|false> <verifiers: both|bc>
# The directory holds root.pem, ee.pem, root.crl and sub.crl.
verify_chain() {
    local d="$1" sub="$2" revoked="$3" verifiers="$4"
    verify_with_bc chain "$d/root.pem" "$sub" "$d/ee.pem" "$d/root.crl" "$d/sub.crl" | tee "$d/bc.out"
    grep -q "^verified by Bouncy Castle" "$d/bc.out" || fail "Bouncy Castle does not verify the chain"
    grep -q "^revoked=$revoked" "$d/bc.out" || fail "Bouncy Castle: expected revoked=$revoked on the CRL"
    [[ "$verifiers" == "both" ]] || return 0
    cat "$d/root.crl" "$d/sub.crl" > "$d/crls.pem"
    openssl verify -CAfile "$d/root.pem" "$sub" || fail "OpenSSL does not verify the subordinate CA certificate"
    if [[ "$revoked" == "true" ]]; then
        if openssl verify -crl_check_all -CAfile "$d/root.pem" -untrusted "$sub" -CRLfile "$d/crls.pem" "$d/ee.pem" > "$d/openssl.out" 2>&1; then
            fail "OpenSSL accepts the revoked certificate"
        fi
        grep -q "certificate revoked" "$d/openssl.out" || { cat "$d/openssl.out"; fail "OpenSSL rejects the chain for another reason than revocation"; }
    else
        openssl verify -crl_check_all -CAfile "$d/root.pem" -untrusted "$sub" -CRLfile "$d/crls.pem" "$d/ee.pem" \
            || fail "OpenSSL does not verify the chain against the CRLs"
    fi
}

# ocsp_status <directory with ee.pem> <issuer certificate> <expected status>
# Asks the CA's OCSP responder from inside the container; the response is verified by Bouncy Castle.
ocsp_status() {
    local d="$1" issuer="$2" expected="$3"
    openssl ocsp -issuer "$issuer" -cert "$d/ee.pem" -no_nonce -reqout "$d/ocsp-req.der" >/dev/null 2>&1 \
        || fail "the OCSP request could not be built"
    to_container /tmp/ocsp-req.der < "$d/ocsp-req.der"
    "${COMPOSE[@]}" exec -T ejbca curl -s -o /tmp/ocsp-resp.der -H "Content-Type: application/ocsp-request" \
        --data-binary @/tmp/ocsp-req.der "$OCSP_URL_IN_CONTAINER" || fail "the OCSP responder did not answer"
    from_container /tmp/ocsp-resp.der > "$d/ocsp-resp.der"
    verify_with_bc ocsp "$issuer" "$d/ee.pem" "$d/ocsp-resp.der" | tee "$d/ocsp.out"
    grep -q "^status=$expected" "$d/ocsp.out" || fail "OCSP: expected status $expected"
}

# lifecycle <token> <name prefix> <default key alias> <key specification> <signature algorithm> <verifiers: both|bc> [extra "ca init" arguments]
#
#  1. two key pairs generated in the HSM and tested
#  2. root CA and subordinate CA
#  3. end entity certificate, CRLs; chain verified, certificate not revoked
#  4. revocation: the new CRL lists the certificate
#  5. subordinate CA renewed with the same key
#  6. subordinate CA renewed with a new key generated in the HSM; one new certificate
#     issued and verified, another one issued and revoked (not for SLH-DSA, see below)
lifecycle() {
    local token="$1" p="$2" default="$3" keyspec="$4" sigalg="$5" verifiers="$6"; shift 6
    local d="$CASE_DIR" root="${p}Root" sub="${p}Sub" suffix="" rekey=1 user
    user="$(printf '%s' "$p" | tr '[:upper:]' '[:lower:]')-user"
    # CE generates a composite key pair when the alias ends with -COMPOSITE.
    case "$keyspec" in
        MLDSA*-*) suffix="-COMPOSITE" ;;
        SLH-DSA*) rekey=0 ;;
    esac
    local root_key="${p}Root0001$suffix" sub_key="${p}Sub0001$suffix"

    log "1. generating and testing the CA keys ($keyspec)"
    cli cryptotoken generatekey --token "$token" --alias "$root_key" --keyspec "$keyspec"
    cli cryptotoken generatekey --token "$token" --alias "$sub_key" --keyspec "$keyspec"
    cli cryptotoken testkey --token "$token" --alias "$root_key" | tee "$d/testkey.log"
    grep -q -i "tested successfully\|test.* success" "$d/testkey.log" || fail "the key test did not succeed"

    log "2. creating the root CA and the subordinate CA ($sigalg)"
    init_ca "$root" "$token" "$root_key" "$default" "$keyspec" "$sigalg" 3650 "$@"
    init_ca "$sub" "$token" "$sub_key" "$default" "$keyspec" "$sigalg" 1825 --signedby "$(ca_id "$root")" "$@"
    fetch_ca_cert "$root" "$d/root.pem"
    fetch_ca_cert "$sub" "$d/sub.pem"

    log "3. issuing an end entity certificate and CRLs"
    issue_end_entity "$sub" "$user" "$d"
    fetch_new_crl "$root" "$d/root.crl"
    fetch_new_crl "$sub" "$d/sub.crl"
    verify_chain "$d" "$d/sub.pem" false "$verifiers"

    log "4. revoking the end entity certificate"
    cli ra revokecert --dn "CN=$sub,O=ce-hsm-bridge suite" -s "$(cert_serial "$d/ee.pem")" -r 1
    fetch_new_crl "$sub" "$d/sub.crl"
    verify_chain "$d" "$d/sub.pem" true "$verifiers"

    log "5. renewing the subordinate CA with the same key"
    cli ca renewca --caname "$sub"
    fetch_ca_cert "$sub" "$d/sub-renewed.pem"
    [[ "$(cert_serial "$d/sub.pem")" != "$(cert_serial "$d/sub-renewed.pem")" ]] || fail "the CA certificate was not renewed"
    verify_with_bc samekey "$d/sub.pem" "$d/sub-renewed.pem" | grep -q "samekey=true" || fail "the renewed CA certificate has another key"
    fetch_new_crl "$sub" "$d/sub.crl"
    verify_chain "$d" "$d/sub-renewed.pem" true "$verifiers"

    # What the OCSP cases will ask about: the current CA certificate, a valid
    # certificate and a revoked one. After a key renewal the responder of CE
    # answers for the current CA key only.
    mkdir -p "$d/ocsp/good" "$d/ocsp/revoked"

    if [[ "$rekey" -eq 0 ]]; then
        echo "6. not done: CE 9.6.3 cannot renew the key of an SLH-DSA CA, whatever the crypto token (see the ce-reference cases)"
        cp "$d/sub-renewed.pem" "$d/ocsp/issuer.pem"
        cp "$d/ee.pem" "$d/ocsp/revoked/ee.pem"
        cp "$d/root.pem" "$d/root.crl" "$d/sub.crl" "$d/ocsp/good/"
        issue_end_entity "$sub" "$user-2" "$d/ocsp/good"
        verify_chain "$d/ocsp/good" "$d/sub-renewed.pem" false "$verifiers"
        echo "life cycle complete without key renewal: $(sig_alg x509 "$d/ocsp/good/ee.pem")"
        return 0
    fi

    log "6. renewing the subordinate CA with a new key generated in the HSM"
    cli ca renewca --caname "$sub" -R
    fetch_ca_cert "$sub" "$d/sub-rekeyed.pem"
    verify_with_bc samekey "$d/sub.pem" "$d/sub-rekeyed.pem" | grep -q "samekey=false" || fail "the CA certificate still has the old key"
    cp "$d/sub-rekeyed.pem" "$d/ocsp/issuer.pem"
    cp "$d/root.pem" "$d/root.crl" "$d/ocsp/good/"; cp "$d/root.pem" "$d/root.crl" "$d/ocsp/revoked/"
    issue_end_entity "$sub" "$user-2" "$d/ocsp/good"
    issue_end_entity "$sub" "$user-3" "$d/ocsp/revoked"
    cli ra revokecert --dn "CN=$sub,O=ce-hsm-bridge suite" -s "$(cert_serial "$d/ocsp/revoked/ee.pem")" -r 1
    fetch_new_crl "$sub" "$d/ocsp/good/sub.crl"; cp "$d/ocsp/good/sub.crl" "$d/ocsp/revoked/"
    verify_chain "$d/ocsp/good" "$d/sub-rekeyed.pem" false "$verifiers"
    verify_chain "$d/ocsp/revoked" "$d/sub-rekeyed.pem" true "$verifiers"
    echo "life cycle complete: $(sig_alg x509 "$d/ocsp/good/ee.pem")"
}

# CE's own software crypto token, for reference: renewing the key of an SLH-DSA
# CA fails in CE 9.6.3 when it builds the link certificate. The life cycle
# cases therefore skip that step for SLH-DSA. When this case starts failing,
# CE has fixed it and the step can come back.
reference_soft_slhdsa_rekey() {
    cli ca init --caname RefSoftSlhDsa --dn "CN=RefSoftSlhDsa,O=ce-hsm-bridge suite" --tokenType soft --tokenPass null \
        -v 365 --policy null -s SLH-DSA-SHA2-128F --keyspec SLH-DSA-SHA2-128F | tee "$CASE_DIR/init.log"
    grep -q "CAId for created CA" "$CASE_DIR/init.log" || fail "the reference CA on the software token was not created"
    cli ca renewca --caname RefSoftSlhDsa -R > "$CASE_DIR/renew.log" 2>&1 || true
    grep -q "Signature algorithm SLH-DSA is not one of the allowed signature algorithms" "$CASE_DIR/renew.log" \
        || fail "CE now renews the key of an SLH-DSA CA on its own token: put the step back in the life cycle"
    echo "as expected, CE cannot renew the key of an SLH-DSA CA on its own software token either"
}

# The OCSP responder of the CA learns about new CAs when it reloads its signing
# cache, every few minutes. Waits until it answers for the CAs of a finished
# life cycle case.
# ocsp_wait <life cycle case id>...   (the first one that completed is used)
ocsp_wait() {
    local id d="" deadline=$((SECONDS + 600))
    for id in "$@"; do
        if [[ -s "$(case_dir_of "$id")/ocsp/issuer.pem" ]]; then d="$(case_dir_of "$id")"; break; fi
    done
    [[ -n "$d" ]] || skip "no life cycle case completed"
    mkdir -p "$CASE_DIR/probe"; cp "$d/ocsp/good/ee.pem" "$CASE_DIR/probe/"
    until ( ocsp_status "$CASE_DIR/probe" "$d/ocsp/issuer.pem" good ) >/dev/null 2>&1; do
        (( SECONDS < deadline )) || fail "the OCSP responder still does not know the new CAs after 10 minutes"
        sleep 20
    done
    echo "the OCSP responder answers for the new CAs"
}

# ocsp_case <life cycle case id>
# OCSP responses are signed by the CA key in the HSM and verified by Bouncy Castle:
# "good" for a valid certificate, "revoked" for a revoked one, both under the current CA key.
ocsp_case() {
    local d; d="$(case_dir_of "$1")"
    [[ -s "$d/ocsp/issuer.pem" ]] || skip "its life cycle case did not complete"
    mkdir -p "$CASE_DIR/good" "$CASE_DIR/revoked"
    cp "$d/ocsp/good/ee.pem" "$CASE_DIR/good/"; cp "$d/ocsp/revoked/ee.pem" "$CASE_DIR/revoked/"
    # The responder reloads its list of CAs from time to time: until then it answers "unauthorized".
    local deadline=$((SECONDS + 300))
    until ( ocsp_status "$CASE_DIR/good" "$d/ocsp/issuer.pem" good ) >/dev/null 2>&1; do
        (( SECONDS < deadline )) || break
        sleep 15
    done
    ocsp_status "$CASE_DIR/good" "$d/ocsp/issuer.pem" good
    ocsp_status "$CASE_DIR/revoked" "$d/ocsp/issuer.pem" revoked
}
