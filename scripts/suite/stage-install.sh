# SPDX-License-Identifier: LGPL-2.1-or-later
# Stage "install": what docs/install.md tells an administrator to do, with the
# files of examples/install. The ce-hsm-bridge image has no HSM library; the
# released SoftHSM2 of the distribution plays the vendor's library, handed over
# from outside. That version has no post-quantum mechanism, like most HSMs in
# service. Sourced by scripts/suite.sh.

INST_V32_TOKEN="InstV32"; INST_CLASSIC_TOKEN="InstClassic"

stage_install_env() {
    local vendor="$WORK/hsm-client" container
    P11_LIB=/opt/hsm/lib/libvendor-pkcs11.so
    HSM_ZONE_LIB=/usr/lib64/pkcs11/libsofthsm2.so    # the HSM side is inspected with its own tools
    export BRIDGE_IMAGE=ce-hsm-bridge-install-bridge HSM_CLIENT_DIR="$vendor" HSM_ENV_FILE="$WORK/hsm.env"
    export HSM_LIBRARY="$P11_LIB" HSM_NAME="Suite HSM" HSM_EXTRA_TOKEN_LABELS="$SLOT_B"
    export EJBCA_HOSTNAME=ca.suite.test EJBCA_HTTPS_PORT="${EJBCA_HTTPS_PORT:-18443}"
    # In a release archive, the image is made from its compiled classes.
    if [[ -d "$ROOT/prebuilt" ]]; then
        docker build --quiet -f "$ROOT/docker/Dockerfile.release" -t "$BRIDGE_IMAGE" "$ROOT" >/dev/null
    else
        docker build --quiet -f "$ROOT/docker/Dockerfile" --target bridge -t "$BRIDGE_IMAGE" "$ROOT" >/dev/null
    fi
    docker build --quiet -f "$ROOT/docker/Dockerfile" --target softhsm-release -t ce-hsm-bridge-install-vendor "$ROOT" >/dev/null
    rm -rf "$vendor"; mkdir -p "$vendor/lib" "$vendor/etc"
    container="$(docker create ce-hsm-bridge-install-vendor)"
    docker cp -q "$container:/out/libsofthsm2.so" "$vendor/lib/libvendor-pkcs11.so"
    docker rm "$container" >/dev/null
    cp "$ROOT/docker/softhsm2.conf" "$vendor/etc/vendor.conf"
    echo "SOFTHSM2_CONF=/opt/hsm/etc/vendor.conf" > "$HSM_ENV_FILE"
    env_up compose.install.yaml
    SUITE_FORCE=1 case_run install/setup/tokens install_setup
}

install_setup() {
    create_token "$INST_V32_TOKEN" Pkcs11V32CryptoToken false "$HSM_TOKEN_LABEL"
    cli cryptotoken generatekey --token "$INST_V32_TOKEN" --alias suiteDefault --keyspec secp256r1
    create_token "$INST_CLASSIC_TOKEN" PKCS11CryptoToken false "$SLOT_B"
    cli cryptotoken generatekey --token "$INST_CLASSIC_TOKEN" --alias suiteDefault --keyspec secp256r1
}

# The image to install holds the two crypto tokens and no software HSM.
install_image_case() {
    local found
    found="$(docker run --rm --entrypoint sh "$BRIDGE_IMAGE" -c \
        'find / -xdev \( -iname "*softhsm*" -o -iname "*kryoptic*" -o -iname "opensc*" \) 2>/dev/null; true')"
    [[ -z "$found" ]] || fail "the image holds a software HSM: $found"
    docker run --rm --entrypoint sh "$BRIDGE_IMAGE" -c 'ls /opt/keyfactor/ejbca/dist/ejbca.ear/lib' | tee "$CASE_DIR/lib.txt" >/dev/null
    grep -q "^ce-hsm-bridge-pkcs11-token-" "$CASE_DIR/lib.txt" || fail "the classic token is not in the image"
    grep -q "^ce-hsm-bridge-p11v32-token-" "$CASE_DIR/lib.txt" || fail "the PKCS#11 3.2 token is not in the image"
    echo "the image has both crypto tokens and no software HSM"
}

# The build of the example stops when the library is not where it should be.
install_wrong_library_case() {
    if docker build --build-arg "BRIDGE_IMAGE=$BRIDGE_IMAGE" --build-arg HSM_LIBRARY=/opt/hsm/lib/other.so \
        --build-context "hsm-client=$HSM_CLIENT_DIR" "$ROOT/examples/install" > "$CASE_DIR/build.txt" 2>&1; then
        fail "the image was built without the library"
    fi
    grep -q "no file /opt/hsm/lib/other.so" "$CASE_DIR/build.txt" || fail "the build failed for another reason"
    echo "a wrong library path stops the build"
}

# Nobody is an administrator without the certificate that the first start offers.
install_admin_access_case() {
    local code deadline=$((SECONDS + 180))
    # The image prints this at the very end of its start, after the command line
    # answers. "grep -c" reads to the end: "-q" would cut the pipe, an error with pipefail.
    until [[ "$("${COMPOSE[@]}" logs --no-color ejbca 2>&1 | grep -c "enrollwithusername.xhtml?username=superadmin")" -gt 0 ]]; do
        (( SECONDS < deadline )) || fail "the first start does not offer the certificate of the first administrator"
        sleep 5
    done
    "${COMPOSE[@]}" exec -T ejbca curl -sk https://127.0.0.1:8443/ejbca/adminweb/ > "$CASE_DIR/anonymous.html" || true
    grep -q "cryptotokens.xhtml" "$CASE_DIR/anonymous.html" && fail "the administration pages are open to anyone"
    code="$("${COMPOSE[@]}" exec -T ejbca curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/ejbca/adminweb/cryptotoken/cryptotokens.xhtml || true)"
    echo "without a certificate: status $code, no administration menu"
    "${COMPOSE[@]}" exec -T ejbca grep -A1 "lib.84.name=Suite HSM" /opt/keyfactor/ejbca/conf/web.properties \
        | grep -q "lib.84.file=$P11_LIB" || fail "the library is not in the list of the administration pages"
}

# A key that the HSM cannot make is refused, and nothing stays in the HSM.
install_no_pqc_case() {
    local before; before="$(hsm_private_key_count "$HSM_TOKEN_LABEL")"
    cli_text cryptotoken generatekey --token "$INST_V32_TOKEN" --alias instMlDsa --keyspec ML-DSA-65 | tee "$CASE_DIR/refused.txt" || true
    grep -q "MECHANISM_INVALID" "$CASE_DIR/refused.txt" || fail "not refused with MECHANISM_INVALID"
    [[ "$(hsm_private_key_count "$HSM_TOKEN_LABEL")" -eq "$before" ]] || fail "the refusal left an object in the HSM"
}

# The containers are replaced, as for an update of the image: the database and
# the HSM keep everything, and each CA signs once its token has its PIN again.
install_recreate_case() {
    local token
    small_ca InstV32Ca "$INST_V32_TOKEN"
    small_ca InstClassicCa "$INST_CLASSIC_TOKEN"
    "${COMPOSE[@]}" up -d --force-recreate --no-deps ejbca
    wait_for_ejbca
    for token in "$INST_V32_TOKEN" "$INST_CLASSIC_TOKEN"; do
        [[ "$(token_status "$token")" == "active" ]] && fail "$token is active without its PIN"
        cli_pin cryptotoken activate --token "$token"
    done
    for token in InstV32Ca InstClassicCa; do
        cli_text ca createcrl --caname "$token" | tee "$CASE_DIR/$token-crl.txt"
        grep -q "CRL with number" "$CASE_DIR/$token-crl.txt" || fail "$token does not sign after the container was replaced"
    done
}

stage_install_cases() {
    case_run -q install/image/no-software-hsm install_image_case
    case_run -q install/image/wrong-library-stops-the-build install_wrong_library_case
    case_run -q install/admin/certificate-required install_admin_access_case
    case_run -q install/v32-lifecycle/EcP256 lifecycle "$INST_V32_TOKEN" InstV32EcP256 suiteDefault secp256r1 SHA256withECDSA both
    case_run -q install/classic-lifecycle/Rsa3072 lifecycle "$INST_CLASSIC_TOKEN" InstClassicRsa3072 suiteDefault RSA3072 SHA256WithRSA both
    case_run -q install/v32-refused/MlDsa65 install_no_pqc_case
    case_run -q install/update/replace-container install_recreate_case
}
