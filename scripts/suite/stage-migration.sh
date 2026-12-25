# SPDX-License-Identifier: LGPL-2.1-or-later
# Stages "migration" (MariaDB) and "pgmigration" (PostgreSQL): an existing
# installation of the last official CE with PKCS#11 moves to CE 9.6.3 +
# ce-hsm-bridge, keys untouched, then rolls back.
#
# The cases of a stage run in order and build on each other:
#   legacy/*    CE 9.3.7 official: two PKCS#11 crypto tokens (one auto-activated,
#               one not), seven CAs on HSM keys, one certificate each
#   switch/*    state recorded, CA stopped, database backed up; the official
#               CE 9.6.3 refuses to start on that database
#   blocked/*   what someone finds who upgraded without knowing: the refusal
#               left the database as it was, and the old version still starts
#   patched/*   CE 9.6.3 + ce-hsm-bridge on the same database and HSM: same
#               tokens, keys and CA certificates; every CA signs; post-upgrade;
#               post-quantum CAs added next to the migrated ones
#   rollback/*  backup restored, CE 9.3.7 again
#   deleted/*   someone obeyed the error message and removed the crypto tokens:
#               the official CE starts and upgrades the database, without the CA
#               keys; ce-hsm-bridge brings the same CAs back
# Sourced by scripts/suite.sh.

MIG_LEGACY_VERSION="9.3.7"
MIG_NEW_VERSION="9.6.3"
MIG_AUTO_TOKEN="LegacyAuto"
MIG_MANUAL_TOKEN="LegacyManual"
# <CA name> <token> <key specification for generatekey> <key specification for "ca init"> <key type> <signature algorithm> <signed by, or -> <level>
MIG_CAS="
MigRsa2048 $MIG_AUTO_TOKEN   RSA2048   2048      RSA   SHA256WithRSA   -          q
MigRsa4096 $MIG_AUTO_TOKEN   RSA4096   4096      RSA   SHA512WithRSA   -          f
MigEcP256  $MIG_AUTO_TOKEN   secp256r1 secp256r1 ECDSA SHA256withECDSA -          q
MigEcP384  $MIG_AUTO_TOKEN   secp384r1 secp384r1 ECDSA SHA384withECDSA -          f
MigEcP521  $MIG_AUTO_TOKEN   secp521r1 secp521r1 ECDSA SHA512withECDSA -          f
MigSub     $MIG_AUTO_TOKEN   secp256r1 secp256r1 ECDSA SHA256withECDSA MigRsa2048 q
MigManual  $MIG_MANUAL_TOKEN secp256r1 secp256r1 ECDSA SHA256withECDSA -          q
"

# each_mig_ca <function> [arguments...]: calls it with [arguments...] and the columns of MIG_CAS.
each_mig_ca() {
    local ca token genspec caspec keytype sigalg signedby level
    while read -r ca token genspec caspec keytype sigalg signedby level <&3; do
        [[ -n "$ca" ]] || continue
        "$@" "$ca" "$token" "$genspec" "$caspec" "$keytype" "$sigalg" "$signedby" "$level"
    done 3<<< "$MIG_CAS"
}

# --- environment -----------------------------------------------------------

# mig_stage_env <stage> <compose file> <database kind>
mig_stage_env() {
    MIG_STAGE="$1"; MIG_DB="$3"; P11_LIB=/usr/lib64/pkcs11/libsofthsm2.so
    export EJBCA_TARGET=legacy HSM_EXTRA_TOKEN_LABELS="$SLOT_B $SLOT_C"
    unset HSM_LIB
    env_up "$2"
}

# mig_start_ca <image target> [expected version]: replaces the CA container, same database and HSM.
mig_start_ca() {
    export EJBCA_TARGET="$1"
    build_images "${COMPOSE[@]}" build ejbca
    "${COMPOSE[@]}" up -d --quiet-pull ejbca
    wait_for_ejbca
    "${COMPOSE[@]}" logs --no-color ejbca > "$CASE_DIR/ca-$1.log" 2>&1
    [[ -z "${2:-}" ]] || grep -q "Init, EJBCA $2 Community" "$CASE_DIR/ca-$1.log" || fail "the CA container does not run version $2"
}
mig_stop_ca() {
    "${COMPOSE[@]}" stop ejbca >/dev/null 2>&1
    "${COMPOSE[@]}" rm -f ejbca >/dev/null 2>&1
}
db_exec() { "${COMPOSE[@]}" exec -T db sh -c "$1"; }

# mig_collect <output directory> [--new-crl]: runs scripts/migrate/collect.sh in the CA container.
mig_collect() {
    to_container /tmp/collect.sh < "$ROOT/scripts/migrate/collect.sh"
    "${COMPOSE[@]}" exec -T ejbca sh -c "rm -rf /tmp/collected && sh /tmp/collect.sh /tmp/collected ${2:-}"
    rm -rf "$1"; mkdir -p "$1"
    "${COMPOSE[@]}" exec -T ejbca tar -C /tmp/collected -cf - . | tar -C "$1" -xf -
    [[ ! -s "$1/errors.txt" ]] || fail "problems while recording the state: $(cat "$1/errors.txt")"
}
# The directory shared by the cases of the stage (recorded states, backup).
mig_dir() { printf '%s/work/%s-shared' "$RESULTS" "$MIG_STAGE"; }
# before_cert <CA name>: the CA certificate recorded before the migration.
before_cert() { printf '%s/before/ca-%s.pem' "$(mig_dir)" "$(awk -F'\t' -v n="$1" '$2 == n { print $1 }' "$(mig_dir)/before/cas.txt")"; }
# ca_id_by_name <CA name>
ca_id_by_name() { cli_text ca listcas | awk -v n="$1" '$0 == "CA Name: " n { found = 1; next } found && /^ *Id: / { print $2; exit }'; }

# --- cases -----------------------------------------------------------------

mig_legacy_tokens() {
    grep -q "Init, EJBCA $MIG_LEGACY_VERSION Community" <("${COMPOSE[@]}" logs --no-color ejbca 2>&1) || fail "the CA container does not run version $MIG_LEGACY_VERSION"
    create_token "$MIG_AUTO_TOKEN" PKCS11CryptoToken true "$HSM_TOKEN_LABEL"
    create_token "$MIG_MANUAL_TOKEN" PKCS11CryptoToken false "$SLOT_B"
    cli cryptotoken generatekey --token "$MIG_AUTO_TOKEN" --alias suiteDefault --keyspec secp256r1
    cli cryptotoken generatekey --token "$MIG_MANUAL_TOKEN" --alias suiteDefault --keyspec secp256r1
}

# mig_legacy_ca <columns of MIG_CAS>: the CA on a new HSM key, one certificate, one CRL.
mig_legacy_ca() {
    local ca="$1" token="$2" genspec="$3" caspec="$4" keytype="$5" sigalg="$6" signedby="$7" extra=()
    cli cryptotoken generatekey --token "$token" --alias "${ca}Key" --keyspec "$genspec"
    if [[ "$signedby" != "-" ]]; then extra=(--signedby "$(ca_id_by_name "$signedby")"); fi
    init_ca "$ca" "$token" "${ca}Key" suiteDefault "$caspec" "$sigalg" 3650 --keytype "$keytype" ${extra[@]+"${extra[@]}"}
    issue_end_entity "$ca" "$(printf '%s' "$ca" | tr '[:upper:]' '[:lower:]')-before" "$CASE_DIR"
    fetch_ca_cert "$ca" "$CASE_DIR/ca.pem"
    openssl verify -partial_chain -CAfile "$CASE_DIR/ca.pem" "$CASE_DIR/ee.pem" || fail "the certificate does not verify"
}

# An OCSP responder with its own key in the HSM and a certificate from MigRsa2048.
# mig_ocsp_bind: the key binding "MigOcsp" on the key ocspKey, with that certificate.
mig_ocsp_bind() {
    cli keybind create --name MigOcsp --type OcspKeyBinding --status DISABLED --cert null \
        --token "$MIG_AUTO_TOKEN" --alias ocspKey --sigalg SHA256WithRSA
}
mig_ocsp_enable() {
    to_container /tmp/mig-ocsp.pem < "$(mig_dir)/ocsp-signer.pem"
    cli keybind import --name MigOcsp -f /tmp/mig-ocsp.pem
    cli keybind setstatus --name MigOcsp -v ACTIVE
}
# mig_ocsp_signs: a valid response, signed by the responder certificate and not by the CA itself.
mig_ocsp_signs() {
    local d="$CASE_DIR" ca; ca="$CASE_DIR/ocsp-ca.pem"
    cp "$(case_dir_of "$MIG_STAGE/legacy/ca-MigRsa2048")/ca.pem" "$ca"
    cp "$(case_dir_of "$MIG_STAGE/legacy/ca-MigRsa2048")/ee.pem" "$d/ocsp-ee.pem"
    openssl ocsp -issuer "$ca" -cert "$d/ocsp-ee.pem" -no_nonce -reqout "$d/req.der" > /dev/null 2>&1
    to_container /tmp/ocsp-req.der < "$d/req.der"
    "${COMPOSE[@]}" exec -T ejbca curl -s -o /tmp/ocsp-resp.der -H "Content-Type: application/ocsp-request" \
        --data-binary @/tmp/ocsp-req.der "$OCSP_URL_IN_CONTAINER"
    from_container /tmp/ocsp-resp.der > "$d/resp.der"
    openssl ocsp -respin "$d/resp.der" -issuer "$ca" -cert "$d/ocsp-ee.pem" -CAfile "$ca" -no_nonce -resp_text > "$d/ocsp.txt" 2>&1 || true
    grep -q "Response verify OK" "$d/ocsp.txt" && grep -q "Subject: *CN *= *mig-ocsp" "$d/ocsp.txt"
}
# The responder reloads its keys from time to time.
mig_ocsp_wait() {
    local deadline=$((SECONDS + 330))
    until mig_ocsp_signs; do
        (( SECONDS < deadline )) || { cat "$CASE_DIR/ocsp.txt"; fail "no valid OCSP response signed by the responder"; }
        sleep 10
    done
    echo "OCSP: valid response, signed by the responder's own key"
}
mig_legacy_ocsp() {
    local d="$CASE_DIR"
    mkdir -p "$(mig_dir)"
    cli cryptotoken generatekey --token "$MIG_AUTO_TOKEN" --alias ocspKey --keyspec RSA2048
    mig_ocsp_bind
    cli keybind gencsr --name MigOcsp -f /tmp/mig-ocsp.csr
    random_secret > "$d/enrol-code"
    python3 "$ROOT/scripts/answer-prompt.py" --secret-file "$d/enrol-code" -- \
        "${COMPOSE[@]}" exec ejbca /opt/keyfactor/bin/ejbca-tty.sh ra addendentity \
        --username mig-ocsp --dn "CN=mig-ocsp" --caname MigRsa2048 --type 1 --token USERGENERATED --certprofile OCSPSIGNER
    to_container /tmp/mig-ocsp.code < "$d/enrol-code"
    "${COMPOSE[@]}" exec -T ejbca sh -c \
        '/opt/keyfactor/bin/ejbca.sh createcert --username mig-ocsp --password "$(cat /tmp/mig-ocsp.code)" -c /tmp/mig-ocsp.csr -f /tmp/mig-ocsp.pem; rc=$?; rm -f /tmp/mig-ocsp.code; exit $rc'
    from_container /tmp/mig-ocsp.pem > "$(mig_dir)/ocsp-signer.pem"
    mig_ocsp_enable
    mig_ocsp_wait
}

mig_record_before() {
    mkdir -p "$(mig_dir)"
    mig_collect "$(mig_dir)/before" --new-crl
    hsm_private_keys "$HSM_TOKEN_LABEL" "$(mig_dir)/hsm-a-before.txt"
    hsm_private_keys "$SLOT_B" "$(mig_dir)/hsm-b-before.txt"
    echo "recorded: $(wc -l < "$(mig_dir)/before/tokens.txt" | tr -d ' ') crypto tokens, $(wc -l < "$(mig_dir)/before/cas.txt" | tr -d ' ') CAs"
}

# mig_dump <file>
mig_dump() {
    case "$MIG_DB" in
        mariadb)  db_exec 'MYSQL_PWD="$(cat /run/secrets/db_root_password)" mariadb-dump -u root --single-transaction --databases ejbca' > "$1" ;;
        postgres) db_exec 'pg_dump -U ejbca ejbca' > "$1" ;;
    esac
}
# mig_restore: the database exactly as in the backup.
mig_restore() {
    case "$MIG_DB" in
        mariadb)  { echo "DROP DATABASE IF EXISTS ejbca;"; cat "$(mig_dir)/db-backup.sql"; } | db_exec 'MYSQL_PWD="$(cat /run/secrets/db_root_password)" mariadb -u root' ;;
        postgres) { echo "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"; cat "$(mig_dir)/db-backup.sql"; } | db_exec 'psql -q -v ON_ERROR_STOP=1 -U ejbca -d ejbca' > "$CASE_DIR/restore.log" ;;
    esac
}

mig_backup() {
    mig_stop_ca
    mig_dump "$(mig_dir)/db-backup.sql"
    grep -q -i "CryptoTokenData" "$(mig_dir)/db-backup.sql" || fail "the database backup is incomplete"
    echo "backup: $(wc -c < "$(mig_dir)/db-backup.sql" | tr -d ' ') bytes"
}

# The reason this project exists: official CE 9.6.3 does not start on a database that has an HSM crypto token.
mig_official_refuses() {
    local deadline=$((SECONDS + 300))
    export EJBCA_TARGET=ce-official
    build_images "${COMPOSE[@]}" build ejbca
    "${COMPOSE[@]}" up -d --quiet-pull ejbca
    until "${COMPOSE[@]}" logs --no-color ejbca 2>&1 | grep "does not support HSM crypto tokens" > "$CASE_DIR/refusal.txt"; do
        (( SECONDS < deadline )) || { mig_stop_ca; fail "the official CE did not report that it refuses HSM crypto tokens"; }
        sleep 10
    done
    cut -c1-300 "$CASE_DIR/refusal.txt" | head -2
    echo "HTTP status of the administration pages: $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${EJBCA_HTTP_PORT}/ejbca/adminweb/" || true); container: $("${COMPOSE[@]}" ps --format '{{.Status}}' ejbca)"
    if cli cryptotoken list > "$CASE_DIR/cli.txt" 2>&1 && grep -q "$MIG_AUTO_TOKEN" "$CASE_DIR/cli.txt"; then
        mig_stop_ca; fail "the official CE serves the HSM crypto token after all"
    fi
    mig_stop_ca
}

# The refusal comes before CE upgrades its data: same content as in the backup.
# On MariaDB, starting CE 9.6.3 still widens the subjectAltName columns.
mig_blocked_database() {
    mig_dump "$CASE_DIR/db.sql"
    # Comments (dates) and the random \restrict key of pg_dump change with every dump.
    grep -vE '^(--|\\(un)?restrict )' "$(mig_dir)/db-backup.sql" \
        | sed 's/`subjectAltName` varchar(2000)/`subjectAltName` varchar(8000)/' > "$CASE_DIR/before.sql"
    grep -vE '^(--|\\(un)?restrict )' "$CASE_DIR/db.sql" > "$CASE_DIR/after.sql"
    grep -q -i "CryptoTokenData" "$CASE_DIR/after.sql" || fail "the dump is incomplete"
    cmp "$CASE_DIR/before.sql" "$CASE_DIR/after.sql" || fail "the refused start changed the database"
    echo "no data changed by the refused start"
}

# Without restoring anything, the old version goes on where it was.
mig_blocked_old_version() {
    mig_start_ca legacy "$MIG_LEGACY_VERSION"
    cli_pin cryptotoken activate --token "$MIG_MANUAL_TOKEN"
    mig_compare blocked
    mig_stop_ca
}

mig_patched_starts() {
    mig_start_ca patched "$MIG_NEW_VERSION"
    grep -q "does not support HSM crypto tokens" "$CASE_DIR/ca-patched.log" && fail "the startup block is still active"
    [[ "$(token_status "$MIG_AUTO_TOKEN")" == "active" ]] || fail "the auto-activated crypto token is not active after the migration"
    [[ "$(token_status "$MIG_MANUAL_TOKEN")" == "offline" ]] || fail "the other crypto token should be offline until its PIN is typed"
    cli_pin cryptotoken activate --token "$MIG_MANUAL_TOKEN"
    [[ "$(token_status "$MIG_MANUAL_TOKEN")" == "active" ]] || fail "the crypto token could not be activated after the migration"
}

# mig_compare <name of the state to record>
mig_compare() {
    mig_collect "$(mig_dir)/$1" --new-crl
    "$ROOT/scripts/migrate/compare.sh" "$(mig_dir)/before" "$(mig_dir)/$1" || fail "the recorded states differ"
}

# mig_ca_after <CA name> <signed by, or ->: the migrated CA issues and revokes with its original key.
mig_ca_after() {
    local ca="$1" signedby="$2" lower d="$CASE_DIR" before chain="$CASE_DIR/chain.pem"
    lower="$(printf '%s' "$ca" | tr '[:upper:]' '[:lower:]')"
    before="$(case_dir_of "$MIG_STAGE/legacy/ca-$ca")"
    [[ -s "$before/ee.pem" ]] || skip "this CA was not created before the migration"
    cat "$(before_cert "$ca")" > "$chain"
    [[ "$signedby" == "-" ]] || cat "$(before_cert "$signedby")" >> "$chain"
    issue_end_entity "$ca" "$lower-after" "$d"
    openssl verify -partial_chain -CAfile "$chain" "$d/ee.pem" || fail "the new certificate does not verify with the CA certificate from before the migration"
    fetch_new_crl "$ca" "$d/ca.crl"
    openssl verify -partial_chain -crl_check -CAfile "$chain" -CRLfile "$d/ca.crl" "$before/ee.pem" \
        || fail "the certificate issued before the migration does not verify against the CRL issued after it"
    cli ra revokecert --dn "CN=$ca,O=ce-hsm-bridge suite" -s "$(cert_serial "$before/ee.pem")" -r 4
    fetch_new_crl "$ca" "$d/ca.crl"
    if openssl verify -partial_chain -crl_check -CAfile "$chain" -CRLfile "$d/ca.crl" "$before/ee.pem" > "$d/revoked.txt" 2>&1; then
        fail "the certificate revoked after the migration is still accepted"
    fi
    grep -q "certificate revoked" "$d/revoked.txt" || { cat "$d/revoked.txt"; fail "the chain is rejected for another reason than revocation"; }
    echo "$ca: issues, publishes CRLs and revokes with its original key ($(sig_alg x509 "$d/ee.pem"))"
}

mig_hsm_unchanged() {
    hsm_private_keys "$HSM_TOKEN_LABEL" "$CASE_DIR/hsm-a.txt"
    hsm_private_keys "$SLOT_B" "$CASE_DIR/hsm-b.txt"
    same_private_keys "$(mig_dir)/hsm-a-before.txt" "$CASE_DIR/hsm-a.txt" || fail "the private key objects of the first slot changed"
    same_private_keys "$(mig_dir)/hsm-b-before.txt" "$CASE_DIR/hsm-b.txt" || fail "the private key objects of the second slot changed"
    echo "private key objects unchanged: $(grep -c "Private Key Object" "$CASE_DIR/hsm-a.txt") and $(grep -c "Private Key Object" "$CASE_DIR/hsm-b.txt")"
}

mig_post_upgrade() {
    cli upgrade | tee "$CASE_DIR/post-upgrade.log"
    grep -q "Post Upgrade completed" "$CASE_DIR/post-upgrade.log" || fail "the post-upgrade did not complete"
    mig_compare after-post-upgrade
}

# Post-quantum CAs on the migrated installation: a PKCS#11 3.2 crypto token on a
# third slot, an ML-DSA root CA, and an ML-DSA CA signed by a migrated RSA root.
mig_add_pqc() {
    local d="$CASE_DIR" rsa_root
    create_token MigV32 Pkcs11V32CryptoToken false "$SLOT_C"
    cli cryptotoken generatekey --token MigV32 --alias suiteDefault --keyspec secp256r1
    cli cryptotoken generatekey --token MigV32 --alias pqcRootKey --keyspec ML-DSA-65
    cli cryptotoken generatekey --token MigV32 --alias pqcSubKey --keyspec ML-DSA-44
    init_ca MigPqcRoot MigV32 pqcRootKey suiteDefault ML-DSA-65 ML-DSA-65 3650
    rsa_root="$(ca_id_by_name MigRsa2048)"
    [[ -n "$rsa_root" ]] || fail "the id of the migrated RSA root CA was not found"
    init_ca MigPqcUnderRsa MigV32 pqcSubKey suiteDefault ML-DSA-44 ML-DSA-44 1825 --signedby "$rsa_root"
    fetch_ca_cert MigPqcRoot "$d/pqc-root.pem"
    fetch_ca_cert MigPqcUnderRsa "$d/pqc-sub.pem"
    openssl verify -CAfile "$(before_cert MigRsa2048)" "$d/pqc-sub.pem" || fail "the ML-DSA CA certificate does not verify with the migrated RSA root"
    mkdir -p "$d/a" "$d/b"
    issue_end_entity MigPqcRoot mig-pqc-a "$d/a"
    issue_end_entity MigPqcUnderRsa mig-pqc-b "$d/b"
    openssl verify -CAfile "$d/pqc-root.pem" "$d/a/ee.pem" || fail "the certificate of the new ML-DSA root CA does not verify"
    openssl verify -CAfile "$(before_cert MigRsa2048)" -untrusted "$d/pqc-sub.pem" "$d/b/ee.pem" || fail "the chain RSA root, ML-DSA CA, certificate does not verify"
    echo "added: $(sig_alg x509 "$d/a/ee.pem") root CA; $(sig_alg x509 "$d/b/ee.pem") CA under the migrated $(sig_alg x509 "$d/pqc-sub.pem") root"
}

# Someone who uses ce-hsm-bridge starts an official image by habit: refused again,
# now on an upgraded database that also holds a PKCS#11 3.2 crypto token.
mig_blocked_again() {
    mig_stop_ca
    mig_dump "$CASE_DIR/before.sql"
    mig_official_refuses
    mig_dump "$CASE_DIR/after.sql"
    for f in before after; do grep -vE '^(--|\\(un)?restrict )' "$CASE_DIR/$f.sql" > "$CASE_DIR/$f.txt"; done
    cmp "$CASE_DIR/before.txt" "$CASE_DIR/after.txt" || fail "the refused start changed the database"
    mig_start_ca patched "$MIG_NEW_VERSION"
    cli_pin cryptotoken activate --token MigV32
    cli_pin cryptotoken activate --token "$MIG_MANUAL_TOKEN"
    local ca
    for ca in MigRsa2048 MigManual MigPqcRoot; do
        fetch_ca_cert "$ca" "$CASE_DIR/$ca.pem"
        fetch_new_crl "$ca" "$CASE_DIR/$ca.crl"
        openssl crl -in "$CASE_DIR/$ca.crl" -CAfile "$CASE_DIR/$ca.pem" -noout 2>&1 | grep -q "verify OK" || fail "$ca does not sign"
    done
    echo "back on the image of ce-hsm-bridge, nothing restored: all crypto tokens and CAs work, ML-DSA included"
}

mig_rollback() {
    mig_stop_ca
    mig_restore
    mig_start_ca legacy "$MIG_LEGACY_VERSION"
    cli_pin cryptotoken activate --token "$MIG_MANUAL_TOKEN"
    mig_compare rollback
}

# "Remove all HSM crypto tokens", says the error message. Done in the database,
# since CE does not start. The CAs stay, but point to a crypto token that is gone.
mig_deleted_official() {
    mig_stop_ca
    mig_restore
    case "$MIG_DB" in
        mariadb)  db_exec 'MYSQL_PWD="$(cat /run/secrets/db_root_password)" mariadb -u root ejbca -e "DELETE FROM CryptoTokenData"' ;;
        postgres) db_exec 'psql -q -U ejbca -d ejbca -c "DELETE FROM CryptoTokenData"' ;;
    esac
    mig_start_ca ce-official "$MIG_NEW_VERSION"
    cli_text ca listcas | tee "$CASE_DIR/cas.txt"
    grep -q "CA Name: MigRsa2048" "$CASE_DIR/cas.txt" || fail "the CA is gone from the database"
    cli_text ca createcrl --caname MigRsa2048 > "$CASE_DIR/crl.txt" 2>&1 || true
    tail -5 "$CASE_DIR/crl.txt"
    grep -q "CRL with number" "$CASE_DIR/crl.txt" && fail "the CA signs without its crypto token"
    mig_ocsp_signs && fail "the OCSP responder signs without its crypto token"
    echo "as expected: the official CE starts, the CA is listed and cannot sign, nor can the OCSP responder"
}

# mig_repair_ca <columns of MIG_CAS>: back on its key, then the same checks as after a migration.
mig_repair_ca() {
    local ca="$1" token="$2" signedby="$7" d="$CASE_DIR"
    grep -q "CA Name: $ca\$" "$d/cas.txt" || return 0
    cli_text ca changecatoken --caname "$ca" --cryptotoken "$token" --execute | tee "$d/change-$ca.txt"
    grep -q "now references crypto token '$token'" "$d/change-$ca.txt" || fail "$ca does not reference $token"
    mkdir -p "$d/$ca"
    CASE_DIR="$d/$ca" mig_ca_after "$ca" "$signedby"
}
mig_deleted_repaired() {
    mig_start_ca patched "$MIG_NEW_VERSION"
    cli_text ca listcas > "$CASE_DIR/cas.txt"
    create_token "$MIG_AUTO_TOKEN" PKCS11CryptoToken true "$HSM_TOKEN_LABEL"
    create_token "$MIG_MANUAL_TOKEN" PKCS11CryptoToken false "$SLOT_B"
    each_mig_ca mig_repair_ca
    # The key binding cannot be moved to another crypto token: made again, on the same key, with its certificate.
    cli_text keybind list | tee "$CASE_DIR/keybind-before.txt"
    cli keybind exportcert --name MigOcsp -f /tmp/exported.pem
    from_container /tmp/exported.pem > "$CASE_DIR/exported.pem"
    [[ "$(cert_serial "$CASE_DIR/exported.pem")" == "$(cert_serial "$(mig_dir)/ocsp-signer.pem")" ]] || fail "the certificate of the responder was not exported"
    cli keybind delete --name MigOcsp
    mig_ocsp_bind
    mig_ocsp_enable
    mig_ocsp_wait
    mig_hsm_unchanged
}

# --- the list ----------------------------------------------------------------

mig_ca_case() {
    local step="$1" ca="$2" signedby="$8" level="$9"
    local quick=(); [[ "$level" == "q" ]] && quick=(-q)
    case "$step" in
        legacy) shift; case_run ${quick[@]+"${quick[@]}"} "$MIG_STAGE/legacy/ca-$ca" mig_legacy_ca "$@" ;;
        after)  case_run ${quick[@]+"${quick[@]}"} "$MIG_STAGE/patched/ca-$ca" mig_ca_after "$ca" "$signedby" ;;
    esac
}

# mig_stage_cases <stage> <flag for case_run: -q when the stage is part of the quick level>
mig_stage_cases() {
    MIG_STAGE="$1"
    local q=(); [[ "${2:-}" == "-q" ]] && q=(-q)
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/legacy/tokens" mig_legacy_tokens
    if [[ ${#q[@]} -gt 0 ]]; then each_mig_ca mig_ca_case legacy; else MIG_CAS="${MIG_CAS// q/ f}" each_mig_ca mig_ca_case legacy; fi
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/legacy/ocsp-responder" mig_legacy_ocsp
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/switch/record-state" mig_record_before
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/switch/stop-and-backup" mig_backup
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/switch/official-ce-refuses-to-start" mig_official_refuses
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/blocked/database-unchanged" mig_blocked_database
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/blocked/old-version-still-starts" mig_blocked_old_version
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/patched/starts-and-activates" mig_patched_starts
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/patched/same-tokens-keys-certificates" mig_compare after
    if [[ ${#q[@]} -gt 0 ]]; then each_mig_ca mig_ca_case after; else MIG_CAS="${MIG_CAS// q/ f}" each_mig_ca mig_ca_case after; fi
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/patched/ocsp-responder" mig_ocsp_wait
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/patched/hsm-objects-unchanged" mig_hsm_unchanged
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/patched/post-upgrade" mig_post_upgrade
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/patched/add-post-quantum-cas" mig_add_pqc
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/blocked/again-after-ce-hsm-bridge" mig_blocked_again
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/rollback/restore-and-compare" mig_rollback
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/deleted/official-starts-without-keys" mig_deleted_official
    case_run ${q[@]+"${q[@]}"} "$MIG_STAGE/deleted/same-cas-repaired" mig_deleted_repaired
}

stage_migration_env()      { mig_stage_env migration compose.migration.yaml mariadb; }
stage_migration_cases()    { mig_stage_cases migration -q; }
stage_pgmigration_env()    { mig_stage_env pgmigration compose.migration-pg.yaml postgres; }
stage_pgmigration_cases()  { mig_stage_cases pgmigration; }
