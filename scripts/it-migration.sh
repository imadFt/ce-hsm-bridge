#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# End-to-end test of the migration described in docs/migration.md.
#
# 1. Starts an unmodified official CE release that still has PKCS#11 (9.3.7),
#    on MariaDB, with a PKCS#11 crypto token on SoftHSM2. Creates a root CA
#    (RSA) and a subordinate CA (ECDSA) on HSM keys and issues a certificate.
# 2. Records the state (scripts/migrate/collect.sh) and backs up the database.
# 3. Replaces the CA container by CE 9.6.3 + ce-hsm-bridge on the same
#    database and the same HSM token. Nothing is done to the keys.
# 4. Checks (scripts/migrate/compare.sh) that tokens, keys and CA certificates
#    are the same and that every CA signs with its original key, before and
#    after the post-upgrade of the database; issues a new certificate and
#    checks that the HSM objects did not change.
# 5. Rolls back: restores the database backup, starts 9.3.7 again, signs.
#
# Requirements on the host: see scripts/it-lib.sh.
# Usage: scripts/it-migration.sh [--keep]     (--keep leaves the environment up)
set -euo pipefail

IT_NAME=it-migration
IT_COMPOSE_FILE=compose.migration.yaml
# shellcheck source=scripts/it-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/it-lib.sh"
TOKEN="LegacyHsmToken"
ROOT_CA="MigRsaRoot"
SUB_CA="MigEcSub"
LEGACY_VERSION="9.3.7"
NEW_VERSION="9.6.3"

db_exec() { "${COMPOSE[@]}" exec -T db sh -c "$1"; }

# Replaces the CA container by the given build, on the same database and HSM volume.
start_ca() {
    export EJBCA_TARGET="$1"
    build_images "${COMPOSE[@]}" build ejbca
    "${COMPOSE[@]}" up -d --quiet-pull ejbca
    wait_for_ejbca
    # Through a file: with pipefail, grep -q closing the pipe early would fail the pipeline.
    "${COMPOSE[@]}" logs --no-color ejbca > "$WORK/ca-$1.log" 2>&1
    grep -q "Init, EJBCA $2 Community" "$WORK/ca-$1.log" || fail "the CA container does not run version $2"
}

stop_ca() {
    "${COMPOSE[@]}" stop ejbca >/dev/null 2>&1
    "${COMPOSE[@]}" rm -f ejbca >/dev/null 2>&1
}

# Runs collect.sh inside the CA container and copies its output to the host.
# collect <name> [--new-crl]
collect() {
    to_container /tmp/collect.sh < "$ROOT/scripts/migrate/collect.sh"
    "${COMPOSE[@]}" exec -T ejbca sh -c "rm -rf '/tmp/$1' && sh /tmp/collect.sh '/tmp/$1' ${2:-}"
    rm -rf "${WORK:?}/$1"
    "${COMPOSE[@]}" exec -T ejbca tar -C /tmp -cf - "$1" | tar -C "$WORK" -xf -
}

crl_ok() { openssl crl -in "$1" -CAfile "$2" -noout 2>&1 | grep -q "verify OK"; }

# ---------------------------------------------------------------------------
rm -rf "$WORK"
mkdir -p "$SECRETS_DIR" "$WORK/before-ee" "$WORK/after-ee"
( umask 077; for name in hsm_so_pin hsm_user_pin db_password db_root_password; do random_secret > "$SECRETS_DIR/$name"; done )
# The HSM init and database containers run with other UIDs and must be able to read the files.
chmod 644 "$SECRETS_DIR"/*
DB_PASSWORD="$(cat "$SECRETS_DIR/db_password")"
export DB_PASSWORD
export EJBCA_TARGET=legacy

log "starting official CE $LEGACY_VERSION with MariaDB and SoftHSM2"
"${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
start_ca legacy "$LEGACY_VERSION"

log "[$LEGACY_VERSION] creating an auto-activated PKCS#11 crypto token and its keys"
cli_pin cryptotoken create --token "$TOKEN" --pin null --autoactivate true \
    --type PKCS11CryptoToken --lib "$P11_LIB" --slotlabeltype SLOT_LABEL --slotlabel "$HSM_TOKEN_LABEL"
for key in "migDefault RSA2048" "migTest secp256r1" "rootSign RSA2048" "subSign secp256r1"; do
    # shellcheck disable=SC2086
    set -- $key
    cli cryptotoken generatekey --token "$TOKEN" --alias "$1" --keyspec "$2"
done

log "[$LEGACY_VERSION] creating the RSA root CA and the ECDSA subordinate CA"
printf 'certSignKey rootSign\ncrlSignKey rootSign\ndefaultKey migDefault\ntestKey migTest\n' | to_container /tmp/catoken-root.properties
cli_pin ca init --caname "$ROOT_CA" --dn "CN=ce-hsm-bridge migration Root,O=ce-hsm-bridge test" \
    --tokenName "$TOKEN" --tokenPass prompt --tokenprop /tmp/catoken-root.properties \
    --keyspec 2048 --keytype RSA -s SHA256WithRSA -v 3650 --policy null | tee "$WORK/root-init.log"
root_id="$(sed -n 's/.*CAId for created CA: *\(-\{0,1\}[0-9]*\).*/\1/p' "$WORK/root-init.log" | tr -d '\r' | head -1)"
[[ -n "$root_id" ]] || fail "could not read the id of the root CA"
printf 'certSignKey subSign\ncrlSignKey subSign\ndefaultKey migDefault\ntestKey migTest\n' | to_container /tmp/catoken-sub.properties
cli_pin ca init --caname "$SUB_CA" --dn "CN=ce-hsm-bridge migration Sub,O=ce-hsm-bridge test" \
    --tokenName "$TOKEN" --tokenPass prompt --tokenprop /tmp/catoken-sub.properties \
    --keyspec secp256r1 --keytype ECDSA -s SHA256withECDSA -v 1825 --policy null --signedby "$root_id"

log "[$LEGACY_VERSION] issuing an end entity certificate"
issue_end_entity "$SUB_CA" mig-user-before "$WORK/before-ee"

log "recording the state before the migration"
collect before --new-crl
[[ -s "$WORK/before/errors.txt" ]] && fail "problems before the migration: $(cat "$WORK/before/errors.txt")"
grep -q "\"$TOKEN\".*PKCS11CryptoToken" "$WORK/before/tokens.txt" || fail "the PKCS#11 crypto token was not recorded"
root_n="$(awk -F'\t' -v n="$ROOT_CA" '$2 == n { print $1 }' "$WORK/before/cas.txt")"
sub_n="$(awk -F'\t' -v n="$SUB_CA" '$2 == n { print $1 }' "$WORK/before/cas.txt")"
cat "$WORK/before/ca-$sub_n.pem" "$WORK/before/ca-$root_n.pem" > "$WORK/chain-before.pem"
openssl verify -CAfile "$WORK/before/ca-$root_n.pem" -untrusted "$WORK/before/ca-$sub_n.pem" "$WORK/before-ee/ee.pem" \
    || fail "the certificate issued before the migration does not verify"
list_hsm_private_keys "$WORK/hsm-before.txt"

log "stopping the CA and backing up the database"
stop_ca
db_exec 'MYSQL_PWD="$(cat /run/secrets/db_root_password)" mariadb-dump -u root --single-transaction --databases ejbca' > "$WORK/db-backup.sql"
grep -q "CryptoTokenData" "$WORK/db-backup.sql" || fail "the database backup is incomplete"

log "starting CE $NEW_VERSION + ce-hsm-bridge on the same database and HSM token"
start_ca patched "$NEW_VERSION"
grep -q "does not support HSM crypto tokens" "$WORK/ca-patched.log" && fail "startup block is still active"
cli cryptotoken list | grep "\"$TOKEN\"" | tee "$WORK/token-after.txt"
grep -q "PKCS11CryptoToken, active, auto" "$WORK/token-after.txt" || fail "the crypto token is not auto-activated after the migration"

log "[$NEW_VERSION] recording the state after the migration and comparing"
collect after --new-crl
"$ROOT/scripts/migrate/compare.sh" "$WORK/before" "$WORK/after" || fail "the migration check failed"

log "[$NEW_VERSION] running the post-upgrade of the database, then checking again"
cli upgrade | tee "$WORK/post-upgrade.log"
grep -q "Post Upgrade completed" "$WORK/post-upgrade.log" || fail "the post-upgrade did not complete"
collect after --new-crl
"$ROOT/scripts/migrate/compare.sh" "$WORK/before" "$WORK/after" || fail "the migration check failed after the post-upgrade"

log "[$NEW_VERSION] issuing a new end entity certificate with the migrated subordinate CA"
issue_end_entity "$SUB_CA" mig-user-after "$WORK/after-ee"
openssl verify -CAfile "$WORK/before/ca-$root_n.pem" -untrusted "$WORK/before/ca-$sub_n.pem" "$WORK/after-ee/ee.pem" \
    || fail "the certificate issued after the migration does not verify with the original CA certificates"
openssl verify -crl_check -CAfile "$WORK/chain-before.pem" -CRLfile "$WORK/after/crl-$sub_n.pem" "$WORK/before-ee/ee.pem" >/dev/null \
    || fail "the certificate issued before the migration does not verify against the CRL issued after it"

log "checking that the objects in the HSM did not change"
list_hsm_private_keys "$WORK/hsm-after.txt"
same_private_keys "$WORK/hsm-before.txt" "$WORK/hsm-after.txt" || fail "the private key objects in the HSM changed"
keys="$(grep -c "Private Key Object" "$WORK/hsm-after.txt")"
locked="$(grep -c "always sensitive, never extractable, local" "$WORK/hsm-after.txt")"
printf 'private keys in the HSM: %s before and after, generated on board and never extractable: %s\n' "$keys" "$locked"
[[ "$keys" -eq 4 && "$locked" -eq 4 ]] || fail "expected 4 non-extractable private keys generated in the HSM"

log "checking that no secret leaked into logs or command output"
"${COMPOSE[@]}" logs --no-color > "$WORK/container.log" 2>&1
for secret_file in "$SECRETS_DIR"/*; do
    grep -qF -f "$secret_file" "$WORK/container.log" && fail "$(basename "$secret_file") appears in the container logs"
    if [[ -n "${IT_OUTPUT_LOG:-}" ]] && grep -qF -f "$secret_file" "$IT_OUTPUT_LOG"; then fail "$(basename "$secret_file") appears in the test output"; fi
done
if [[ -n "${IT_OUTPUT_LOG:-}" ]] && grep -q "<hidden>" "$IT_OUTPUT_LOG"; then fail "a PIN was echoed by the terminal"; fi

log "rolling back: restoring the database backup and starting CE $LEGACY_VERSION again"
stop_ca
db_exec 'MYSQL_PWD="$(cat /run/secrets/db_root_password)" mariadb -u root' < "$WORK/db-backup.sql"
start_ca legacy "$LEGACY_VERSION"
collect rollback --new-crl
[[ -s "$WORK/rollback/errors.txt" ]] && fail "problems after the rollback: $(cat "$WORK/rollback/errors.txt")"
"$ROOT/scripts/migrate/compare.sh" "$WORK/before" "$WORK/rollback" || fail "the rollback check failed"

log "ALL CHECKS PASSED"
