# SPDX-License-Identifier: LGPL-2.1-or-later
# Stage "regression": the end-to-end scripts scripts/it-*.sh.
# Each one builds its own environment and removes it, so this stage
# has no environment of its own. They overlap with the other stages on purpose.
# Sourced by scripts/suite.sh.

stage_regression_env() { :; }

# regression_script <script in scripts/>
regression_script() {
    # The scripts choose their own settings: nothing of the suite's environment may leak into them.
    env -u HSM_LIB -u HSM_EXTRA_TOKEN_LABELS -u HSM_TOKEN_LABEL -u EJBCA_TARGET -u SECRETS_DIR -u DB_PASSWORD \
        -u IT_COMPOSE_FILE -u IT_NAME -u KEEP bash "$ROOT/scripts/$1" > "$CASE_DIR/output.log" 2>&1 || { tail -30 "$CASE_DIR/output.log"; fail "$1 failed"; }
    grep -q "ALL CHECKS PASSED" "$CASE_DIR/output.log" || fail "$1 ended without its final line"
    grep "^== \|ALL CHECKS PASSED" "$CASE_DIR/output.log"
}

stage_regression_cases() {
    case_run -q regression/it-pkcs11          regression_script it-pkcs11.sh
    case_run -q regression/it-p11v32          regression_script it-p11v32.sh
    case_run    regression/it-p11v32-classic  regression_script it-p11v32-classic.sh
    case_run    regression/it-p11v32-composite regression_script it-p11v32-composite.sh
    case_run    regression/it-migration       regression_script it-migration.sh
}
