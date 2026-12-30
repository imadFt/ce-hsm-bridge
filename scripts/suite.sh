#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# The test suite: every scenario on every combination that makes sense, with
# one report at the end.
#
#   scripts/suite.sh                    quick level (about 20 minutes)
#   scripts/suite.sh --full             everything (several hours)
#   scripts/suite.sh --list [--full]    print the case ids and stop
#   scripts/suite.sh --filter REGEX     only the cases whose id matches
#   scripts/suite.sh --stage NAME       only that stage (may be repeated)
#   scripts/suite.sh --keep             leave the last environment up
#   scripts/suite.sh --platform P       build and run the images for P, for
#                                       example linux/amd64 on an arm64 host
#
# A case id is <stage>/<group>/<name>. Results go to .work/suite-results/<time>/:
# report.md, junit.xml, results.tsv, and one log per case in logs/.
# The exit status is 0 when no case failed.
#
# Requirements on the host: docker (with compose), openssl 3.5 or later,
# python3, curl. See docs/testing.md.
set -euo pipefail

IT_NAME=suite
# shellcheck source=scripts/it-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/it-lib.sh"
trap - EXIT
KEEP=1      # this script manages the environments itself
# Slot labels must not be prefixes of one another: pkcs11-tool matches them by prefix.
export HSM_TOKEN_LABEL="suite-a"
SLOT_B="suite-b"; SLOT_C="suite-c"

SUITE_LEVEL=quick; SUITE_FILTER=""; SUITE_MODE=run; SUITE_KEEP=0; SELECTED_STAGES=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --quick)  SUITE_LEVEL=quick ;;
        --full)   SUITE_LEVEL=full ;;
        --list)   SUITE_MODE=list ;;
        --keep)   SUITE_KEEP=1 ;;
        --filter) SUITE_FILTER="$2"; shift ;;
        --stage)  SELECTED_STAGES+=("$2"); shift ;;
        --platform) export DOCKER_DEFAULT_PLATFORM="$2"; shift ;;
        *) sed -n '3,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;;
    esac
    shift
done

for file in lib algorithms steps-lifecycle steps-token steps-web steps-paths steps-hashing steps-reconnect; do
    # shellcheck disable=SC1090
    source "$ROOT/scripts/suite/$file.sh"
done
for file in "$ROOT"/scripts/suite/stage-*.sh; do
    # shellcheck disable=SC1090
    source "$file"
done
# The stages, in the order they run. Each has stage_<name>_env and stage_<name>_cases.
STAGES=(softhsm kryoptic bouncyhsm nethsm card migration pgmigration resilience regression separated install cluster)

stage_wanted() {
    [[ ${#SELECTED_STAGES[@]} -eq 0 ]] && return 0
    local stage
    for stage in "${SELECTED_STAGES[@]}"; do [[ "$stage" == "$1" ]] && return 0; done
    return 1
}

RESULTS="$ROOT/.work/suite-results/$(date -u +%Y%m%d-%H%M%S)"
SUITE_LIST="$RESULTS/cases.txt"
mkdir -p "$RESULTS/logs" "$RESULTS/work"
: > "$RESULTS/results.tsv"

if [[ "$SUITE_MODE" == "list" ]]; then
    for stage in "${STAGES[@]}"; do
        stage_wanted "$stage" && "stage_${stage}_cases"
    done
    [[ -f "$SUITE_LIST" ]] && cat "$SUITE_LIST"
    rm -rf "$RESULTS"
    exit 0
fi

{
    echo "date:     $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "level:    $SUITE_LEVEL${SUITE_FILTER:+, filter $SUITE_FILTER}${SELECTED_STAGES[0]:+, stages ${SELECTED_STAGES[*]}}"
    echo "commit:   $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)$(git -C "$ROOT" diff --quiet 2>/dev/null || echo ' (with local changes)')"
    echo "host:     $(uname -sm), $(docker version --format 'docker {{.Server.Version}}' 2>/dev/null || echo 'docker ?')"
    echo "platform: ${DOCKER_DEFAULT_PLATFORM:-default of the host}"
    echo "verifier: $(openssl version)"
} > "$RESULTS/run-info.txt"
cat "$RESULTS/run-info.txt"
openssl_knows ML-DSA-65 || echo "WARNING: this OpenSSL does not know ML-DSA; the cases verified by both verifiers will fail."

for stage in "${STAGES[@]}"; do
    stage_wanted "$stage" || continue
    # Start the environment of a stage only when one of its cases is selected.
    SUITE_MODE=list; rm -f "$SUITE_LIST"
    "stage_${stage}_cases"
    SUITE_MODE=run
    [[ -s "$SUITE_LIST" ]] || continue
    # NetHSM comes as an x86-64 image only, and is unreliable under emulation: elsewhere, only when it is asked for.
    if [[ "$stage" == "nethsm" && ${#SELECTED_STAGES[@]} -eq 0 && "$(docker version --format '{{.Server.Arch}}')" != "amd64" ]]; then
        printf '%s\t%s\t%s\t%s\n' "nethsm/setup/environment" SKIP 0 "x86-64 only; --stage nethsm tries it under emulation" >> "$RESULTS/results.tsv"
        continue
    fi
    printf '\n==== stage %s: %s cases\n' "$stage" "$(wc -l < "$SUITE_LIST" | tr -d ' ')"
    if "stage_${stage}_env"; then
        "stage_${stage}_cases"
    else
        printf '%s\t%s\t%s\t%s\n' "$stage/setup/environment" FAIL 0 "the environment did not start" >> "$RESULTS/results.tsv"
    fi
    env_down "$stage"
done

ln -sfn "$(basename "$RESULTS")" "$ROOT/.work/suite-results/latest"
python3 "$ROOT/scripts/suite/report.py" "$RESULTS"
