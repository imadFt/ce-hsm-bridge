# SPDX-License-Identifier: LGPL-2.1-or-later
# Sourced by the scripts that build images.

# build_images <command...>: runs an image build and tries it a second time when
# it fails, because the builds download packages and a mirror may not answer.
# The output is shown only on failure.
build_images() {
    local output attempt
    output="$(mktemp)"
    for attempt in 1 2; do
        if BUILDKIT_PROGRESS=plain "$@" > "$output" 2>&1; then
            rm -f "$output"
            return 0
        fi
        echo "image build failed (attempt $attempt of 2):" >&2
        tail -n 40 "$output" >&2
        [[ "$attempt" -eq 2 ]] || sleep "${BUILD_RETRY_DELAY:-20}"
    done
    rm -f "$output"
    return 1
}
