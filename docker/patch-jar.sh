#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
# Replaces or adds compiled classes in an existing JAR or WAR, leaving every
# other entry as it is.
#
# Usage: patch-jar.sh <archive> <classes directory> <prefix in archive> <class>...
#   <prefix in archive> is "" for a JAR and "WEB-INF/classes/" for a WAR.
#   <class> is a path without ".class", e.g. org/example/Foo; nested classes
#   (Foo$Bar) are included.
set -eu

archive="$1"; classes="$2"; prefix="$3"
shift 3
stage="$(mktemp -d)"
for class in "$@"; do
    found=0
    for file in "$classes/$class.class" "$classes/$class"\$*.class; do
        [ -f "$file" ] || continue
        relative="${file#"$classes/"}"
        mkdir -p "$stage/$prefix$(dirname "$relative")"
        cp "$file" "$stage/$prefix$relative"
        echo "$(basename "$archive"): $prefix$relative"
        found=1
    done
    [ "$found" -eq 1 ] || { echo "patch-jar: class $class not found under $classes" >&2; exit 1; }
done
( cd "$stage" && jar uf "$archive" . )
rm -rf "$stage"
