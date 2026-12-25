#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Writes the release archive; called by scripts/release.sh.

Compares the archives rebuilt by docker/Dockerfile with the official ones, and
keeps only the entries that differ: nothing else of CE is redistributed.

Usage: release-archive.py <tree> <built> <official> <output> <name> <time>
"""
import gzip
import io
import os
import sys
import tarfile
import zipfile

tree, built, official, output, name, stamp = sys.argv[1:]
stamp = int(stamp)

# Rebuilt archive -> its places in the official distribution.
ARCHIVES = {
    "cesecore-ejb.jar": ["ejbca.ear/cesecore-ejb.jar"],
    "ejbca-ejb.jar": ["ejbca.ear/ejbca-ejb.jar"],
    "adminweb.war": ["ejbca.ear/adminweb.war"],
    "lib/cesecore-ejb-interface.jar": ["ejbca.ear/lib/cesecore-ejb-interface.jar",
                                       "ejbca-ejb-cli/lib/cesecore-ejb-interface.jar"],
    "lib/cesecore-common.jar": ["ejbca.ear/lib/cesecore-common.jar",
                                "ejbca-ejb-cli/lib/cesecore-common.jar"],
    "cli/ejbca-ejb-cli.jar": ["ejbca-ejb-cli/ejbca-ejb-cli.jar"],
}


DIST = "/opt/keyfactor/ejbca/dist/"


def official_file(path):
    """Some files of the distribution are absolute links to others of it."""
    full = os.path.join(official, path)
    if os.path.islink(full):
        link = os.readlink(full)
        if not link.startswith(DIST):
            sys.exit(f"{path}: unexpected link to {link}")
        return official_file(link[len(DIST):])
    return full


def entries(path):
    with zipfile.ZipFile(path) as archive:
        return {i.filename: archive.read(i) for i in archive.infolist() if not i.is_dir()}


files = {}
for source, targets in ARCHIVES.items():
    new = entries(os.path.join(built, source))
    for target in targets:
        old = entries(official_file(target))
        if old.keys() - new.keys():
            sys.exit(f"{target}: entries are missing in the rebuilt archive")
        changed = [e for e in sorted(new) if old.get(e) != new[e]]
        if not changed or not all(e.endswith(".class") for e in changed):
            sys.exit(f"{target}: unexpected changes: {changed}")
        for entry in changed:
            files[f"prebuilt/classes/{target}/{entry}"] = (new[entry], 0o644)
            print(f"{target}: {entry}{'' if entry in old else ' (new)'}")

jars = [j for j in sorted(os.listdir(os.path.join(built, "lib"))) if j.startswith("ce-hsm-bridge-")]
if len(jars) != 2:
    sys.exit(f"expected two crypto token JARs, found {jars}")
for jar in jars:
    with open(os.path.join(built, "lib", jar), "rb") as f:
        files[f"prebuilt/jars/{jar}"] = (f.read(), 0o644)

for directory, _, names in os.walk(tree):
    for file in names:
        path = os.path.join(directory, file)
        with open(path, "rb") as f:
            files[os.path.relpath(path, tree)] = (f.read(), 0o755 if os.access(path, os.X_OK) else 0o644)

# Fixed order, owner and dates: the same input gives the same bytes.
with open(output, "wb") as raw, gzip.GzipFile("", "wb", 9, raw, 0) as packed, \
        tarfile.open(fileobj=packed, mode="w", format=tarfile.PAX_FORMAT) as tar:
    for path in sorted(files):
        data, mode = files[path]
        info = tarfile.TarInfo(f"{name}/{path}")
        info.size, info.mode, info.mtime = len(data), mode, stamp
        tar.addfile(info, io.BytesIO(data))
print(f"{len(files)} files, {os.path.getsize(output)} bytes")
