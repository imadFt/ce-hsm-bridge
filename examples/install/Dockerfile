# syntax=docker/dockerfile:1
# SPDX-License-Identifier: LGPL-2.1-or-later
# The ce-hsm-bridge image plus the PKCS#11 library of your HSM.
# The files of the HSM vendor come from the build context "hsm-client": see
# compose.yaml and docs/install.md. Do not publish the resulting image: the
# vendor's license usually forbids it.
ARG BRIDGE_IMAGE=ce-hsm-bridge:9.6.3
FROM ${BRIDGE_IMAGE}
# Path of the PKCS#11 library in the image, and its name in the administration pages.
ARG HSM_LIBRARY=/opt/hsm/libpkcs11.so
ARG HSM_NAME=HSM
USER 0
COPY --from=hsm-client / /opt/hsm/
# Stop here, and not when the CA starts, if the library is not where it should
# be, is for another architecture, or needs a system library that is missing.
RUN test -f "${HSM_LIBRARY}" || { echo "no file ${HSM_LIBRARY}: check HSM_LIBRARY and the hsm-client directory" >&2; exit 1; }; \
    ldd "${HSM_LIBRARY}" > /tmp/ldd.txt 2>&1 || { cat /tmp/ldd.txt >&2; exit 1; }; \
    if grep "not found" /tmp/ldd.txt >&2; then echo "install the missing libraries in this Dockerfile" >&2; exit 1; fi; \
    rm -f /tmp/ldd.txt
# 84 is free in the library list of CE 9.6.3.
RUN printf '\n%s\n%s\n' "cryptotoken.p11.lib.84.name=${HSM_NAME}" "cryptotoken.p11.lib.84.file=${HSM_LIBRARY}" \
        >> /opt/keyfactor/ejbca/conf/web.properties
USER 10001
