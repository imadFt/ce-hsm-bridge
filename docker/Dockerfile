# syntax=docker/dockerfile:1
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Two images matter:
#   bridge   the official EJBCA CE image with the classes changed by
#            ce-patches/ rebuilt from the CE source tree, and the ce-hsm-bridge
#            crypto token JARs (classic PKCS#11 and PKCS#11 3.2) added to the
#            EAR. No HSM library: add the one of your HSM, see docs/install.md.
#   patched  bridge plus software HSMs (SoftHSM2, Kryoptic), for tests and
#            demos only.
#
# Other targets: hsm-tools (HSM initialisation and inspection) and
# p11v32-test (unit tests of the PKCS#11 3.2 token).
#
# Build context: the repository root.

ARG CE_VERSION=9.6.3
ARG CE_IMAGE=keyfactor/ejbca-ce:${CE_VERSION}
# Last official CE image that still has the PKCS#11 crypto token; used by the migration test only.
ARG LEGACY_CE_IMAGE=keyfactor/ejbca-ce:9.3.7

FROM ${CE_IMAGE} AS ce-official

# ---------------------------------------------------------------------------
FROM eclipse-temurin:17-jdk AS build
ARG CE_VERSION
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/*

# Upstream CE source at the release tag, plus our patch series.
RUN git clone --quiet --depth 1 --branch "r${CE_VERSION}" https://github.com/Keyfactor/ejbca-ce.git /src/ejbca-ce
COPY ce-patches/r${CE_VERSION}/ /src/ce-patches/
RUN cd /src/ejbca-ce && git apply --verbose /src/ce-patches/*.patch

RUN cd /src/ejbca-ce \
 && ./gradlew --no-daemon -q -Pedition=ce \
      :modules:cesecore-common:classes \
      :modules:cesecore-ejb-interface:classes \
      :modules:cesecore-ejb:classes \
      :modules:ejbca-ejb:classes \
      :modules:ejbca-ejb-cli:classes \
      :modules:admin-gui:classes

# The crypto token modules.
COPY settings.gradle.kts gradlew LICENSE NOTICE /src/ce-hsm-bridge/
COPY gradle/ /src/ce-hsm-bridge/gradle/
COPY pkcs11-token/ /src/ce-hsm-bridge/pkcs11-token/
COPY p11v32-token/ /src/ce-hsm-bridge/p11v32-token/
RUN cd /src/ce-hsm-bridge \
 && ./gradlew --no-daemon -q -PceHome=/src/ejbca-ce :pkcs11-token:jar :p11v32-token:jar \
 && mkdir -p /out/lib /out/cli/lib \
 && cp pkcs11-token/build/libs/*.jar p11v32-token/build/libs/*.jar /out/lib/

# Take the official archives and replace only the classes touched by the
# patches, so that everything else stays byte-identical to the official build.
ARG EAR=/opt/keyfactor/ejbca/dist/ejbca.ear
ARG CLI=/opt/keyfactor/ejbca/dist/ejbca-ejb-cli
COPY --from=ce-official ${EAR}/cesecore-ejb.jar ${EAR}/ejbca-ejb.jar ${EAR}/adminweb.war /out/
COPY --from=ce-official ${EAR}/lib/cesecore-ejb-interface.jar ${EAR}/lib/cesecore-common.jar /out/lib/
COPY --from=ce-official ${CLI}/ejbca-ejb-cli.jar /out/cli/
COPY docker/patch-jar.sh /usr/local/bin/patch-jar.sh
RUN set -e; m=/src/ejbca-ce/modules; c=build/classes/java/main \
 && patch-jar.sh /out/lib/cesecore-common.jar        $m/cesecore-common/$c        "" org/cesecore/keys/token/ExternalPkcs11CryptoTokens \
 && patch-jar.sh /out/lib/cesecore-ejb-interface.jar $m/cesecore-ejb-interface/$c "" org/cesecore/keys/token/CryptoTokenSessionLocal \
 && patch-jar.sh /out/cesecore-ejb.jar               $m/cesecore-ejb/$c           "" org/cesecore/keys/token/CryptoTokenSessionBean \
 && patch-jar.sh /out/ejbca-ejb.jar                  $m/ejbca-ejb/$c              "" org/ejbca/core/ejb/StartupSingletonBean \
 && patch-jar.sh /out/cli/ejbca-ejb-cli.jar          $m/ejbca-ejb-cli/$c          "" org/ejbca/ui/cli/cryptotoken/CryptoTokenCreateCommand \
 && patch-jar.sh /out/adminweb.war                   $m/admin-gui/$c "WEB-INF/classes/" org/ejbca/ui/web/admin/cryptotoken/CryptoTokenMBean \
 && cp /out/lib/cesecore-common.jar /out/lib/cesecore-ejb-interface.jar /out/cli/lib/ \
 && chmod -R a+rX /out

# ---------------------------------------------------------------------------
# SoftHSM2 built from source at a pinned commit. The released versions (up to
# 2.7.0) have no ML-DSA; the development branch has it. Same OS family as the
# CE image, so the library can be copied into it.
FROM almalinux:9 AS softhsm-build
ARG SOFTHSM_COMMIT=ad79831aee06c4c6bde13c3f14d9cc6c4913281f
RUN dnf install -y -q git gcc-c++ make autoconf automake libtool openssl-devel sqlite-devel pkgconf-pkg-config \
 && dnf clean all
RUN git clone --quiet https://github.com/softhsm/SoftHSMv2.git /src/softhsm \
 && cd /src/softhsm \
 && git checkout --quiet "${SOFTHSM_COMMIT}" \
 && sh autogen.sh >/dev/null 2>&1 \
 && ./configure --prefix=/usr --libdir=/usr/lib64 --sysconfdir=/etc --localstatedir=/var --disable-gost > /tmp/configure.log \
 && grep -q "checking for ML-DSA support... yes" /tmp/configure.log \
 && make -j"$(nproc)" >/dev/null 2>&1 \
 && make install DESTDIR=/out >/dev/null 2>&1 \
 && mkdir -p /out/usr/lib64/pkcs11 \
 && cp /out/usr/lib64/softhsm/libsofthsm2.so /out/usr/lib64/pkcs11/libsofthsm2.so

# ---------------------------------------------------------------------------
# Kryoptic: a second, independent software implementation of PKCS#11 3.2
# (Rust, on OpenSSL), with ML-DSA and SLH-DSA. Apache License 2.0. The tokens
# are tested against it so that nothing depends on SoftHSM2's behaviour alone.
# Its own SQLite is built in: the distribution's is too old for it.
FROM almalinux:9 AS kryoptic-build
ARG KRYOPTIC_VERSION=v1.5.5
RUN dnf install -y -q git cargo rust clang openssl-devel pkgconf-pkg-config && dnf clean all
RUN git clone --quiet --depth 1 --branch "${KRYOPTIC_VERSION}" https://github.com/latchset/kryoptic.git /src/kryoptic \
 && cd /src/kryoptic \
 && CONFDIR=/etc cargo build --quiet --release --features standard,pqc,rusqlite/bundled \
 && mkdir -p /out && cp target/release/libkryoptic_pkcs11.so /out/

# ---------------------------------------------------------------------------
# Software HSMs and PKCS#11 command line tools.
FROM almalinux:9 AS hsm-tools
RUN dnf install -y -q epel-release \
 && dnf install -y -q opensc openssl sqlite-libs libstdc++ \
 && dnf clean all \
 && mkdir -p /var/lib/softhsm/tokens /var/lib/kryoptic \
 && chown -R 10001:0 /var/lib/softhsm /var/lib/kryoptic \
 && chmod -R 0770 /var/lib/softhsm /var/lib/kryoptic
COPY --from=kryoptic-build /out/libkryoptic_pkcs11.so /usr/lib64/pkcs11/libkryoptic_pkcs11.so
COPY docker/kryoptic.conf /etc/kryoptic.conf
COPY --from=softhsm-build /out/usr/lib64/pkcs11/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so
COPY --from=softhsm-build /out/usr/bin/softhsm2-util /usr/bin/softhsm2-util
COPY docker/softhsm2.conf /etc/softhsm2.conf
COPY docker/hsm-init.sh /usr/local/bin/hsm-init.sh
ENV SOFTHSM2_CONF=/etc/softhsm2.conf KRYOPTIC_CONF=/etc/kryoptic.conf
USER 10001:0

# ---------------------------------------------------------------------------
# The HSM zone of the separated environment: the software HSM, its token
# files, and p11-kit's server, which lends the tokens to the CA zone over a
# socket. The CA zone never sees the token files.
FROM hsm-tools AS hsm-server
USER 0
RUN dnf install -y -q p11-kit-server && dnf clean all && mkdir -p /run/p11-kit && chown 10001:0 /run/p11-kit
COPY docker/hsm-server.sh /usr/local/bin/hsm-server.sh
USER 10001:0
ENTRYPOINT ["/usr/local/bin/hsm-server.sh"]

# ---------------------------------------------------------------------------
# Environment for the unit tests of the PKCS#11 3.2 token: a JDK next to the
# software HSM. Used by scripts/test-p11v32.sh.
FROM hsm-tools AS p11v32-test
USER 0
RUN dnf install -y -q java-17-openjdk-devel tar && dnf clean all
ENV JAVA_HOME=/usr/lib/jvm/java-17-openjdk

# The released SoftHSM2 of the distribution (2.6.1), as an existing
# installation would have it. The build above needs a newer OpenSSL than the
# older CE images carry.
FROM almalinux:9 AS softhsm-release
RUN dnf install -y -q epel-release && dnf install -y -q softhsm && dnf clean all \
    && mkdir -p /out && cp -L /usr/lib64/pkcs11/libsofthsm2.so /out/libsofthsm2.so

# An unmodified official CE release from before PKCS#11 was removed, with the
# released software HSM library added. The migration test starts from it.
FROM ${LEGACY_CE_IMAGE} AS legacy
USER 0
COPY --from=softhsm-release /out/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so
COPY --from=hsm-tools --chown=10001:0 /var/lib/softhsm /var/lib/softhsm
COPY docker/ejbca-tty.sh /opt/keyfactor/bin/ejbca-tty.sh
COPY docker/softhsm2.conf /etc/softhsm2.conf
ENV SOFTHSM2_CONF=/etc/softhsm2.conf
USER 10001

# A simulated smart card for the tests: pcscd with the virtual reader of
# vsmartcard, OpenSC, and jCardSim running IsoApplet. Test tooling only, none
# of it goes into the CA image except OpenSC's PKCS#11 library (patched-card).
# pcscd is built without polkit (there is no polkit daemon in a container) and
# OpenSC is built from source: the 0.23 of the distribution drives IsoApplet
# with ECDSA hashed by the card only, which no Java PKCS#11 client can use.
FROM almalinux:9 AS card-sim
ARG PCSC_LITE_VERSION=1.9.9
ARG OPENSC_VERSION=0.26.1
ARG VSMARTCARD_COMMIT=3e28d7ec43c0359d1bc701bad725486588040fc5
ARG JCARDSIM_COMMIT=7053179eb0719f1d273f5702c435d6512969a4eb
ARG ISOAPPLET_COMMIT=4cb18c48ec46be738482a62e2ae629322003a5f8
ARG JAVACARD_SDKS_COMMIT=b8a59c0e76454a0c8542dc49cd8b442fa6fd100c
RUN dnf install -y -q epel-release \
 && dnf install -y -q --enablerepo=crb git gcc make autoconf automake libtool pkgconf-pkg-config autoconf-archive flex \
      openssl-devel zlib-devel java-1.8.0-openjdk-devel maven help2man python3 \
 && dnf clean all
# jCardSim needs Java 8; Maven brings a newer one along, so Java 8 goes first.
ENV JAVA_HOME=/usr/lib/jvm/java-1.8.0-openjdk PATH=/usr/lib/jvm/java-1.8.0-openjdk/bin:$PATH
WORKDIR /build
RUN git clone -q --depth 1 --branch ${PCSC_LITE_VERSION} https://github.com/LudovicRousseau/PCSC.git pcsc-lite && cd pcsc-lite \
 && autoreconf -vis >/dev/null 2>&1 \
 && ./configure --prefix=/usr --libdir=/usr/lib64 --sysconfdir=/etc --disable-polkit --disable-libsystemd --disable-libudev \
      --disable-libusb --enable-ipcdir=/run/pcscd >/dev/null \
 && make -s -j4 >/dev/null && make -s install >/dev/null
RUN git clone -q --depth 1 --branch ${OPENSC_VERSION} https://github.com/OpenSC/OpenSC.git && cd OpenSC && ./bootstrap >/dev/null 2>&1 \
 && ./configure --prefix=/usr --libdir=/usr/lib64 --sysconfdir=/etc --disable-doc --disable-tests --disable-notify >/dev/null \
 && make -s -j4 >/dev/null 2>&1 && make -s install >/dev/null
RUN git init -q vsmartcard && cd vsmartcard && git fetch -q --depth 1 https://github.com/frankmorgner/vsmartcard.git ${VSMARTCARD_COMMIT} \
 && git checkout -q FETCH_HEAD && cd virtualsmartcard && autoreconf -vis >/dev/null 2>&1 && ./configure --sysconfdir=/etc >/dev/null \
 && make -s -j4 >/dev/null && make -s install >/dev/null
# jCardSim builds against the Java Card API of Oracle's SDK, fetched here and not redistributed.
RUN git init -q oracle_javacard_sdks && cd oracle_javacard_sdks \
 && git fetch -q --depth 1 https://github.com/martinpaljak/oracle_javacard_sdks.git ${JAVACARD_SDKS_COMMIT} && git checkout -q FETCH_HEAD
ENV JC_HOME=/build/oracle_javacard_sdks/jc222_kit JC_CLASSIC_HOME=/build/oracle_javacard_sdks/jc305u3_kit
RUN git init -q jcardsim && cd jcardsim && git fetch -q --depth 1 https://github.com/Jakuje/jcardsim.git ${JCARDSIM_COMMIT} \
 && git checkout -q FETCH_HEAD && mvn -q initialize && mvn -q clean install -DskipTests \
 && mkdir -p /opt/card-sim && cp target/jcardsim-3.0.5-SNAPSHOT.jar /opt/card-sim/jcardsim.jar
RUN git init -q IsoApplet && cd IsoApplet && git fetch -q --depth 1 https://github.com/philipWendland/IsoApplet.git ${ISOAPPLET_COMMIT} \
 && git checkout -q FETCH_HEAD && mkdir -p /opt/card-sim/applet \
 && javac -nowarn -classpath /opt/card-sim/jcardsim.jar -d /opt/card-sim/applet src/xyz/wendland/javacard/pki/isoapplet/*.java
RUN mkdir -p /run/pcscd
COPY docker/card-sim.sh /usr/local/bin/card-sim.sh
ENTRYPOINT ["/usr/local/bin/card-sim.sh"]

# ---------------------------------------------------------------------------
FROM ${CE_IMAGE} AS bridge
USER 0
COPY --from=build /out/cesecore-ejb.jar /out/ejbca-ejb.jar /out/adminweb.war /opt/keyfactor/ejbca/dist/ejbca.ear/
COPY --from=build /out/lib/ /opt/keyfactor/ejbca/dist/ejbca.ear/lib/
COPY --from=build /out/cli/ /opt/keyfactor/ejbca/dist/ejbca-ejb-cli/
COPY docker/ejbca-tty.sh /opt/keyfactor/bin/ejbca-tty.sh
COPY LICENSE NOTICE /licenses/ce-hsm-bridge/
USER 10001

# The CA image of the tests and demos: the same, plus the software HSMs.
FROM bridge AS patched
USER 0
COPY --from=hsm-tools /usr/lib64/pkcs11/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so
COPY --from=hsm-tools --chown=10001:0 /var/lib/softhsm /var/lib/softhsm
COPY --from=hsm-tools /usr/lib64/pkcs11/libkryoptic_pkcs11.so /usr/lib64/pkcs11/libkryoptic_pkcs11.so
COPY --from=hsm-tools --chown=10001:0 /var/lib/kryoptic /var/lib/kryoptic
COPY docker/softhsm2.conf /etc/softhsm2.conf
COPY docker/kryoptic.conf /etc/kryoptic.conf
ENV SOFTHSM2_CONF=/etc/softhsm2.conf KRYOPTIC_CONF=/etc/kryoptic.conf
USER 10001

# The CA image of the card tests: the same, plus OpenSC's PKCS#11 library and
# the PC/SC client library it loads.
FROM patched AS patched-card
USER 0
COPY --from=card-sim /usr/lib64/pkcs11/opensc-pkcs11.so /usr/lib64/pkcs11/opensc-pkcs11.so
COPY --from=card-sim /usr/lib64/libopensc.so.12 /usr/lib64/libopensc.so.12
COPY --from=card-sim /usr/lib64/libpcsclite.so.1 /usr/lib64/libpcsclite.so.1
COPY --from=card-sim /usr/share/opensc /usr/share/opensc
COPY --from=card-sim /etc/opensc.conf /etc/opensc.conf
USER 10001

# The CA image of the separated environment: the same, with the p11-kit client
# of the HSM zone. The p11-kit 0.25.3 of the CE image talks to the 0.26.4
# server, but key generation then fails with CKR_DEVICE_MEMORY; with the same
# version on both sides it works. The library comes from the same distribution.
FROM patched AS patched-remote
USER 0
COPY --from=hsm-server /usr/lib64/libp11-kit.so.0.4.10 /usr/lib64/libp11-kit.so.0.4.10
RUN ln -sf libp11-kit.so.0.4.10 /usr/lib64/libp11-kit.so.0 \
 && test "$(readlink -f /usr/lib64/p11-kit-proxy.so)" = /usr/lib64/libp11-kit.so.0.4.10
# The administration pages only offer the PKCS#11 libraries that CE has in its
# list; the command line takes any path. 84 is free in the list of CE 9.6.3.
RUN printf '\n%s\n%s\n' \
        'cryptotoken.p11.lib.84.name=p11-kit proxy (HSM in another zone)' \
        'cryptotoken.p11.lib.84.file=/usr/lib64/p11-kit-proxy.so' \
        >> /opt/keyfactor/ejbca/conf/web.properties
USER 10001
