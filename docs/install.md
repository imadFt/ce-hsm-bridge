# Installing EJBCA CE with ce-hsm-bridge and your HSM

*[Version française](install.fr.md)*

This guide goes from nothing to a CA that signs with a key in your HSM, in
containers: EJBCA CE 9.6.3, a MariaDB database, and the PKCS#11 library of
your HSM. It uses the files of [examples/install](../examples/install).

- You already run a CA with an HSM: read
  [the migration guide](migration.md), which says what to take from here.
  **Do not run step 3 on your own**: it starts a new, empty database.
- You run EJBCA without containers: see [Without containers](#without-containers).

**What was tested.** The test suite follows this guide with these same files
(`scripts/suite.sh --stage install`), but with a software HSM in the role of
the vendor's library. No hardware HSM was tested. Try it on a test partition
first, never directly on the partition of a production CA.

## What you need

- Docker with Compose 2.24 or later, `curl`, `openssl`; `git` to compile it
  yourself.
- The **PKCS#11 client of your HSM for Linux**: the library (`.so`), its
  configuration, and the certificates or keys it uses to reach the HSM.
  - The library must be for the architecture of the server (x86-64 or arm64).
  - The image is AlmaLinux 9: take the vendor's build for RHEL 9.
- A partition, also called slot or token, already initialised with your
  vendor's tools, with its label and its user PIN.
- For post-quantum keys: an HSM and a library that implement ML-DSA or
  SLH-DSA with the mechanisms of PKCS#11 3.2, not with proprietary ones.

## 1. Build the image

Either way gives the same image: the official one of EJBCA CE 9.6.3, with the
two crypto tokens and the few classes changed by the patches. It has no HSM
library.

### From the download, without compiling

```bash
curl -fLO https://github.com/imadFt/ce-hsm-bridge/releases/download/v0.1.2/ce-hsm-bridge-0.1.2-ce9.6.3.tar.gz
```

```bash
curl -fLO https://github.com/imadFt/ce-hsm-bridge/releases/download/v0.1.2/ce-hsm-bridge-0.1.2-ce9.6.3.tar.gz.sha256
```

Check the file; the answer must be `OK`:

```bash
sha256sum -c ce-hsm-bridge-0.1.2-ce9.6.3.tar.gz.sha256
```

Unpack it, then build the image:

```bash
tar -xzf ce-hsm-bridge-0.1.2-ce9.6.3.tar.gz && cd ce-hsm-bridge-0.1.2-ce9.6.3
```

```bash
docker build -f docker/Dockerfile.release -t ce-hsm-bridge:9.6.3 .
```

Docker downloads the official image and adds the compiled classes to it.
Continue with [step 2](#2-add-the-files-of-your-hsm).

### From the source

```bash
git clone https://github.com/imadFt/ce-hsm-bridge.git
```

```bash
cd ce-hsm-bridge
```

```bash
docker build -f docker/Dockerfile --target bridge -t ce-hsm-bridge:9.6.3 .
```

`--target bridge` matters: the other targets contain software HSMs and are
for tests.

To check a download against the source, run `scripts/release.sh` in a clone at
the tag of the release: it gives the same archive, with the same SHA-256.

## 2. Add the files of your HSM

```bash
cd examples/install
```

Put the vendor's files in `hsm/`. They end up in `/opt/hsm` in the image. For
example `hsm/lib/libvendor.so` becomes `/opt/hsm/lib/libvendor.so`.

Create `.env` with the settings, without any secret:

```properties
HSM_LIBRARY=/opt/hsm/lib/libvendor.so
HSM_NAME=My HSM
EJBCA_HOSTNAME=ca.example.org
```

| Setting | Meaning |
|---|---|
| `HSM_LIBRARY` | Path of the library **in the image** |
| `HSM_NAME` | Name shown in the administration pages |
| `EJBCA_HOSTNAME` | Name under which administrators reach the CA; it goes into the TLS certificate |
| `EJBCA_BIND` | Address on which the ports open; `127.0.0.1` by default, so only this machine. For access from other machines, set the server's address, and have `EJBCA_HOSTNAME` resolve to it |

If the library needs environment variables, such as the path of its
configuration file, put them in `hsm.env`, one `NAME=value` per line. The
paths are those in the image, under `/opt/hsm`. **Never put the PIN there.**

`hsm/`, `hsm.env`, `.env` and `secrets/` are ignored by git. Do not publish
the image you build: it contains your vendor's files.

## 3. Start

Create the database password:

```bash
install -d -m 700 secrets && openssl rand -hex 24 > secrets/db_password
```

The directory is closed to other users; the file itself must stay readable
for the user of the database container. The official image of CE takes
this password only from the environment, so export it in your shell:

```bash
export DB_PASSWORD="$(cat secrets/db_password)"
```

```bash
docker compose up -d --build
```

The build stops with a message when the library is not at `HSM_LIBRARY`, is
for another architecture, or needs a system library that the image does not
have. In the last case, install that library in `examples/install/Dockerfile`.

The first start takes a few minutes. Then:

```bash
docker compose logs ejbca | grep -A 6 "SuperAdmin client certificate"
```

shows a URL and a one-time code to enrol the certificate of the first
administrator. Open that URL with your port (8443 by default) and download the
certificate, a `.p12` file; the same code opens it. Import it in your browser,
then open `https://<EJBCA_HOSTNAME>:8443/ejbca/adminweb/`.

This first start also creates `ManagementCA`, a small internal CA with a
software key. It only issues the TLS and administrator certificates.

## 4. Connect the HSM

In the administration pages: **CA Functions → Crypto Tokens**, then create a new
crypto token.

| Field | Value |
|---|---|
| Type | `PKCS#11 v3.2` for a new CA, `PKCS#11` for the classic token |
| Library | the name you gave in `HSM_NAME` |
| Reference Type | `Slot/Token Label` |
| Reference | your partition, chosen in the list |
| Authentication Code | the user PIN, twice |
| Auto-activation | see [Day to day](#day-to-day) |

Or on the command line, where the PIN is asked at a prompt:

```bash
docker compose exec ejbca /opt/keyfactor/bin/ejbca-tty.sh cryptotoken create \
    --token MyToken --type Pkcs11V32CryptoToken \
    --lib /opt/hsm/lib/libvendor.so --slotlabeltype SLOT_LABEL --slotlabel my-partition \
    --pin null --autoactivate false
```

Use `ejbca-tty.sh`: the `ejbca.sh` of the official image cannot ask a
question. Never write the PIN in the command.

**Which type?** The [README](../README.md) compares them. Two crypto tokens on
the same partition share its login: give each its own partition.

## 5. Check before creating a real CA

Generate a key and test it:

```bash
docker compose exec ejbca /opt/keyfactor/bin/ejbca.sh cryptotoken generatekey --token MyToken --alias testKey --keyspec secp256r1
```

```bash
docker compose exec ejbca /opt/keyfactor/bin/ejbca.sh cryptotoken testkey --token MyToken --alias testKey
```

Expected: `Key pair tested successfully`. Then look at the key with your
vendor's own tool: it must be there, sensitive and not extractable. Remove it
with `cryptotoken removekey`.

For post-quantum keys, do the same with `--keyspec ML-DSA-65`. An HSM that
does not support it answers `MECHANISM_INVALID`, and no key is created.

You can then create the CA as usual, under **Certification Authorities**, on
this crypto token. Please also [report the result](hsm-compatibility.md) for
your HSM model, good or bad.

## Day to day

- **PIN.** Without auto-activation, someone gives the PIN after each restart
  (`cryptotoken activate`, with `ejbca-tty.sh`, or the administration pages).
  With auto-activation, EJBCA keeps the PIN in its database, obfuscated but
  not encrypted by default: protect the database and its backups accordingly.
- **After the HSM was unreachable**, a crypto token may stay offline.
  Activate it again; if that is not enough, restart the `ejbca` container.
- **Backup.** Back up the database, the `ejbca-data` volume, and the HSM with
  your vendor's procedure. A database without its HSM keys does not restore a CA.
- **Updating the image.** Build the new `bridge` image, then
  `docker compose up -d --build`. The database and the HSM are not touched.
  Back up the database first when the version of CE changes.
- **`docker compose down` keeps the data; `down --volumes` deletes the
  database.**

## When it does not work

| Symptom | Where to look |
|---|---|
| The build stops on `no file ...` | `HSM_LIBRARY` is a path in the image, starting with `/opt/hsm` |
| The build stops on `not found` | A system library is missing: add it in `examples/install/Dockerfile` |
| The library is not in the list of the pages | `docker compose exec ejbca tail -2 /opt/keyfactor/ejbca/conf/web.properties` |
| No slot in the list | The library does not reach the HSM: its configuration, `hsm.env`, the network, file permissions (the CA runs as user 10001) |
| `MECHANISM_INVALID` | The HSM or its policy refuses the mechanism. For RSA and ECDSA, try `hashing = hsm` ([the token](token.md#hashing-by-the-ca-or-by-the-hsm)) |
| `Authorization Denied` | Use `https` and choose the administrator certificate |

Most vendors provide a way to log the PKCS#11 calls of their library: it is
the fastest diagnosis. Such a log may contain sensitive data; read it before
sharing it.

## Without containers

For CE deployed by hand on WildFly, build an `ejbca.ear` from the source of
CE with the patches and the two crypto token JARs. It needs a JDK 17. In a
directory that already contains the clone of `ce-hsm-bridge`:

```bash
git clone --depth 1 --branch r9.6.3 https://github.com/Keyfactor/ejbca-ce.git
```

```bash
git -C ejbca-ce apply "$PWD"/ce-hsm-bridge/ce-patches/r9.6.3/*.patch
```

```bash
(cd ce-hsm-bridge && ./gradlew -PceHome="$PWD/../ejbca-ce" :pkcs11-token:jar :p11v32-token:jar)
```

```bash
mkdir -p bridge-jars && cp ce-hsm-bridge/*/build/libs/*.jar bridge-jars/
```

```bash
(cd ejbca-ce && ./gradlew -Pedition=ce -PextraEarLibDir="$PWD/../bridge-jars" ear)
```

The result is `ejbca-ce/build/libs/ejbca.ear`. Deploy it in place of the
official one, following the installation documentation of EJBCA CE for the
rest: WildFly, the data source `java:/EjbcaDS`, TLS.

Good to know:

- **What was tested:** this EAR, deployed in the WildFly 39 of the official
  container with MariaDB; it starts, and both types of crypto token generate a
  key. No WildFly installed by hand on a server was tested.
- This build is made for MariaDB or MySQL by default. For another database,
  set it as for any build of CE.
- The command line of CE is patched too. Until you deploy a patched one,
  create the `PKCS#11 v3.2` crypto tokens in the administration pages.
- To see your library in the administration pages, add it to `web.properties`:
  see [below](#a-pkcs11-library-that-the-administration-pages-do-not-list).

## A PKCS#11 library that the administration pages do not list

The pages only offer the PKCS#11 libraries of a list, and among those the ones
whose file exists on the server. CE lists the usual vendor paths. For any other
path, add two lines to `conf/web.properties` with a number between 0 and 255
that is not used yet, then restart CE:

```properties
cryptotoken.p11.lib.84.name=My HSM
cryptotoken.p11.lib.84.file=/path/to/the/library.so
```

`ejbca.sh cryptotoken create --lib` takes any path without this. The image of
the separated environment lists `p11-kit-proxy.so` this way.
