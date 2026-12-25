# ce-hsm-bridge

*[Version française, plus pédagogique](README.fr.md)*

HSM support for EJBCA® Community Edition: the classic PKCS#11 crypto token,
restored, and a new PKCS#11 3.2 crypto token with post-quantum signatures.

> **Not affiliated with, endorsed by, or supported by Keyfactor.** EJBCA is a
> registered trademark of its owner and is used here only to describe
> compatibility. This project contains no code from EJBCA Enterprise Edition.

**Status: experimental.** Everything below was tested with four software HSMs
(SoftHSM2, Kryoptic, Bouncy HSM and NetHSM) and a simulated smart card, on arm64 and x86-64,
mostly through the command line. No hardware HSM, no security review. Do not put a production CA on it
without doing your own validation. See [Limits](#limits).

| You want to | Go to |
|---|---|
| **Repair a CA that no longer starts after an upgrade** | [EJBCA no longer starts](docs/blocked.md) |
| Download it | [Releases](https://github.com/imadFt/ce-hsm-bridge/releases), then the [installation guide](docs/install.md) |
| Install it with your own HSM | [Installation guide](docs/install.md) |
| Move an existing CA to it | [Migration guide](docs/migration.md) |
| Know whether your HSM works | [HSM compatibility](docs/hsm-compatibility.md) |
| Just see it work | [Demo](#demo) |
| Know the PKCS#11 3.2 token in detail | [The token](docs/token.md) |
| Run the tests | [Test suite](docs/testing.md) |

## Why

Official CE releases from 9.6.2 on no longer contain HSM crypto tokens, and
refuse to start when the database holds one. An installation that kept its CA
keys in an HSM cannot move to a current CE without either moving its keys or
changing edition. This project lets it keep CE and keep its keys where they
are.

## What is in the box

| Part | What it is |
|---|---|
| `pkcs11-token/` | The classic `PKCS11CryptoToken` (SunPKCS11), taken from an earlier LGPL release of CE, under its original class name so that existing database rows keep working. |
| `p11v32-token/` | `Pkcs11V32CryptoToken`, a new crypto token written from the public specifications (PKCS#11 3.2, FIPS 204, FIPS 205). It talks to the HSM through [jacknji11](https://github.com/joelhockey/jacknji11). |
| `ce-patches/r9.6.3/` | Three small patches to CE 9.6.3: do not abort startup because of a crypto token type, allow extra libraries in the EAR, and let a separately supplied PKCS#11 token register itself. |
| `docker/` | The `Dockerfile` of the image to install (target `bridge`, no software HSM) and of the test images. |
| `examples/install/` | Starting point for a real installation: your HSM library, a database, Compose. |
| `scripts/` | The demo, the end-to-end tests, and the migration helpers. |
| `docs/` | The guides, in English and French. |

Algorithms of the PKCS#11 3.2 token, and what was tested ("as a CA" means
end to end: CA certificate, end entity certificate and CRL, verified by
OpenSSL or Bouncy Castle outside the HSM):

| Family | Unit tests | As a CA |
|---|---|---|
| ML-DSA | ML-DSA-44, -65, -87 | ML-DSA-65 root, ML-DSA-44 subordinate |
| SLH-DSA | all 12 parameter sets | SLH-DSA-SHA2-128s |
| Composite ML-DSA | 14 combinations | ML-DSA-65 + ECDSA P-256, ML-DSA-44 + RSA-PSS 2048, ML-DSA-65 + Ed25519. Both component keys are in the HSM. |
| RSA | PKCS#1 v1.5 and PSS, 2048 and 3072 bits | PKCS#1 v1.5 2048, PSS 3072 |
| ECDSA | P-256, P-384, P-521, brainpoolP256r1 | P-256, P-384 |
| EdDSA | Ed25519 | Ed25519 |

All private keys are generated in the HSM and are not extractable. All
signatures are computed by the HSM. For RSA and ECDSA the message is by
default hashed in the JVM and the digest is signed by the HSM; with the option
`hashing = hsm` the HSM hashes the message itself (see below). Composite
signatures are assembled by Bouncy Castle from two HSM signatures. There is
no cryptographic code of our own.

### Who hashes: the CA or the HSM

Some HSM policies only allow the mechanisms that hash and sign in one step
(`CKM_SHA256_RSA_PKCS`, `CKM_ECDSA_SHA384`, ...); others only offer the plain
ones. The PKCS#11 3.2 token does either, per crypto token:

```properties
# /path/to/token-options.properties
hashing = hsm
```

```bash
ejbca-tty.sh cryptotoken create --token MyToken --type Pkcs11V32CryptoToken \
    --lib /path/to/pkcs11.so --slotlabeltype SLOT_LABEL --slotlabel my-slot \
    --pin null --autoactivate false --attr /path/to/token-options.properties
```

`hashing = ca` (the default) keeps the digest in the JVM. The option only
concerns RSA (PKCS#1 v1.5 and PSS) and ECDSA; the signatures are the same
kind either way. The file is read when the CA starts and when the token is
created: keep it where the CA finds it again, and restart the CA after
changing it. An option that is not understood is refused. Details in
[docs/token.md](docs/token.md#hashing-by-the-ca-or-by-the-hsm).

## Demo

One command; it needs Docker with Compose, `openssl`, `python3` and `curl`.
The first run builds the images and takes a while.

```bash
scripts/demo.sh
```

It starts CE 9.6.3 with both tokens and a software HSM, creates a
PKCS#11 3.2 crypto token, then a root CA and a subordinate CA in ECDSA
(P-256) and in ML-DSA (ML-DSA-65), issues an end entity certificate from each
subordinate CA, and verifies both chains and their CRLs with OpenSSL
(3.5 or later is needed for ML-DSA; with an older one that check is skipped
and reported). Certificates and CRLs are left in `.work/demo/out/`.

```bash
scripts/demo.sh down
```

stops it and deletes its data.

The HSM PINs are random, generated at each start, kept in `.work/` (ignored
by git) and mounted as files. They are typed at the command line prompt of
the CA, never passed as arguments.

## The software HSM in its own zone

```bash
scripts/separated.sh up
scripts/separated.sh down
```

starts CE with the HSM in a separate container that has no network and no
PIN: SoftHSM2 behind `p11-kit server`, reached by the CA through a Unix
socket and `p11-kit-proxy.so`. The CA zone holds no token file. Classic
algorithms work through the socket with both tokens; post-quantum ones do not,
because p11-kit 0.26 does not relay their mechanisms. The design
and the limits are in [docs/separated-hsm.md](docs/separated-hsm.md); the suite
stage `separated` tests it.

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

## Migrating an existing installation

[docs/migration.md](docs/migration.md) describes how to
move a CE installation that uses a PKCS#11 crypto token to CE 9.6.3 with this
project, without touching the keys: stop, back up the database, replace the
application, start, verify. `scripts/migrate/collect.sh` and
`scripts/migrate/compare.sh` record the state before and after and check that
tokens, keys and CA certificates are the same and that every CA still signs.

Tested from the official CE 9.3.7 image, the last public one that contains
PKCS#11, on MariaDB and PostgreSQL, including the rollback. No public image or source tag
exists for CE 9.6.0 or 9.6.1, so that starting point is untested.

## Tests

```bash
# The test suite: quick level, or the whole matrix (several hours).
scripts/suite.sh
scripts/suite.sh --full
scripts/suite.sh --list --full    # the cases, without running anything
```

The suite runs every algorithm of both tokens through the whole life of a CA
(keys, root and subordinate CA, issuance, revocation, CRL, OCSP, renewal with
the same key and with a new one) on SoftHSM2 and on Kryoptic, a second and
independent PKCS#11 3.2 library, then on Bouncy HSM and, for the classic
algorithms, on NetHSM. It also covers both tokens on a simulated
smart card (jCardSim and IsoApplet behind OpenSC), the migration from CE 9.3.7
on MariaDB and PostgreSQL, token management, load, and HSM failures.
What it covers and what it does not check are in
[docs/testing.md](docs/testing.md). Each run writes a
report and a JUnit file under `.work/suite-results/`.

```bash
# Unit tests of the PKCS#11 3.2 token against SoftHSM2, in a container.
# CE_HOME is a clone of ejbca-ce at tag r9.6.3; only its lib/ directory is read.
CE_HOME=/path/to/ejbca-ce scripts/test-p11v32.sh

# End-to-end scripts, one per subject; the suite runs them too.
scripts/it-pkcs11.sh              # classic token: RSA and ECDSA CAs
scripts/it-p11v32.sh              # ML-DSA root and subordinate CA, SLH-DSA CA
scripts/it-p11v32-classic.sh      # RSA, RSA-PSS, ECDSA, Ed25519 CAs; keys made by the classic token
scripts/it-p11v32-composite.sh    # composite ML-DSA CAs
scripts/it-migration.sh           # migration from CE 9.3.7 and rollback
```

`.github/workflows/` runs the unit tests and the quick level on every push, on
native x86-64 and arm64 runners, and the whole matrix once a week on x86-64.

## Following the releases of CE

ce-hsm-bridge replaces a few classes of CE, so each version of CE needs its
own build and its own test run. **Only CE 9.6.3 is supported today.**

- A weekly job looks for a new CE release and opens an issue that says whether
  the patches still apply.
- A new CE version is supported once the patches are rebased and the full test
  suite passes. Until then, stay on the version that is supported.
- This is volunteer work: there is no promised delay, for security releases of
  CE either. If you depend on this in production, plan to be able to rebase
  the [patches](ce-patches/r9.6.3) yourself.
- Leaving is possible: the keys stay in the HSM, under standard PKCS#11
  objects. A CA on the classic token keeps the original crypto token type.

## Limits

The three that matter most before you choose it:

- **No hardware HSM was tested.** See [HSM compatibility](docs/hsm-compatibility.md).
- **No key recovery with the PKCS#11 3.2 token**: it signs only. With the
  classic token, encryption keys were not tested.
- **Clusters were not tested, and no performance figure is published.**

In detail:

- Software HSMs only (SoftHSM2, a development build of it for ML-DSA and
  SLH-DSA, Kryoptic, Bouncy HSM, and the test image of NetHSM) and a simulated smart card. No hardware HSM and no
  real card was tested.
- Tested on Linux arm64 and x86-64, except Bouncy HSM and NetHSM: arm64 only,
  with NetHSM itself under x86-64 emulation. On native x86-64, only the quick level of
  the suite was run (151 cases, all passed). The native structures of the PKCS#11 3.2 token assume a 64-bit
  Linux or macOS.
- The tests read the admin web pages (the tokens and their keys show up, both
  token types are offered) and create crypto tokens with their form; keys and
  CAs are created through the command line.
  Of the REST API, the tests cover the CA list, enrolment from a request,
  revocation and revocation status, with a client certificate.
- Two crypto tokens on the same HSM slot share its login: deactivating one
  takes the other offline until its PIN is given again.
- A CA whose key was generated by the classic token can be moved to the
  PKCS#11 3.2 token and back (`ca changecatoken`). A key generated by the
  PKCS#11 3.2 token is not visible to the classic token.
- The attributes file of a second classic token on the same slot is ignored.
- After the storage of SoftHSM2 was lost and came back, the CA had to be
  restarted before it signed again, with either token.
- CE 9.6.3 cannot renew the key of an SLH-DSA CA, with any crypto token.
- The classic token does not generate Ed25519 keys; the PKCS#11 3.2 token
  does. Kryoptic 1.5.5 refuses the brainpool curves.
- With NetHSM, use the PKCS#11 3.2 token, and not version 0.1.0. See
  [HSM compatibility](docs/hsm-compatibility.md#nethsm).
- When the HSM refuses the second key of a composite pair, CE leaves the
  first one (ML-DSA, alias ending in `-COMPQ`) in the HSM; remove it with
  `cryptotoken removekey`.
- The PKCS#11 3.2 token signs; it does not decrypt or unwrap, so it cannot
  hold a key encryption key.
- CE 9.6.3 only. The patches must be rebased for other releases.
  `scripts/check-ce-release.sh` tells whether a newer release exists and
  whether the patches still apply; a weekly workflow runs it and opens an
  issue.
- The images of the demos and tests contain software HSMs. For an installation,
  build the target `bridge`, which has none.
- The class name `org.cehsmbridge.p11v32.Pkcs11V32CryptoToken` is stored in
  the database and will not change.

## Contributing and security

[CONTRIBUTING.md](CONTRIBUTING.md) says where code may come from (never from
EJBCA Enterprise Edition) and what a change needs.
[SECURITY.md](SECURITY.md) says how to report a vulnerability.

## License

Copyright (C) 2026 the ce-hsm-bridge contributors. LGPL 2.1 or later, like
the CE code this builds on. See [LICENSE](LICENSE)
and [NOTICE](NOTICE). The one file taken from CE keeps its original license
header. NOTICE also lists the licenses of what the test images download; no
container image is published.
