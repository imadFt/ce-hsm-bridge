# ce-hsm-bridge

HSM support for EJBCA® Community Edition, with post-quantum signatures
through PKCS#11 3.2.

[![CI](https://github.com/imadFt/ce-hsm-bridge/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/imadFt/ce-hsm-bridge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/imadFt/ce-hsm-bridge?include_prereleases&label=release)](https://github.com/imadFt/ce-hsm-bridge/releases)
[![License](https://img.shields.io/badge/license-LGPL--2.1--or--later-blue)](LICENSE)
![EJBCA CE 9.6.3](https://img.shields.io/badge/EJBCA%20CE-9.6.3-informational)

[Quick start](#quick-start) · [Installation](docs/install.md) ·
[Migration](docs/migration.md) · [Releases](https://github.com/imadFt/ce-hsm-bridge/releases) ·
[Français](README.fr.md)

> [!WARNING]
> This project is experimental. Every release is tested on four software HSMs
> and simulators (SoftHSM2, Kryoptic, Bouncy HSM and the NetHSM test image) and
> on a simulated smart card: [what is tested](#tests-and-limits).
>
> It has not been tested on a hardware HSM yet, and had no independent security
> review. Validate it with your own HSM before you use it for a production CA.

If your CA stopped starting after an upgrade, see
[EJBCA no longer starts](docs/blocked.md).

## Why

Official CE releases from 9.6.2 on no longer contain HSM crypto tokens, and
refuse to start when the database holds one. An installation that kept its CA
keys in an HSM must stay on an old version, move its keys, or change edition.

With ce-hsm-bridge, it can run CE 9.6.3 with the same HSM and the same keys.

## Quick start

Requirements: Docker with Compose, Git, Python 3, curl and OpenSSL, on Linux or
macOS (arm64 or x86-64). Verifying ML-DSA needs OpenSSL 3.5 or later. With an
older one, the demo skips that check and says so.

```bash
git clone https://github.com/imadFt/ce-hsm-bridge.git
cd ce-hsm-bridge
./scripts/demo.sh
```

The demo creates a root CA, a subordinate CA and a certificate, once in ECDSA
and once in ML-DSA-65, with keys in a software HSM. OpenSSL then verifies
the certificates and the CRLs:

```text
Ecdsa    root: ecdsa-with-SHA256, subordinate: ecdsa-with-SHA256, end entity: ecdsa-with-SHA256 -- chain and CRLs verified by OpenSSL
MlDsa    root: ML-DSA-65, subordinate: ML-DSA-65, end entity: ML-DSA-65 -- chain and CRLs verified by OpenSSL
private keys in the HSM: 5, generated on board and never extractable: 5
```

The keys as the administration pages of EJBCA show them, at
<https://127.0.0.1:18443/ejbca/adminweb/>:

![Five key pairs of the demo in the EJBCA administration pages: three ECDSA P-256 and two ML-DSA-65](docs/images/admin-keys.png)

The first run builds the images, which takes 4 to 5 minutes on a GitHub runner.
After that the demo takes about 2 minutes on an Apple M4 Max. The CA container
uses about 1 GB of memory.

The browser warns about the test certificate. Anyone who opens these pages is
an administrator, so they are only reachable from your machine. The PINs are
random and stay in `.work/`, ignored by git.

To stop the demo and delete its data:

```bash
./scripts/demo.sh down
```

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
  <img alt="EJBCA CE sends signature requests to one of the two crypto tokens of ce-hsm-bridge. The token passes them to the PKCS#11 library of the HSM vendor. The HSM signs and the private keys never leave it." src="docs/images/architecture-light.svg" width="100%">
</picture>

The two crypto tokens can be used together. The HSM generates the keys, keeps
them and signs. This project adds no cryptographic code.

## Features

| | Classic token | PKCS#11 3.2 token |
|---|---|---|
| Name in EJBCA | `PKCS11CryptoToken` | `Pkcs11V32CryptoToken` |
| Origin | LGPL code of an earlier CE release, restored under its original name | Written for this project from the public specifications |
| RSA, ECDSA | Yes | Yes |
| Ed25519 | No | Yes |
| ML-DSA, SLH-DSA, composites | No | Yes, if the HSM has them |
| Choose it for | An existing installation | Post-quantum, or a new CA |

The PIN is typed at a prompt and checked by the HSM. For RSA and ECDSA, either
the CA or the HSM can [hash the message](docs/token.md#hashing-by-the-ca-or-by-the-hsm),
since some HSM policies only allow one of the two. The [token guide](docs/token.md)
has the full list of algorithms.

## Compatibility

| HSM | Classic token | PKCS#11 3.2 token | Post-quantum |
|---|---|---|---|
| SoftHSM2 | Yes | Yes | With a development build |
| Kryoptic 1.5.5 | Yes | Yes | Yes |
| Bouncy HSM 2.4.0 | Yes, with a setting | Yes | Yes |
| NetHSM 5.1, test image | One key per slot only | Yes | No |
| Simulated smart card | Yes | Yes | No |
| Any hardware HSM | Not tested | Not tested | Not tested |

Only EJBCA CE 9.6.3 is supported. The settings that some HSMs need are in
[HSM compatibility](docs/hsm-compatibility.md). If you try another one, please
[report the result](https://github.com/imadFt/ce-hsm-bridge/issues/new?template=hsm-report.yml), even if it fails.

## Installation and migration

| Your situation | Guide |
|---|---|
| New installation, or your own HSM | [Installation](docs/install.md) |
| CE 9.6.1 or earlier, with an HSM | [Migration](docs/migration.md) |
| CE no longer starts after an upgrade | [EJBCA no longer starts](docs/blocked.md) |

The migration was tested from CE 9.3.7, on MariaDB and PostgreSQL,
including the rollback. No container image is published. You build yours with the PKCS#11
library of your vendor.

## Tests and limits

The test suite runs each algorithm through keys, root and subordinate CA,
issuance, revocation, CRL, OCSP and renewal. It also covers migration, load and
HSM failures.

| Environment | What is tested | Cases |
|---|---|---|
| SoftHSM2 | Life of a CA with both tokens, OCSP, restart, web pages, REST | 41 |
| Kryoptic | The same | 41 |
| Bouncy HSM | The same, over the network, and a restart of the HSM | 43 |
| NetHSM test image | The same with classic algorithms, and a restart of the HSM, x86-64 only | 28 |
| Simulated smart card | Both tokens, restart, full card | 3 |
| CE 9.3.7 to 9.6.3 | Migration, rollback, repair of a blocked CA | 25 |
| HSM failures and load | HSM lost or absent, wrong PIN, parallel issuance | 8 |
| HSM in a separate zone | Isolation, life of a CA through the channel | 25 |
| Installation guide | The image and the files of the guide | 7 |
| Two nodes | One database and one HSM, a node or the HSM restarted, nodes replaced one by one | 13 |

These are the cases of the quick level, which runs before each release on
x86-64 and arm64. The full level has more algorithms and also migrates on
PostgreSQL. The reports are in the [Actions tab](https://github.com/imadFt/ce-hsm-bridge/actions/workflows/suite.yml), and
[the test suite](docs/testing.md) explains how to run it yourself.

No hardware HSM was tested. The PKCS#11 3.2 token only signs, so it cannot be
used for key recovery, and encryption keys were not tested with the classic
token. Performance was not tested either. [Clusters](docs/cluster.md) were
tested with two nodes only. The other limits are
listed in [docs/limits.md](docs/limits.md).

## Following the releases of CE

ce-hsm-bridge replaces a few classes of CE, so each version of CE needs its
own build and its own test run. Only CE 9.6.3 is supported today.

- A weekly job looks for a new CE release and opens an issue that says whether
  the patches still apply.
- A new CE version is supported once the patches are rebased and the full test
  suite passes. Until then, stay on the version that is supported.
- This is volunteer work, with no promised delay, even for security releases of
  CE. If you depend on this in production, plan to be able to rebase
  the [patches](ce-patches/r9.6.3) yourself.
- If you stop using ce-hsm-bridge, the keys are still in the HSM as standard
  PKCS#11 objects. A CA on the classic token keeps the original crypto token type.

## Roadmap

- Test with a hardware HSM.
- Collect results from other HSM vendors.
- Follow the next releases of EJBCA CE.

There are no dates. The first two depend on access to the equipment: if you
have an HSM, a [report](https://github.com/imadFt/ce-hsm-bridge/issues/new?template=hsm-report.yml)
helps.

## Documentation

| Guide | |
|---|---|
| [Installation](docs/install.md) | From the image to the first key test |
| [Migration](docs/migration.md) | Move an existing CA |
| [EJBCA no longer starts](docs/blocked.md) | Repair a CA after an upgrade |
| [The PKCS#11 3.2 token](docs/token.md) | Algorithms, keys, PIN, hashing |
| [HSM compatibility](docs/hsm-compatibility.md) | The HSMs tested, and their settings |
| [Separate HSM zone](docs/separated-hsm.md) | A lab with the software HSM in its own container |
| [Several nodes](docs/cluster.md) | What a cluster needs, and what was tested |
| [Limits](docs/limits.md) | What does not work or was not tested |
| [Test suite](docs/testing.md) | What is tested, and how to run it |

| Directory | |
|---|---|
| `pkcs11-token/`, `p11v32-token/` | The two crypto tokens |
| `ce-patches/r9.6.3/` | Three small patches that let CE accept them |
| `docker/`, `examples/install/` | The image, the test environments, a starting point for a real installation |
| `scripts/` | The demo, the tests, the migration helpers |

## Contributing, security and license

- [CONTRIBUTING.md](CONTRIBUTING.md): where code may come from (never from
  EJBCA Enterprise Edition) and what a change needs.
- [SECURITY.md](SECURITY.md): how to report a vulnerability.
- Copyright (C) 2026 the ce-hsm-bridge contributors. LGPL 2.1 or later, like
  the CE code this builds on. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Not affiliated with, endorsed by, or supported by Keyfactor. EJBCA is a
registered trademark of its owner, used here only to describe compatibility.
This project contains no code from EJBCA Enterprise Edition.
