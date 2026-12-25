# ce-hsm-bridge

**HSM support for EJBCA® Community Edition, with post-quantum signatures
through PKCS#11 3.2.**

[![CI](https://github.com/imadFt/ce-hsm-bridge/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/imadFt/ce-hsm-bridge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/imadFt/ce-hsm-bridge?include_prereleases&label=release)](https://github.com/imadFt/ce-hsm-bridge/releases)
[![License](https://img.shields.io/badge/license-LGPL--2.1--or--later-blue)](LICENSE)
![EJBCA CE 9.6.3](https://img.shields.io/badge/EJBCA%20CE-9.6.3-informational)
![Status: experimental](https://img.shields.io/badge/status-experimental-orange)

[Quick start](#quick-start) · [Installation](docs/install.md) ·
[Migration](docs/migration.md) · [Releases](https://github.com/imadFt/ce-hsm-bridge/releases) ·
[Français](README.fr.md)

> [!WARNING]
> **Experimental.** Tested with software HSMs and a simulated smart card. No
> hardware HSM was tested, and there was no independent security review. Do not
> put a production CA on it without your own validation.

**Is your CA blocked after an upgrade?** Go straight to
[EJBCA no longer starts](docs/blocked.md).

## Why

Official CE releases from 9.6.2 on no longer contain HSM crypto tokens, and
refuse to start when the database holds one. An installation that kept its CA
keys in an HSM must stay on an old version, move its keys, or change edition.

ce-hsm-bridge lets it keep CE, and keep its keys where they are.

## Quick start

```bash
git clone https://github.com/imadFt/ce-hsm-bridge.git
cd ce-hsm-bridge
./scripts/demo.sh
```

The demo creates a root CA, a subordinate CA and a certificate, once in ECDSA
and once in ML-DSA-65, with keys in a software HSM. OpenSSL then verifies
everything:

```text
Ecdsa    root: ecdsa-with-SHA256, subordinate: ecdsa-with-SHA256, end entity: ecdsa-with-SHA256 -- chain and CRLs verified by OpenSSL
MlDsa    root: ML-DSA-65, subordinate: ML-DSA-65, end entity: ML-DSA-65 -- chain and CRLs verified by OpenSSL
private keys in the HSM: 5, generated on board and never extractable: 5
```

The keys as the administration pages of EJBCA show them, at
<https://127.0.0.1:18443/ejbca/adminweb/>:

![Five key pairs of the demo in the EJBCA administration pages: three ECDSA P-256 and two ML-DSA-65](docs/images/admin-keys.png)

| | |
|---|---|
| **You need** | Docker with Compose, `git`, `openssl`, `python3`, `curl`. Linux or macOS, arm64 or x86-64. |
| **To verify ML-DSA** | OpenSSL 3.5 or later. With an older one, that check is skipped and reported. |
| **First run** | The images are built first: 4 to 5 minutes on a GitHub runner. |
| **Next runs** | About 2 minutes, measured on an Apple M4 Max. |
| **Memory** | About 1 GB for the CA container. |

The browser warns about the test certificate. Anyone who opens these pages is
an administrator: they are reachable from your machine only. The PINs are
random and stay in `.work/`, ignored by git.

To stop the demo and delete its data:

```bash
./scripts/demo.sh down
```

## Architecture

```mermaid
flowchart LR
    A["EJBCA CE 9.6.3"] --> C["Classic token<br/>RSA, ECDSA"]
    A --> D["PKCS#11 3.2 token<br/>RSA, ECDSA, Ed25519,<br/>ML-DSA, SLH-DSA, composites"]
    subgraph bridge["ce-hsm-bridge"]
        C
        D
    end
    C -->|"SunPKCS11 (Java)"| G["PKCS#11 library<br/>of the HSM vendor"]
    D -->|jacknji11| G
    G --> H["HSM"]
    style D fill:#16834b,color:#fff
    style C fill:#0969da,color:#fff
```

The two crypto tokens can be used together. The HSM generates the keys, keeps
them and signs: there is no cryptographic code of our own.

## Features

| | Classic token | PKCS#11 3.2 token |
|---|---|---|
| Name in EJBCA | `PKCS11CryptoToken` | `Pkcs11V32CryptoToken` |
| Origin | LGPL code of an earlier CE release, restored under its original name | Written for this project from the public specifications |
| RSA, ECDSA | Yes | Yes |
| Ed25519 | No | Yes |
| ML-DSA, SLH-DSA, composites | No | Yes, if the HSM has them |
| Choose it for | An existing installation | Post-quantum, or a new CA |

- **Your existing keys stay in the HSM**, and the database is kept.
- **The HSM checks the PIN**, which is typed at a prompt, never on the command
  line.
- **The CA or the HSM hashes**, as your HSM policy requires:
  [how to choose](docs/token.md#hashing-by-the-ca-or-by-the-hsm).

Algorithms and key handling in detail: [the PKCS#11 3.2 token](docs/token.md).

## Compatibility

| HSM really run | Classic token | PKCS#11 3.2 token | Post-quantum |
|---|---|---|---|
| SoftHSM2 | Yes | Yes | With a development build |
| Kryoptic 1.5.5 | Yes | Yes | Yes |
| Bouncy HSM 2.4.0 | Yes, with a setting | Yes | Yes |
| NetHSM 5.1, test image | One key per slot only | Yes | No |
| Simulated smart card | Yes | Yes | No |
| Any hardware HSM | Not tested | Not tested | Not tested |

**Only EJBCA CE 9.6.3 is supported.** Details and settings:
[HSM compatibility](docs/hsm-compatibility.md). If you try yours,
[tell us](https://github.com/imadFt/ce-hsm-bridge/issues/new?template=hsm-report.yml), good or bad.

## Installation and migration

| Your situation | Guide |
|---|---|
| New installation, or your own HSM | [Installation](docs/install.md) |
| CE 9.6.1 or earlier, with an HSM | [Migration](docs/migration.md): stop, back up, replace the application, verify |
| CE no longer starts after an upgrade | [EJBCA no longer starts](docs/blocked.md) |

The migration was tested from CE 9.3.7, on MariaDB and PostgreSQL, with the
way back. No container image is published: you build yours, with the PKCS#11
library of your vendor.

## Tests and limits

The test suite takes each algorithm through the life of a CA: keys, root and
subordinate CA, issuance, revocation, CRL, OCSP and renewal. It also covers
migration, load and HSM failures. The unit tests and the quick level run on
every push, on native x86-64 and arm64. See [the test suite](docs/testing.md).

The limits that matter most before you choose it:

- **No hardware HSM was tested.**
- **No key recovery with the PKCS#11 3.2 token**: it signs only. With the
  classic token, encryption keys were not tested.
- **Clusters were not tested, and no performance figure is published.**

The complete list: [limits](docs/limits.md).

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

## Documentation

| Guide | |
|---|---|
| [Installation](docs/install.md) | From the image to the first key test |
| [Migration](docs/migration.md) | Move an existing CA |
| [EJBCA no longer starts](docs/blocked.md) | Repair a CA after an upgrade |
| [The PKCS#11 3.2 token](docs/token.md) | Algorithms, keys, PIN, hashing |
| [HSM compatibility](docs/hsm-compatibility.md) | The HSMs really run, and their settings |
| [Separate HSM zone](docs/separated-hsm.md) | A lab with the software HSM in its own container |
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

**Not affiliated with, endorsed by, or supported by Keyfactor.** EJBCA is a
registered trademark of its owner, used here only to describe compatibility.
This project contains no code from EJBCA Enterprise Edition.
