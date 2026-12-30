# HSM compatibility

Both crypto tokens speak standard PKCS#11, so an HSM with a PKCS#11 library
for Linux has good chances to work. **That is an expectation, not a test
result.** This page lists only what was really run.

*En français : cette page ne liste que les HSM réellement essayés. Aucun HSM
matériel ne l'a encore été ; votre retour est le bienvenu, bon ou mauvais.*

| HSM | Kind | Classic token | PKCS#11 3.2 token | Post-quantum | Tested by |
|---|---|---|---|---|---|
| SoftHSM2, development build `ad79831` | Software | Yes | Yes | ML-DSA, SLH-DSA, composites | Project test suite |
| SoftHSM2 2.6.1 | Software | Yes | Yes | No: the library has none | Project test suite |
| Kryoptic 1.5.5 | Software | Yes, no brainpool curves | Yes, no brainpool curves | ML-DSA, SLH-DSA, composites | Project test suite |
| Bouncy HSM 2.4.0 | Software, over the network | Yes, [with a setting](#bouncy-hsm) | Yes | ML-DSA, SLH-DSA, composites | Project test suite |
| NetHSM 5.1, test image, module 3.0.1 | Software of a network HSM on sale | [One key per slot only](#nethsm) | Yes | No: the HSM has none | Project test suite |
| IsoApplet on jCardSim, through OpenSC | Simulated smart card | Yes | Yes | No | Project test suite |
| *Any hardware HSM* | Hardware | *Not tested yet* | *Not tested yet* | *Not tested yet* | *You?* |

The NetHSM device was not tested, only the test image that its makers publish.

## Bouncy HSM

The classic token goes through the PKCS#11 provider of Java, which stores the
serial number of a certificate without its DER encoding. Bouncy HSM refuses it
(`CKR_ATTRIBUTE_VALUE_INVALID`) unless its server runs with
`BOUNCYHSM_BADHSM_LEVEL=1`. The PKCS#11 3.2 token does not need this setting.
Example: `docker/compose.bouncyhsm.yaml`.

## NetHSM

**Use the PKCS#11 3.2 token.** With the classic token, only the first key of a
slot can be created. The next one fails with `CKR_DEVICE_ERROR`, takes the token
offline and leaves unused keys in the HSM. The first key is not affected. The
cause is outside this project: the PKCS#11 module of NetHSM ignores the content
of a certificate when it searches for one, and Java 21 relies on that search.

- **Version 0.1.0 of ce-hsm-bridge must not be used with NetHSM**: a signature
  could come from another key of the slot. See the [changelog](../CHANGELOG.md).
- A slot is a namespace. Keep one namespace per crypto token.
- The configuration file of the module must hold two passphrases: the
  administrator's, because only an administrator creates and deletes keys, and
  the operator's, because the module applies the PIN to one session only.
  Protect this file like a PIN. A wrong PIN is still refused.
- `hashing = hsm` works for RSA and for ECDSA with SHA-2, not with SHA-3.
- After a restart, NetHSM stays locked until someone gives its unlock
  passphrase, and restarting the CA does not help. To have it come back alone,
  turn on its unattended boot. Weigh this first: whoever steals the device can
  then start it.
- The module does not say whether a key was generated in the HSM (`CKA_LOCAL`).

Example: `docker/compose.nethsm.yaml`.

## Before you try yours

- **Classic algorithms.** The classic token needs what the SunPKCS11 provider
  of Java needs. The PKCS#11 3.2 token uses `CKM_RSA_PKCS`,
  `CKM_RSA_PKCS_PSS`, `CKM_ECDSA` and `CKM_EDDSA`, or the mechanisms that
  hash and sign when `hashing = hsm`.
- **Post-quantum.** The HSM must offer the standard `CKM_ML_DSA` and
  `CKM_SLH_DSA` mechanisms of PKCS#11 3.2. An HSM that has ML-DSA only through
  a proprietary mechanism does not work with this token.
- **64-bit Linux library**, for the system of the image (AlmaLinux 9).

## Report a result

Use the
[HSM report form](https://github.com/imadFt/ce-hsm-bridge/issues/new?template=hsm-report.yml).
Follow step 5 of the [installation guide](install.md) on a test partition.
Never include a PIN, a key, a serial number of a production HSM, or an
unread vendor log.
