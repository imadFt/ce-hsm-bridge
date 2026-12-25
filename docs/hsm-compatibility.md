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
| IsoApplet on jCardSim, through OpenSC | Simulated smart card | Yes | Yes | No | Project test suite |
| *Any hardware HSM* | Hardware | *Not tested yet* | *Not tested yet* | *Not tested yet* | *You?* |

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
