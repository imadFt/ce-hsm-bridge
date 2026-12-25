# Changelog

## 0.1.0 - first release, experimental

For EJBCA CE 9.6.3.

- Classic PKCS#11 crypto token, under its original class name: an existing CA
  keeps its database and its keys.
- PKCS#11 3.2 crypto token: ML-DSA, SLH-DSA, composite ML-DSA, RSA, ECDSA,
  Ed25519.
- Guides for installation, migration, and a CA blocked by an upgrade.
- A stored PIN that the HSM refuses is sent once per start. The original token
  sends it at each status check, which can lock an HSM.

Tested with software HSMs and a simulated smart card only: no hardware HSM, no
security review. See the limits in the [README](README.md#limits).
