# Changelog

## 0.1.4 - several nodes

For EJBCA CE 9.6.3. To upgrade from an earlier version, rebuild the image and
restart the CA: the database, the keys and the settings do not change. With one
node only, or with the PKCS#11 3.2 token only, nothing changes from 0.1.3.

- Classic token, with several nodes: a key made on one node is used by the
  others without a new activation of the crypto token.
- Classic token: the first signature no longer fails after the settings of an
  auto-activated crypto token changed on another node.
- [A guide for clusters](docs/cluster.md), and tests with two nodes.

## 0.1.3 - reconnection after a restart of the HSM

For EJBCA CE 9.6.3. To upgrade from an earlier version, rebuild the image and
restart the CA: the database, the keys and the settings do not change.

- **PKCS#11 3.2 token: it signs again by itself after a restart of the HSM**,
  when its PIN is stored. The library of a network HSM may ask to be initialised
  again (`CKR_CRYPTOKI_NOT_INITIALIZED`); the token did not do it, and the CA had
  to be restarted. The classic token may still need a restart of the CA: see the
  [limits](docs/limits.md).

## 0.1.2 - demo and documentation

For EJBCA CE 9.6.3. The two crypto tokens are the same as in 0.1.1: there is no
need to upgrade a running CA.

- The demo opens the administration pages of EJBCA on `https://127.0.0.1:18443`,
  from the local machine only.
- The README starts with the demo, and the limits have [their own
  page](docs/limits.md).
- The scripts try a failed image build a second time, and show its error.

## 0.1.1 - signing key fix

For EJBCA CE 9.6.3. To upgrade from 0.1.0, rebuild the image and restart the CA:
the database, the keys and the settings do not change.

- **PKCS#11 3.2 token: a signature could come from another key of the same
  slot.** The token kept the handle of a private key from one PKCS#11 session
  to the next. A library may number its objects anew: the module of NetHSM does
  so when the classic token is loaded after the PKCS#11 3.2 one. The old handle
  then designates another key. The token now checks, before each signature, that
  the handle designates the key that was asked for, and looks it up again if not.
  Seen with NetHSM only. Version 0.1.0 is affected.
- The test suite also runs on Bouncy HSM and NetHSM.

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
security review. See the limits in the [list of limits](docs/limits.md).
