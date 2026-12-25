# The PKCS#11 3.2 crypto token

*[Version française](token.fr.md)*

`Pkcs11V32CryptoToken` signs with keys that stay in the HSM, post-quantum ones
included. This page says how it behaves. To install it, see the
[installation guide](install.md).

## Algorithms

| Family | What it supports |
|---|---|
| ML-DSA | ML-DSA-44, -65, -87 |
| SLH-DSA | The 12 parameter sets of FIPS 205 |
| Composites | 14 combinations of ML-DSA with ECDSA, RSA-PSS or Ed25519 |
| RSA | 2048 to 8192 bits. PKCS#1 v1.5 with SHA-2 or SHA-3, PSS with SHA-2 |
| ECDSA | Named curves, such as P-256, P-384, P-521 and brainpool, with SHA-2 or SHA-3 |
| EdDSA | Ed25519 |

An algorithm that the HSM does not have is refused, in general with
`MECHANISM_INVALID`. Ed448 and RSA keys under 2048 bits are refused.

**The composite format is still an IETF draft.** The certificates follow the
version that the Bouncy Castle of CE implements, and may not be compatible
with the final standard.

## Keys

- They are generated in the HSM, not extractable, and can only sign. There is
  no decryption, so no key recovery and no key encryption key.
- A composite key is two keys in the HSM: ML-DSA (alias ending in `-COMPQ`)
  and classic (`-COMPC`).
- The token also uses the keys that the classic token created on the same
  slot. The classic token does not see the keys of this one.

## PIN and connection

- The HSM itself checks the PIN. For a token that is not auto-activated, the
  PIN is asked again after each restart of the CA.
- Two crypto tokens on the same slot share its login: deactivating one takes
  the other offline.
- After an HSM failure, the CA may have to be restarted before it signs again.

## Hashing by the CA or by the HSM

For RSA and ECDSA, the CA hashes the message by default and the HSM signs the
hash. Some HSM policies only allow mechanisms that do both. The option goes in
a properties file, given with `--attr` when the crypto token is created:

```properties
hashing = hsm
```

| Value | Who hashes | Mechanisms asked of the HSM |
|---|---|---|
| `ca` (default) | The CA | `CKM_RSA_PKCS`, `CKM_RSA_PKCS_PSS`, `CKM_ECDSA` |
| `hsm` | The HSM | `CKM_SHA256_RSA_PKCS`, `CKM_SHA384_RSA_PKCS_PSS`, `CKM_ECDSA_SHA512` and so on |

- The signatures are of the same kind either way. ML-DSA, SLH-DSA and Ed25519
  are not concerned: the HSM always receives the whole message.
- **There is no silent fallback.** If the HSM does not have the mechanism, the
  signature fails and the message names it.
- An unknown option or value is refused when the token is created. If CE then
  asks whether to continue, answer no: the token would not be usable.
- The file is read at each start of the CA. Keep it in place, on a persistent
  volume in a container, and restart the CA after a change.
- A CA cannot be created when the HSM lacks the mechanism, as NetHSM does for
  ECDSA with SHA-3: use `ca`.
- Composite signatures with `hashing = hsm` were not tested.
