# The software HSM in a separate zone

*[Version française](separated-hsm.fr.md)*

A lab where the HSM lives in its own container. The CA cannot reach the key
files and talks to the HSM through a channel, as with a network HSM.

```bash
scripts/separated.sh up
```

```text
 HSM zone (no network)                    CA zone
 +----------------------------+           +-------------------------------+
 | SoftHSM2 + key files       |           | EJBCA CE + ce-hsm-bridge      |
 | p11-kit server             |<- Unix -->| p11-kit-proxy.so              |
 | exposes only chosen tokens |  socket   | user PIN: mounted file        |
 +----------------------------+           +-------------------------------+
```

| Container | Role | Network |
|---|---|---|
| `hsm-init` | Creates the tokens `root-ca`, `issuing-ca` and `ocsp` once. The only one that reads the SO PIN. | None |
| `hsm` | Serves the tokens listed in `HSM_SERVED_TOKENS`. Holds no PIN. | None |
| `ejbca` | The CA. Holds no token file. | 18080 and 18443, on 127.0.0.1 only |

The administration pages are at <https://127.0.0.1:18443/ejbca/adminweb/>.
Anyone who reaches them is an administrator: this is a lab. The PINs are
random, in `.work/separated/secrets`, ignored by git.

## Good practice for a real setup

- One token for each role, each with its own PIN. In the lab, the three tokens
  have the same one.
- Expose the root CA token only during a ceremony.
- The SO PIN never leaves the HSM zone.
- Back up the token directory encrypted, from the HSM zone only.

## Limits

- **No post-quantum through p11-kit.** Up to 0.26.6 it does not relay ML-DSA,
  SLH-DSA, Ed25519 or SHA-3: they are refused with `MECHANISM_INVALID`. For
  post-quantum, use `scripts/demo.sh`, where the CA loads the library itself.
- **The same p11-kit version on both sides.** With 0.25.3 on one side and
  0.26.4 on the other, key generation fails with `CKR_DEVICE_MEMORY`.
- **After a restart of the HSM zone**, restart the CA zone, then activate the
  crypto tokens again.
- A channel between two machines, through SSH, was not tested.

```bash
scripts/separated.sh down
```

stops the lab and deletes its data.
