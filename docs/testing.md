# The test suite

```bash
scripts/suite.sh                         # quick level
scripts/suite.sh --full                  # the whole matrix, several hours
scripts/suite.sh --list --full           # the cases, without running anything
scripts/suite.sh --stage card            # one stage
scripts/suite.sh --filter 'MlDsa|ocsp'   # the cases whose name matches
scripts/suite.sh --stage softhsm --keep  # leave the environment running
scripts/suite.sh --platform linux/amd64  # images of another architecture
```

It needs Docker with Compose, OpenSSL 3.5 or later (to verify ML-DSA and
SLH-DSA), Python 3 and curl. The software HSMs, the simulated card and the
databases run in containers.

Each run writes to `.work/suite-results/<date>/`: `report.md`, `junit.xml`,
`results.tsv`, the logs, and the certificates, CRLs and OCSP responses of each
case. The exit code is 0 when no case failed. After each case, the suite checks
that no PIN is in the logs.

## Stages

| Stage | Environment | What it tests |
|---|---|---|
| `softhsm` | SoftHSM2, development build | The life of a CA for each algorithm of both tokens, OCSP, keys, activation, restart, moving a CA between tokens, web pages, REST |
| `kryoptic` | Kryoptic 1.5.5 | The same cases on an independent PKCS#11 3.2 library |
| `bouncyhsm` | Bouncy HSM 2.4.0, reached over the network | The same cases on a third PKCS#11 3.2 library, and a restart of the HSM while the CA runs |
| `nethsm` | NetHSM 5.1, the makers' test image | The same cases with the classic algorithms and the PKCS#11 3.2 token, and a restart of the HSM. On another architecture than x86-64, only with `--stage nethsm` |
| `card` | A simulated smart card: jCardSim and IsoApplet behind OpenSC | Both tokens, restart, full card |
| `migration` | CE 9.3.7, then CE 9.6.3 with ce-hsm-bridge, on MariaDB | Migration, rollback, start of the official CE by mistake, repair of a CA whose tokens were deleted |
| `pgmigration` | The same on PostgreSQL | The same cases |
| `resilience` | SoftHSM2 | Parallel issuance, long series of signatures, HSM lost or absent, library moved, wrong PIN |
| `separated` | SoftHSM2 [in its own zone](separated-hsm.md) | Isolation of the zones, life of a CA through the channel, clean refusal of what p11-kit does not relay |
| `install` | The files of `examples/install` | What the [installation guide](install.md) says |
| `cluster` | Two nodes on MariaDB and Bouncy HSM | Both nodes sign at the same time, activation on each node, a new key made on one node, a node killed, restart of the HSM, nodes replaced one after the other |
| `regression` | The `scripts/it-*.sh` scripts | Each one, as a whole |

For each algorithm, the life of a CA is: keys, root and subordinate CA,
issuance, CRL, revocation, renewal with the same key and with a new one, then
OCSP. The results are verified outside the HSM, by Bouncy Castle and, except
for composites, by OpenSSL.

The quick level takes one algorithm of each family. When a token or an HSM
cannot do an algorithm, the case checks that it is refused cleanly. The list
is in `scripts/suite/algorithms.sh`.

## Unit tests

`CE_HOME` is a clone of ejbca-ce at tag `r9.6.3`; only its `lib/` directory is
read.

```bash
CE_HOME=/path/to/ejbca-ce scripts/test-p11v32.sh
```

The `scripts/it-*.sh` scripts each test one subject from end to end. The suite
runs them too.

## Continuous integration

| Workflow | When | What |
|---|---|---|
| CI | Each push to `main` and each pull request, except for documentation | Unit tests, the demo, the life of one CA on the classic token |
| Test suite | On request, before a release | The quick level, one job per stage |
| Full suite | Each week, or on request | The whole matrix |

The first two run on native x86-64 and arm64, the third on x86-64. The results are in the
[Actions tab](https://github.com/imadFt/ce-hsm-bridge/actions).

## Behaviors of CE worth knowing

The tests work around these. They are not specific to ce-hsm-bridge.

- CE 9.6.3 cannot renew the key of an SLH-DSA CA, even on its own soft token.
- `cryptotoken deactivate` reports a failure when it succeeds.
- After a CA gets a new key, the OCSP responder answers `unauthorized` for the
  certificates issued under the old one.
- The OCSP responder knows a new CA only after its cache is reloaded.

## Not tested

No hardware HSM and no real card, a cluster with a replicated database, performance and endurance,
databases other than MariaDB and PostgreSQL, and a migration from a version
other than CE 9.3.7.
