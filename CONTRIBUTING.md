# Contributing

## Where code may come from

This is the rule that matters most, and it has no exception.

- **Nothing from EJBCA Enterprise Edition**: no code copied, decompiled or
  paraphrased from it, and no design taken from reading it. If you have had
  access to Enterprise Edition source code for the area you want to change,
  please do not contribute to that area.
- Code from EJBCA Community Edition (LGPL 2.1 or later) may be reused. Keep
  its license header and copyright notices, and record the origin (repository,
  commit, file) in `NOTICE`.
- The PKCS#11 3.2 token is written from public specifications: PKCS#11 3.2
  (OASIS), FIPS 204 and 205, and IETF RFCs and drafts. Say which one a change
  follows. A vendor-specific mechanism is added only from documentation that
  the vendor publishes, and the commit names it.
- No cryptography of our own: the mechanisms of the HSM, or Bouncy Castle.

Contributions are accepted under LGPL 2.1 or later, the license of the
project. Sign your commits off (`git commit -s`) to state that you have the
right to submit them under that license
(https://developercertificate.org).

## Secrets

No PIN, password or key in the code, in a log, in a test fixture or in a
versioned configuration file. PINs come from environment variables or mounted
files and are never passed as command line arguments. The tests generate
random ones at each run.

## Changes

- Small commits, each with a message that says what changes and why.
- A test for each feature: a unit test in the module when the HSM alone is
  enough, a case in `scripts/suite/` when the CA is involved.
- Before a pull request: `scripts/test-p11v32.sh` and `scripts/suite.sh`
  (quick level). Say which HSM you ran them against.
- New files start with `SPDX-License-Identifier: LGPL-2.1-or-later` or the
  full header used by the Java sources.
