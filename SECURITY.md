# Security

This project is experimental. It was tested with software HSMs only and has
had no independent security review; see the Limits section of the README.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability. Use the private
"Report a vulnerability" form of this repository (Security tab), and include
the affected version, the HSM and its PKCS#11 library, and the steps to
reproduce. Never include a PIN, a key or an unredacted database dump.

A problem in EJBCA itself, or in an HSM, goes to its own maintainers.

## What the project guarantees, and what it does not

- Private keys are generated in the HSM, not extractable, and every signature
  is computed by the HSM. There is no cryptographic code of our own.
- PINs are read from the CA's prompt, from environment variables or from
  mounted files; they are not written to logs.
- The images of the tests and demos contain software HSMs and must not be used
  for a real CA. The target `bridge` of `docker/Dockerfile` contains none.
