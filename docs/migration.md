# Migrating an EJBCA CE with an HSM to ce-hsm-bridge

*[Version française](migration.fr.md)*

**Already upgraded, and EJBCA no longer starts?** Read [this guide](blocked.md)
first.

An official CE installation that uses a PKCS#11 crypto token moves to CE
9.6.3 with ce-hsm-bridge **by replacing the application only**. Nothing is
done on the HSM, and no database row is changed by hand.

**Tested** from the official CE 9.3.7, on MariaDB 11.4 and PostgreSQL 17,
with a software HSM: same crypto tokens, same keys, same CA certificates,
every CA signs, and the rollback restores the initial state.

**Not tested:** a hardware HSM, and a start from any other version. 9.3.7 is
the last public CE with the PKCS#11 crypto token; no public image or source
tag exists for 9.6.0 or 9.6.1. The upgrade of the database is the one of CE
itself.

## What changes and what does not

| | Before | After |
|---|---|---|
| Application | Official CE up to 9.6.1 | CE 9.6.3 with the three patches and the two crypto token JARs |
| Keys | In the HSM | The same objects, in the same place |
| PKCS#11 library, slot, PIN | Yours | Unchanged |
| Crypto token in the database | Type `PKCS11CryptoToken` | Unchanged: the classic token has the same class name |
| Database | Version of the old CE | Upgraded by CE at startup, as for any upgrade |

The official CE from 9.6.2 on refuses to start when the database holds a
crypto token other than Soft or Null. An attempt damages neither the keys nor
the database: the application just does not start.

## Before you start

- This covers crypto tokens of type `PKCS11CryptoToken`. Azure Key Vault, AWS
  KMS and other types that CE does not have are **not** covered: the CA
  starts, but those crypto tokens stay offline.
- Rehearse on a copy: the database restored elsewhere, and a test HSM or
  partition.
- Plan a downtime: the old and the new version must never run at the same time
  on the same database.
- Have the PIN of every crypto token that is not auto-activated.
- The new server needs the same PKCS#11 library **at the same path**, its
  configuration, network access to the HSM, and the PKCS#11 attributes file at
  the same path when a crypto token uses one. These paths are in the database.
- Read the upgrade notes of CE for the versions you cross.

## Procedure

The scripts of [scripts/migrate](../scripts/migrate) neither read nor write a
PIN. `collect.sh` runs where the command line of the CA runs. `compare.sh`
runs anywhere with `bash` and `openssl`.

### 1. Record the initial state

On the old version, with every crypto token active:

```bash
sh collect.sh /path/to/before
```

It records the crypto tokens, their keys, the CAs and their certificates, and
must report `0 problems`. Outside the official container, give the command
line with `EJBCA_CLI=/path/to/ejbca.sh`.

### 2. Stop and back up

Stop the old version, on every node, then back up the database with your
usual tool. For MariaDB, with the password from a file:

```bash
MYSQL_PWD="$(cat /run/secrets/db_root_password)" mariadb-dump -u root --single-transaction --databases ejbca > ejbca-before.sql
```

This backup is sensitive: for an auto-activated crypto token it contains the
PIN, obfuscated but not encrypted. Export nothing from the HSM.

### 3. Install the new version

In containers, follow steps 1 and 2 of the [installation guide](install.md)
with these differences. **Do not run its step 3**: it starts a new, empty
database.

- **The library stays at its old path.** That path is in the database. In
  `examples/install/Dockerfile`, copy the vendor's files where they were
  instead of `/opt/hsm`, and set `HSM_LIBRARY` to that path.
- **The database is yours.** Use `compose.existing-db.yaml`, which starts only
  the CA, and set `DB_JDBC_URL` and `DB_USER` in `.env`. Export `DB_PASSWORD`
  from a file, as in the guide.
- **TLS and administrators.** On a database that already has CAs, the official
  image creates neither a CA nor an administrator. It makes itself a TLS
  certificate only from a CA named `ManagementCA`; otherwise provide yours, as
  its documentation says.

**Check who administers the CA before you start, on the old version:**

```bash
ejbca.sh roles listadmins --role "Super Administrator Role"
```

If this shows no administrator other than the command line user `ejbca`, and
you have no other role, the official image opens the administration pages to
**anyone** at startup. In that case, first add an administrator certificate
to that role.

Without containers, see [the end of the installation guide](install.md#without-containers).

### 4. Start and activate

In containers:

```bash
docker compose -f compose.existing-db.yaml up -d --build
```

CE upgrades the database at the first start. The log says
`Starting upgrade.` Then activate the crypto tokens that are not
auto-activated; the PIN is asked at a prompt:

```bash
/opt/keyfactor/bin/ejbca-tty.sh cryptotoken activate --token "TokenName"
```

Then open the administration pages with a browser that has **no**
administrator certificate: access must be refused.

### 5. Check

```bash
sh collect.sh /path/to/after --new-crl
```

```bash
bash compare.sh /path/to/before /path/to/after
```

`--new-crl` makes every CA sign a new CRL, which proves that it uses its key
in the HSM. **It publishes one more CRL for each CA.**

`compare.sh` must end with `MIGRATION CHECK PASSED`. A `note` line about
curve names (`prime256v1` shown as `P-256`) is harmless: the public key is
the same.

### 6. Post-upgrade

Once the checks pass:

```bash
ejbca.sh upgrade
```

It must answer `Post Upgrade completed.` Then repeat step 5.

### Rollback

Stop the new version, restore the backup of step 2, start the old version.
The HSM is not concerned. Certificates and CRLs issued in between are no
longer in the restored database but remain valid: note their serial numbers
before you go back.

## And post-quantum?

The migration keeps the classic crypto token. For post-quantum, create a
`Pkcs11V32CryptoToken` **in addition**, with new CAs on it. An existing RSA or
ECDSA CA can also move to the new token, and back, with
`ejbca.sh ca changecatoken`; this was tested on a 9.6.3 installation, not
right after a migration. A key created by the new token is not visible to the
classic one.

## What else was not checked

Oracle and MS SQL, clusters of several nodes, an upgrade without downtime; a
crypto token with an attributes file, or referenced by slot number or index,
through a migration; installations outside containers; the administration
pages, OCSP, services, publishers and custom profiles after the migration;
`compose.existing-db.yaml`
on a 9.3.7 database (it was tried on an existing 9.6.3 one; the tested
migration uses `docker/compose.migration.yaml`); encryption keys (`keyEncryptKey`) and key recovery; a realistic volume.
