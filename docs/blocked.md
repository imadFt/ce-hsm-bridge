# EJBCA no longer starts after an upgrade

*[Version française](blocked.fr.md)*

You upgraded EJBCA CE, your CA uses an HSM, and the log says:

```text
EJBCA Community Edition does not support HSM crypto tokens. Remove all HSM
crypto tokens before starting EJBCA Community Edition.
```

**Your keys are not lost.** They are in the HSM, and this refusal does not
touch them. It also comes before the data in the database is upgraded: that
data is still as the old version left it.

## First, what not to do

- **Do not remove the crypto tokens**, even though the message says so. EJBCA
  would start, but your CAs could no longer sign.
- Do not delete or initialise anything in the HSM.
- Do not recreate the database or the CAs.

Stop EJBCA, then back up the database as it is now, even if you already have an
older backup.

## Where are you?

| Situation | Solution |
|---|---|
| The CA must sign again right now | [1. Put the old version back](#1-put-the-old-version-back) |
| You want to stay on a recent version | [2. Go on with ce-hsm-bridge](#2-go-on-with-ce-hsm-bridge) |
| The crypto tokens were already removed | [3. The crypto tokens were removed](#3-the-crypto-tokens-were-removed) |
| EJBCA starts, but the crypto tokens stay offline after a change of server or PIN | [4. The HSM no longer answers](#4-the-hsm-no-longer-answers-after-a-change) |

Watch when your CRLs expire. Certificates already issued stay valid, but a
stopped CA publishes no CRL, and many clients refuse certificates once the CRL
is out of date. If that is close, start with solution 1.

## 1. Put the old version back

Put back the previous image or `ejbca.ear`, with the same configuration, the
same database and the same PKCS#11 library. There is nothing to restore. Then
activate the crypto tokens that need a PIN.

**Only if the new version never managed to start on this database.** If it
started once, the database was upgraded: restore the backup made before the
upgrade instead.

The old version no longer gets security fixes. Take it as a way to buy time
while you prepare solution 2.

## 2. Go on with ce-hsm-bridge

The blocked database can be used directly: EJBCA CE 9.6.3 with ce-hsm-bridge
starts on it, finds the same crypto tokens and keys, then upgrades it.

Follow the [migration guide](migration.md) from step 2. If you can put
the old version back first, do step 1 too: it records the initial state, so
that you can prove afterwards that nothing changed.

**You already used ce-hsm-bridge and started an official image?** It is the
same refusal, even with a post-quantum crypto token. Put the image of
ce-hsm-bridge back, in the same version as before: there is nothing to restore.
If the official image was newer than the version ce-hsm-bridge supports, wait
until ce-hsm-bridge follows.

The project is experimental and was not tried with a hardware HSM. Try it on a
copy of the database first.

## 3. The crypto tokens were removed

How to recognise this case: EJBCA starts and lists the CAs, but they no longer
sign, and the Crypto Tokens page no longer shows your HSM crypto tokens.

Removing a crypto token in EJBCA only removes the connection settings. The keys
are still in the HSM, unless someone deleted them there with another tool.

**You have a backup of the database from before the removal.** This is the
safest way if no certificate was issued or revoked since: restore it, then take
solution 1 or 2.

**You have none.** Create the settings again, then attach the CAs to them:

1. Install ce-hsm-bridge on the current database, as in solution 2.
2. Create each crypto token again with its former settings: same library, same
   slot, same PIN. Use the type `PKCS11CryptoToken`. **Do not generate any
   key.**

   ```bash
   ejbca-tty.sh cryptotoken create --token MyToken --type PKCS11CryptoToken \
       --lib /path/to/library.so --slotlabeltype SLOT_LABEL \
       --slotlabel my-slot --pin null --autoactivate false
   ```

3. Check that the keys of your CAs are there:

   ```bash
   ejbca.sh cryptotoken listkeys --token MyToken
   ```

4. Attach each CA. Without `--execute` the command only shows what it would do:

   ```bash
   ejbca.sh ca changecatoken --caname "My CA" --cryptotoken MyToken --execute
   ```

   The CA kept the names of its keys in the database: no need to give them.

5. Have each CA sign a CRL:

   ```bash
   ejbca.sh ca createcrl --caname "My CA"
   ```

6. Verify that CRL with the CA certificate you had **before** the incident.
   `verify OK` proves that the CA is back on its real key:

   ```bash
   ejbca.sh ca getcrl --caname "My CA" -f /tmp/ca.crl -pem
   ```

   ```bash
   openssl crl -in /tmp/ca.crl -CAfile my-ca-before.pem -noout
   ```

### The OCSP responder had its own key

An OCSP responder (a *key binding*) that used the removed crypto token stays
silent. The command line cannot attach it to another crypto token: create it
again, on the **same key** and with the **same certificate**.

1. Note its settings, above all the alias of its key and its properties:

   ```bash
   ejbca.sh keybind list
   ```

2. Get its certificate back, then delete it:

   ```bash
   ejbca.sh keybind exportcert --name MyOcsp -f /tmp/ocsp.pem
   ```

   ```bash
   ejbca.sh keybind delete --name MyOcsp
   ```

3. Create it again with the same alias, give it its certificate, enable it:

   ```bash
   ejbca.sh keybind create --name MyOcsp --type OcspKeyBinding --status DISABLED \
       --cert null --token MyToken --alias myOcspKey --sigalg SHA256WithRSA
   ```

   ```bash
   ejbca.sh keybind import --name MyOcsp -f /tmp/ocsp.pem
   ```

   ```bash
   ejbca.sh keybind setstatus --name MyOcsp -v ACTIVE
   ```

4. Set the properties noted in step 1 again if they were not the default ones.
   The responder can take a few minutes to notice the change.

### The keys are not in the list

If the keys are not in the list, the crypto token probably looks at another
slot of the HSM. With several crypto tokens you need to know which CA used
which: the names of the keys are the best hint.

## 4. The HSM no longer answers after a change

EJBCA starts, but the crypto tokens stay offline. The log usually says why. The
keys are not the problem.

**The library moved.** The log has, for example, `PKCS#11 library not found`.
The path is stored in the database. Either:

- put a link at the old path, then restart EJBCA:

  ```bash
  ln -s /new/path/library.so /old/path/library.so
  ```

- or change the crypto token: declare the new library in `web.properties`
  ([how](install.md#a-pkcs11-library-that-the-administration-pages-do-not-list)),
  then Crypto Tokens, Edit, choose the library and the slot, and type the PIN
  twice. The crypto token keeps its identity: neither the CAs nor OCSP have to
  be attached again.

**The slot has another name or number.** Same Edit page, with the right slot.
Prefer the reference by name (`Slot/Token Label`): a number can change from one
server to the next.

**The PIN changed.** Beware: many HSMs lock after a few wrong PINs. With
auto-activation, EJBCA presents the old PIN by itself. Give the right PIN once,
it replaces the old one:

```bash
ejbca-tty.sh cryptotoken activate --token MyToken
```

- ce-hsm-bridge sends a refused PIN only **once per start** and per crypto
  token. The original code of the classic crypto token sends it again each time
  it is looked at. So if you put an old version of CE back (solution 1), give it
  the right PIN at once, and do not restart it in a loop.
- If the HSM is already locked, unlock it with your vendor's tools before you
  try again.

## What is tested

The test suite replays these situations, stage `migration`, from CE 9.3.7 with
a software HSM, on MariaDB and PostgreSQL:

| Case | What it checks |
|---|---|
| `blocked/database-unchanged` | After the refusal, the data is identical to the backup. On MariaDB, three `subjectAltName` columns are only made wider |
| `blocked/old-version-still-starts` | The old version starts again without a restore; same crypto tokens, keys and CAs |
| `patched/*` | ce-hsm-bridge starts on that same database |
| `blocked/again-after-ce-hsm-bridge` | Official image started after ce-hsm-bridge: refused, database unchanged, everything back with our image, ML-DSA included |
| `deleted/official-starts-without-keys` | Crypto tokens removed: the official edition starts, the CA does not sign |
| `deleted/same-cas-repaired` | Crypto tokens created again, CAs attached: they sign with their original keys |

The OCSP responder is part of the `deleted/*` cases. The stage `resilience`
replays part 4: `failure/library-moved` and `failure/wrong-auto-pin-*`.

Not tested: a hardware HSM and its real lockout, another starting version, a
renamed slot, and a cluster during that repair.

## Avoiding it

EJBCA CE 9.6.2 and the official versions after it refuse HSMs. Before any
upgrade: back up the database, keep the old image, and try the new version on a
copy.
