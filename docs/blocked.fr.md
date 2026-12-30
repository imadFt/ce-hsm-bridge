# EJBCA ne démarre plus après une mise à jour

*[English version](blocked.md)*

Vous avez mis EJBCA CE à jour, votre CA utilise un HSM, et le journal dit :

```text
EJBCA Community Edition does not support HSM crypto tokens. Remove all HSM
crypto tokens before starting EJBCA Community Edition.
```

**Vos clés ne sont pas perdues.** Elles sont dans le HSM, et ce refus n'y
touche pas. Il arrive aussi avant la mise à niveau des données de la base :
elles sont restées telles que l'ancienne version les a laissées.

## D'abord, ce qu'il ne faut pas faire

- **Ne supprimez pas les jetons**, même si le message le demande. EJBCA
  démarrerait, mais vos CA ne pourraient plus signer.
- N'effacez et ne réinitialisez rien dans le HSM.
- Ne recréez ni la base ni les CA.

Arrêtez EJBCA, puis sauvegardez la base dans son état actuel, même si vous
avez déjà une sauvegarde plus ancienne.

## Où en êtes-vous ?

| Situation | Solution |
|---|---|
| Il faut que la CA signe de nouveau tout de suite | [1. Remettre l'ancienne version](#1-remettre-lancienne-version) |
| Vous voulez rester sur une version récente | [2. Continuer avec ce-hsm-bridge](#2-continuer-avec-ce-hsm-bridge) |
| Les jetons ont déjà été supprimés | [3. Les jetons ont été supprimés](#3-les-jetons-ont-été-supprimés) |
| EJBCA démarre, mais les jetons restent hors ligne après un changement de serveur ou de PIN | [4. Le HSM ne répond plus](#4-le-hsm-ne-répond-plus-après-un-changement) |

Surveillez la fin de validité de vos CRL. Les certificats déjà émis restent
valables, mais une CA arrêtée ne publie plus de CRL, et beaucoup de clients
refusent les certificats quand la CRL est périmée. Si l'échéance est proche,
commencez par la solution 1.

## 1. Remettre l'ancienne version

Remettez l'image ou l'`ejbca.ear` d'avant, avec la même configuration, la même
base et la même bibliothèque PKCS#11. Il n'y a rien à restaurer. Réactivez
ensuite les jetons qui demandent un PIN.

**Seulement si la nouvelle version n'a jamais réussi à démarrer sur cette
base.** Si elle a démarré une fois, la base a été mise à niveau : il faut alors
restaurer la sauvegarde d'avant la mise à jour.

L'ancienne version ne reçoit plus de corrections de sécurité. Prenez-la comme
une solution d'attente, le temps de préparer la solution 2.

## 2. Continuer avec ce-hsm-bridge

La base bloquée peut servir directement : EJBCA CE 9.6.3 avec ce-hsm-bridge
démarre dessus, retrouve les mêmes jetons et les mêmes clés, puis fait la mise
à niveau.

Suivez le [guide de migration](migration.fr.md) à partir de l'étape 2. Si vous
pouvez d'abord remettre l'ancienne version, faites aussi l'étape 1 : elle
enregistre l'état de départ, ce qui permet de prouver ensuite que rien n'a
changé.

**Vous utilisiez déjà ce-hsm-bridge et avez démarré une image officielle ?**
C'est le même refus, même avec un jeton post-quantique. Remettez l'image de
ce-hsm-bridge, de la même version qu'avant : il n'y a rien à restaurer. Si
l'image officielle était plus récente que la version prise en charge par
ce-hsm-bridge, attendez que celle-ci suive.

Le projet est expérimental et n'a pas été essayé avec un HSM matériel.
Essayez d'abord sur une copie de la base.

## 3. Les jetons ont été supprimés

Reconnaître ce cas : EJBCA démarre, les CA sont dans la liste, mais elles ne
signent plus, et la page « Crypto Tokens » ne montre plus vos jetons HSM.

Supprimer un jeton dans EJBCA supprime seulement la fiche de connexion. Les
clés sont toujours dans le HSM, sauf si quelqu'un les y a effacées avec un
autre outil.

**Vous avez une sauvegarde de la base d'avant la suppression.** C'est le plus
sûr si aucun certificat n'a été émis ou révoqué depuis : restaurez-la, puis
prenez la solution 1 ou 2.

**Vous n'en avez pas.** Il faut recréer la fiche, puis y rattacher les CA :

1. Installez ce-hsm-bridge sur la base actuelle, comme dans la solution 2.
2. Recréez chaque jeton avec les réglages d'avant : même bibliothèque, même
   emplacement, même PIN. Prenez le type `PKCS11CryptoToken`. **Ne générez
   aucune clé.**

   ```bash
   ejbca-tty.sh cryptotoken create --token MonJeton --type PKCS11CryptoToken \
       --lib /chemin/vers/bibliotheque.so --slotlabeltype SLOT_LABEL \
       --slotlabel mon-slot --pin null --autoactivate false
   ```

3. Vérifiez que les clés de vos CA y sont :

   ```bash
   ejbca.sh cryptotoken listkeys --token MonJeton
   ```

4. Rattachez chaque CA. Sans `--execute`, la commande montre seulement ce
   qu'elle ferait :

   ```bash
   ejbca.sh ca changecatoken --caname "Ma CA" --cryptotoken MonJeton --execute
   ```

   La CA a gardé en base le nom de ses clés : il n'y a pas à les redonner.

5. Faites signer une CRL à chaque CA :

   ```bash
   ejbca.sh ca createcrl --caname "Ma CA"
   ```

6. Vérifiez cette CRL avec le certificat de CA que vous aviez **avant**
   l'incident. `verify OK` prouve que la CA a retrouvé sa vraie clé :

   ```bash
   ejbca.sh ca getcrl --caname "Ma CA" -f /tmp/ca.crl -pem
   ```

   ```bash
   openssl crl -in /tmp/ca.crl -CAfile ma-ca-avant.pem -noout
   ```

### Le service OCSP avait sa propre clé

Un répondeur OCSP (« OCSP Responders », ou *key binding*) qui utilisait le
jeton supprimé reste muet. On ne peut pas le rattacher avec la ligne de
commande : il faut le recréer, sur la **même clé** et avec le **même
certificat**.

1. Notez ses réglages, notamment l'alias de la clé et les propriétés :

   ```bash
   ejbca.sh keybind list
   ```

2. Récupérez son certificat, puis supprimez-le :

   ```bash
   ejbca.sh keybind exportcert --name MonOcsp -f /tmp/ocsp.pem
   ```

   ```bash
   ejbca.sh keybind delete --name MonOcsp
   ```

3. Recréez-le avec le même alias, redonnez-lui son certificat et activez-le :

   ```bash
   ejbca.sh keybind create --name MonOcsp --type OcspKeyBinding --status DISABLED \
       --cert null --token MonJeton --alias maCleOcsp --sigalg SHA256WithRSA
   ```

   ```bash
   ejbca.sh keybind import --name MonOcsp -f /tmp/ocsp.pem
   ```

   ```bash
   ejbca.sh keybind setstatus --name MonOcsp -v ACTIVE
   ```

4. Remettez les propriétés notées à l'étape 1 si elles n'étaient pas celles
   par défaut. Le répondeur peut mettre quelques minutes à prendre le
   changement en compte.

### Les clés n'apparaissent pas

Si les clés ne sont pas dans la liste, le jeton regarde sans doute un autre
emplacement du HSM. Avec plusieurs jetons, il faut savoir quelle CA allait
avec lequel : le nom des clés est le meilleur indice.

## 4. Le HSM ne répond plus après un changement

EJBCA démarre, mais les jetons restent « offline ». Le journal dit en général
pourquoi. Les clés ne sont pas en cause.

**La bibliothèque a changé de place.** Le journal contient par exemple
`PKCS#11 library not found`. Le chemin est enregistré dans la base. Au choix :

- placez un lien à l'ancien chemin, puis redémarrez EJBCA :

  ```bash
  ln -s /nouveau/chemin/bibliotheque.so /ancien/chemin/bibliotheque.so
  ```

- ou modifiez le jeton : déclarez la nouvelle bibliothèque dans
  `web.properties` ([comment faire](install.fr.md#une-bibliothèque-absente-de-linterface)), puis
  « Crypto Tokens », « Edit », choisissez la bibliothèque et l'emplacement, et
  tapez le PIN deux fois. Le jeton garde son identité : ni les CA ni l'OCSP ne
  sont à rattacher.

**L'emplacement a changé de nom ou de numéro.** Même page « Edit », en
choisissant le bon emplacement. Préférez la référence par nom (« Slot/Token
Label ») : un numéro peut changer d'un serveur à l'autre.

**Le PIN a changé.** Attention, beaucoup de HSM se verrouillent après quelques
PIN faux. Si le jeton est en activation automatique, EJBCA présente l'ancien
PIN tout seul. Donnez le bon PIN une fois, il remplace l'ancien :

```bash
ejbca-tty.sh cryptotoken activate --token MonJeton
```

- ce-hsm-bridge n'envoie un PIN refusé qu'**une fois par démarrage** et par
  jeton. Le code d'origine du jeton classique, lui, le renvoie à chaque
  consultation. Si vous remettez une ancienne version de CE (solution 1),
  donnez-lui donc le bon PIN aussitôt, et ne la redémarrez pas en boucle.
- Si le HSM est déjà verrouillé, déverrouillez-le avec les outils de son
  fabricant avant de réessayer.

## Ce qui est testé

La suite rejoue ces situations, étape `migration`, depuis CE 9.3.7 avec un HSM
logiciel, sur MariaDB et PostgreSQL :

| Cas | Ce qu'il vérifie |
|---|---|
| `blocked/database-unchanged` | Après le refus, les données de la base sont identiques à la sauvegarde. Sur MariaDB, trois colonnes `subjectAltName` sont seulement élargies |
| `blocked/old-version-still-starts` | L'ancienne version redémarre sans restauration ; mêmes jetons, clés et CA |
| `patched/*` | ce-hsm-bridge démarre sur cette même base |
| `blocked/again-after-ce-hsm-bridge` | Image officielle démarrée après ce-hsm-bridge : refus, base inchangée, tout revient avec notre image, ML-DSA compris |
| `deleted/official-starts-without-keys` | Jetons supprimés : l'édition officielle démarre, la CA ne signe pas |
| `deleted/same-cas-repaired` | Jetons recréés, CA rattachées : elles signent avec leurs clés d'origine |

Le répondeur OCSP fait partie des cas `deleted/*`. L'étape `resilience` rejoue
la partie 4 : `failure/library-moved` et `failure/wrong-auto-pin-*`.

Pas testé : un HSM matériel et son verrouillage réel, une autre version de
départ, un emplacement renommé, et un cluster pendant cette réparation.

## Éviter la situation

EJBCA CE 9.6.2 et les versions officielles suivantes refusent les HSM. Avant
toute mise à jour : sauvegardez la base, gardez l'ancienne image, et essayez
la nouvelle version sur une copie.
