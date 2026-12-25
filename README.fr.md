# ce-hsm-bridge

*[English version](README.md)*

**ce-hsm-bridge permet à EJBCA® Community Edition de continuer à utiliser un
HSM, et y ajoute les signatures post-quantiques.**

> **Projet indépendant**, ni affilié à Keyfactor, ni approuvé ou pris en
> charge par Keyfactor. EJBCA est une marque déposée de son titulaire, citée
> ici seulement pour décrire la compatibilité. Le projet ne contient aucun
> code de l'édition Enterprise.

> **Statut : expérimental.** Testé avec des HSM logiciels et une carte à puce
> simulée, jamais avec un HSM matériel, et sans audit de sécurité indépendant.
> Ne l'utilisez pas en production sans votre propre validation.

| Vous voulez | Allez à |
|---|---|
| **Débloquer une CA qui ne démarre plus après une mise à jour** | [EJBCA ne démarre plus](docs/blocked.fr.md) |
| Le télécharger | [Versions publiées](https://github.com/imadFt/ce-hsm-bridge/releases), puis le [guide d'installation](docs/install.fr.md) |
| L'installer avec votre HSM | [Guide d'installation](docs/install.fr.md) |
| Y faire passer une CA existante | [Guide de migration](docs/migration.fr.md) |
| Savoir si votre HSM fonctionne | [Compatibilité des HSM](docs/hsm-compatibility.md) |
| Juste le voir marcher | [Essayer](#essayer) |

## Le problème

Une autorité de certification (CA) signe des certificats avec une clé privée.
Pour la protéger, on la place dans un **HSM** : un équipement qui signe à la
demande, mais ne laisse jamais sortir la clé.

Depuis la version 9.6.2, l'édition Community officielle n'accepte plus les
HSM. Elle refuse même de démarrer si sa base contient un jeton HSM. Une
installation existante doit alors rester sur une ancienne version, déplacer
ses clés ou changer d'édition.

## La solution

Le projet ajoute à EJBCA CE 9.6.3 deux « jetons cryptographiques ». Un jeton
est une fiche de connexion : il dit à EJBCA quelle bibliothèque charger et
quel emplacement du HSM ouvrir. **Il ne contient pas les clés.**

```text
              ┌─ jeton classique ──────► RSA, ECDSA ───────────────┐
EJBCA 9.6.3 ──┤                                                    ├──► HSM
              └─ jeton PKCS#11 3.2 ────► RSA, ECDSA, Ed25519, PQC ─┘
```

| | Jeton classique | Jeton PKCS#11 3.2 |
|---|---|---|
| Nom dans EJBCA | `PKCS11CryptoToken` | `Pkcs11V32CryptoToken` |
| Origine | Code libre (LGPL) d'une ancienne version de CE, remis en service | Écrit pour ce projet, d'après les spécifications publiques |
| RSA, ECDSA | Oui | Oui |
| Ed25519 | Non | Oui |
| ML-DSA, SLH-DSA, composites | Non | Oui, si le HSM les prend en charge |
| À choisir pour | Une installation existante | Le post-quantique, ou une nouvelle CA |

Les deux peuvent servir en même temps dans la même installation.

## Qui fait quoi

| Élément | Rôle | Vient de |
|---|---|---|
| **EJBCA CE** | La PKI : interface, CA, certificats, CRL, OCSP | Keyfactor |
| **ce-hsm-bridge** | Les deux jetons, et trois petits correctifs pour qu'EJBCA les accepte | Ce projet |
| **PKCS#11** | Le langage standard entre un logiciel et un HSM | OASIS |
| **Bibliothèque PKCS#11** | Traduit ce langage pour un modèle de HSM | Le fabricant du HSM |
| **HSM** | Crée les clés, les garde et signe | Le fabricant du HSM |
| **SoftHSM2, Kryoptic, Bouncy HSM, NetHSM (image de test)** | Des HSM logiciels, pour les tests seulement | Projets libres |
| **p11-kit** | Relie deux conteneurs, dans la démonstration séparée seulement | Projet libre |

**Ce qui se passe quand la CA signe :**

1. EJBCA prépare le certificat et demande une signature au jeton.
2. Le jeton transmet la demande à la bibliothèque PKCS#11.
3. Le HSM signe avec la clé privée, sans la révéler.
4. La signature revient à EJBCA, qui termine le certificat.

Le projet ne contient pas de cryptographie maison : les signatures sont
calculées par le HSM.

## Essayer

Il faut Docker avec Compose, `openssl`, `python3` et `curl`. Le premier
lancement construit les images et prend du temps.

### Démonstration complète, avec le post-quantique

```bash
scripts/demo.sh
```

Elle crée une CA racine, une CA subordonnée et un certificat, une fois en
ECDSA et une fois en ML-DSA-65, puis vérifie le tout avec OpenSSL. Il faut
OpenSSL 3.5 ou plus récent pour vérifier la partie ML-DSA. Pour l'arrêter et
effacer ses données :

```bash
scripts/demo.sh down
```

### Démonstration séparée, avec l'interface web

```bash
scripts/separated.sh up
```

Ici, le HSM logiciel est dans un autre conteneur, sans réseau, et la CA ne le
joint que par un canal local. L'administration est à l'adresse
<https://127.0.0.1:18443/ejbca/adminweb/>. Elle n'accepte que `https`, avec un
certificat de test que le navigateur ne connaît pas. Toute personne qui
s'y connecte est administrateur : c'est un labo, joignable depuis cette
machine seulement.

```bash
scripts/separated.sh down
```

### Pourquoi deux démonstrations ?

EJBCA, les jetons et le HSM logiciel y sont les mêmes. Seul change le chemin
entre eux :

```text
Démonstration complète :  EJBCA ──────────────► HSM logiciel   ML-DSA accepté
Démonstration séparée  :  EJBCA ──► p11-kit ──► HSM logiciel   ML-DSA refusé
```

p11-kit 0.26 ne relaie pas encore les mécanismes post-quantiques. Avec un HSM
réseau, il n'est en principe pas nécessaire : la bibliothèque du fabricant
communique elle-même avec l'équipement.

## Utiliser votre HSM

Le [guide d'installation](docs/install.fr.md) donne toutes les étapes, de la
construction de l'image au premier test de clé. En résumé, il faut trois
informations : le chemin de la bibliothèque PKCS#11 du fabricant, le nom de
l'emplacement (« slot » ou « partition ») et son PIN.

```bash
ejbca-tty.sh cryptotoken create --token MonJeton --type Pkcs11V32CryptoToken \
    --lib /chemin/vers/bibliotheque.so --slotlabeltype SLOT_LABEL \
    --slotlabel mon-slot --pin null --autoactivate false
```

`--pin null` fait demander le PIN à l'invite : ne l'écrivez jamais dans la
commande. [ejbca-tty.sh](docker/ejbca-tty.sh) est fourni dans notre image, car
le `ejbca.sh` de l'image officielle ne sait pas poser cette question.

On peut aussi créer le jeton dans l'interface, sous « CA Functions » puis
« Crypto Tokens ». Si votre bibliothèque n'y est pas proposée, ajoutez-la à
`conf/web.properties`, avec un numéro libre entre 0 et 255, puis redémarrez :

```properties
cryptotoken.p11.lib.84.name=Mon HSM
cryptotoken.p11.lib.84.file=/chemin/vers/bibliotheque.so
```

**Pour le post-quantique, essayez d'abord votre modèle.** Le HSM et sa
bibliothèque doivent suivre PKCS#11 3.2. Un algorithme non pris en charge est
refusé, en général avec `MECHANISM_INVALID`.

**Aucune image n'est publiée : vous construisez la vôtre.** La cible `bridge`
du [Dockerfile](docker/Dockerfile) ne contient aucun HSM logiciel ; vous y
ajoutez la bibliothèque de votre fabricant.

## Migrer une installation existante

Les clés restent dans le HSM : on remplace seulement l'application.

1. Relever l'état des jetons, des clés et des CA.
2. Arrêter l'ancienne version et sauvegarder la base.
3. Démarrer CE 9.6.3 avec ce projet, sur la même base et le même HSM.
4. Vérifier que rien n'a changé et que chaque CA signe.

Testé depuis CE 9.3.7, sur MariaDB et PostgreSQL, avec retour arrière. La
procédure et ses limites sont dans [docs/migration.fr.md](docs/migration.fr.md).

## Exploiter au quotidien

- **Après un redémarrage de la CA**, un jeton à activation manuelle est hors
  ligne jusqu'à la saisie du PIN. L'activation automatique évite cette étape,
  mais EJBCA garde alors le PIN dans sa base, masqué et non chiffré.
- **Après une coupure du HSM**, la CA peut ne pas se reconnecter seule. Dans
  la démonstration séparée, il faut la redémarrer après le HSM, puis réactiver
  les jetons.
- **Deux jetons sur le même emplacement** partagent la même session :
  désactiver l'un met l'autre hors ligne.

## Ce qui est testé, et ce qui ne l'est pas

| Testé | Pas encore testé |
|---|---|
| Quatre HSM logiciels : SoftHSM2, Kryoptic, Bouncy HSM et l'image de test de NetHSM | Un HSM matériel |
| Une carte à puce simulée | Une vraie carte à puce |
| Linux arm64 et x86-64, suite rapide sur machines natives | La suite complète sur x86-64 natif |
| Migration depuis CE 9.3.7 | Migration depuis CE 9.6.0 ou 9.6.1 : aucune version publique |
| Vie complète d'une CA : émission, révocation, CRL, OCSP, renouvellement | Audit de sécurité indépendant |

À savoir avant de choisir :

- **Pas de récupération de clés avec le jeton PKCS#11 3.2** : il ne fait que
  signer. Avec le jeton classique, les clés de chiffrement n'ont pas été
  testées.
- **Les grappes de serveurs n'ont pas été testées**, et aucune mesure de
  performance n'est publiée.

La liste complète des limites est dans le
[README anglais](README.md#limits).

## Quand une nouvelle version d'EJBCA sort

**Seule CE 9.6.3 est prise en charge aujourd'hui.** Le projet remplace
quelques classes d'EJBCA : chaque version demande donc sa propre construction
et ses propres tests.

- Une tâche hebdomadaire guette les nouvelles versions et ouvre un ticket qui
  dit si les correctifs s'appliquent encore.
- Une version est prise en charge quand les correctifs sont adaptés et que la
  suite complète passe. D'ici là, restez sur la version prise en charge.
- C'est un travail bénévole, sans délai promis, y compris pour une mise à jour
  de sécurité d'EJBCA. Si votre production en dépend, prévoyez de pouvoir
  adapter vous-même les [correctifs](ce-patches/r9.6.3).
- On peut repartir : les clés restent dans le HSM, en objets PKCS#11 standard.

## Petit lexique

| Mot | Sens |
|---|---|
| **CA** | Autorité de certification : elle signe les certificats |
| **CRL** | Liste signée des certificats révoqués |
| **OCSP** | Question en direct : « ce certificat est-il révoqué ? » |
| **Jeton cryptographique** | Dans EJBCA, la connexion vers un emplacement de clés |
| **Slot** | Un emplacement du HSM, avec son nom et son PIN |
| **PQC** | Cryptographie conçue pour résister à un ordinateur quantique |
| **ML-DSA, SLH-DSA** | Signatures post-quantiques du NIST (FIPS 204 et 205) |
| **Composite** | Une signature ML-DSA et une signature classique, réunies |

## Pour aller plus loin

| Document | Contenu |
|---|---|
| [docs/blocked.fr.md](docs/blocked.fr.md) | Débloquer une CA après une mise à jour |
| [docs/install.fr.md](docs/install.fr.md) | Installer avec votre HSM |
| [docs/migration.fr.md](docs/migration.fr.md) | Migrer une installation existante |
| [docs/hsm-compatibility.md](docs/hsm-compatibility.md) | Les HSM réellement essayés |
| [docs/token.fr.md](docs/token.fr.md) | Le jeton PKCS#11 3.2 : algorithmes, clés, hachage |
| [docs/separated-hsm.fr.md](docs/separated-hsm.fr.md) | Le HSM dans une zone séparée |
| [docs/testing.md](docs/testing.md) | La suite de tests (en anglais) |

## Contribuer, sécurité et licence

- [CONTRIBUTING.md](CONTRIBUTING.md) : règles de contribution. Aucun code de
  l'édition Enterprise n'est accepté.
- [SECURITY.md](SECURITY.md) : signaler une vulnérabilité.
- Licence LGPL 2.1 ou ultérieure, comme le code de CE réutilisé. Voir
  [LICENSE](LICENSE) et [NOTICE](NOTICE).
