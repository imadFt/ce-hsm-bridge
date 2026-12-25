# ce-hsm-bridge

**EJBCA® Community Edition avec un HSM, et les signatures post-quantiques par
PKCS#11 3.2.**

[![CI](https://github.com/imadFt/ce-hsm-bridge/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/imadFt/ce-hsm-bridge/actions/workflows/ci.yml)
[![Version](https://img.shields.io/github/v/release/imadFt/ce-hsm-bridge?include_prereleases&label=version)](https://github.com/imadFt/ce-hsm-bridge/releases)
[![Licence](https://img.shields.io/badge/licence-LGPL--2.1--or--later-blue)](LICENSE)
![EJBCA CE 9.6.3](https://img.shields.io/badge/EJBCA%20CE-9.6.3-informational)
![Statut : expérimental](https://img.shields.io/badge/statut-exp%C3%A9rimental-orange)

[Essayer](#essayer) · [Installation](docs/install.fr.md) ·
[Migration](docs/migration.fr.md) · [Versions publiées](https://github.com/imadFt/ce-hsm-bridge/releases) ·
[English](README.md)

> [!WARNING]
> **Projet expérimental.** Testé avec des HSM logiciels et une carte à puce
> simulée, jamais avec un HSM matériel, et sans audit de sécurité indépendant.
> Ne l'utilisez pas en production sans votre propre validation.

**Votre CA est bloquée après une mise à jour ?** Allez directement à
[EJBCA ne démarre plus](docs/blocked.fr.md).

## Le problème

Une autorité de certification (CA) signe des certificats avec une clé privée.
Pour la protéger, on la place dans un **HSM** : un équipement qui signe à la
demande, mais ne laisse jamais sortir la clé.

Depuis la version 9.6.2, l'édition Community officielle n'accepte plus les
HSM. Elle refuse même de démarrer si sa base contient un jeton HSM. Une
installation existante doit alors rester sur une ancienne version, déplacer
ses clés ou changer d'édition.

ce-hsm-bridge permet de garder l'édition Community, et de laisser les clés où
elles sont.

## Essayer

```bash
git clone https://github.com/imadFt/ce-hsm-bridge.git
cd ce-hsm-bridge
./scripts/demo.sh
```

La démonstration crée une CA racine, une CA subordonnée et un certificat, une
fois en ECDSA et une fois en ML-DSA-65, avec les clés dans un HSM logiciel.
OpenSSL vérifie ensuite le tout :

```text
Ecdsa    root: ecdsa-with-SHA256, subordinate: ecdsa-with-SHA256, end entity: ecdsa-with-SHA256 -- chain and CRLs verified by OpenSSL
MlDsa    root: ML-DSA-65, subordinate: ML-DSA-65, end entity: ML-DSA-65 -- chain and CRLs verified by OpenSSL
private keys in the HSM: 5, generated on board and never extractable: 5
```

Les clés, vues dans l'interface d'EJBCA, à l'adresse
<https://127.0.0.1:18443/ejbca/adminweb/> :

![Cinq paires de clés de la démonstration dans l'interface d'EJBCA : trois ECDSA P-256 et deux ML-DSA-65](docs/images/admin-keys.png)

| | |
|---|---|
| **Il faut** | Docker avec Compose, `git`, `openssl`, `python3`, `curl`. Linux ou macOS, arm64 ou x86-64. |
| **Pour vérifier ML-DSA** | OpenSSL 3.5 ou plus récent. Avec une version plus ancienne, ce contrôle est sauté et signalé. |
| **Premier lancement** | Les images sont d'abord construites : 4 à 5 minutes sur une machine de GitHub. |
| **Lancements suivants** | Environ 2 minutes, mesurées sur un Apple M4 Max. |
| **Mémoire** | Environ 1 Go pour le conteneur de la CA. |

Le navigateur signale un certificat de test. Toute personne qui ouvre ces
pages est administrateur : elles ne sont joignables que depuis votre machine.

Pour arrêter la démonstration et effacer ses données :

```bash
./scripts/demo.sh down
```

Une [autre démonstration](docs/separated-hsm.fr.md) place le HSM logiciel dans
un conteneur séparé, sans réseau. Elle n'accepte que les algorithmes
classiques.

## Comment ça marche

Le projet ajoute à EJBCA deux « jetons cryptographiques ». Un jeton est une
fiche de connexion : il dit à EJBCA quelle bibliothèque charger et quel
emplacement du HSM ouvrir. **Il ne contient pas les clés.**

```mermaid
flowchart LR
    A["EJBCA CE 9.6.3"] --> C["Jeton classique<br/>RSA, ECDSA"]
    A --> D["Jeton PKCS#11 3.2<br/>RSA, ECDSA, Ed25519,<br/>ML-DSA, SLH-DSA, composites"]
    subgraph bridge["ce-hsm-bridge"]
        C
        D
    end
    C -->|"SunPKCS11 (Java)"| G["Bibliothèque PKCS#11<br/>du fabricant"]
    D -->|jacknji11| G
    G --> H["HSM"]
    style D fill:#16834b,color:#fff
    style C fill:#0969da,color:#fff
```

**Ce qui se passe quand la CA signe :**

1. EJBCA prépare le certificat et demande une signature au jeton.
2. Le jeton transmet la demande à la bibliothèque PKCS#11.
3. Le HSM signe avec la clé privée, sans la révéler.
4. La signature revient à EJBCA, qui termine le certificat.

Le projet ne contient pas de cryptographie maison : les signatures sont
calculées par le HSM.

## Quel jeton choisir

| | Jeton classique | Jeton PKCS#11 3.2 |
|---|---|---|
| Nom dans EJBCA | `PKCS11CryptoToken` | `Pkcs11V32CryptoToken` |
| Origine | Code libre (LGPL) d'une ancienne version de CE, remis en service | Écrit pour ce projet, d'après les spécifications publiques |
| RSA, ECDSA | Oui | Oui |
| Ed25519 | Non | Oui |
| ML-DSA, SLH-DSA, composites | Non | Oui, si le HSM les prend en charge |
| À choisir pour | Une installation existante | Le post-quantique, ou une nouvelle CA |

Les deux peuvent servir en même temps dans la même installation. Le détail du
nouveau jeton (algorithmes, clés, hachage) est dans
[docs/token.fr.md](docs/token.fr.md).

## Compatibilité

| HSM réellement essayé | Jeton classique | Jeton PKCS#11 3.2 | Post-quantique |
|---|---|---|---|
| SoftHSM2 | Oui | Oui | Avec une version de développement |
| Kryoptic 1.5.5 | Oui | Oui | Oui |
| Bouncy HSM 2.4.0 | Oui, avec un réglage | Oui | Oui |
| NetHSM 5.1, image de test | Une seule clé par emplacement | Oui | Non |
| Carte à puce simulée | Oui | Oui | Non |
| Tout HSM matériel | Pas testé | Pas testé | Pas testé |

**Seule EJBCA CE 9.6.3 est prise en charge.** Les réglages sont dans
[Compatibilité des HSM](docs/hsm-compatibility.md) (en anglais). Si vous
essayez le vôtre, [dites-le-nous](https://github.com/imadFt/ce-hsm-bridge/issues/new?template=hsm-report.yml),
que le résultat soit bon ou mauvais.

## Installer ou migrer

| Votre situation | Guide |
|---|---|
| Nouvelle installation, ou votre propre HSM | [Installation](docs/install.fr.md) |
| CE 9.6.1 ou plus ancienne, avec un HSM | [Migration](docs/migration.fr.md) : arrêter, sauvegarder, remplacer l'application, vérifier |
| EJBCA ne démarre plus après une mise à jour | [EJBCA ne démarre plus](docs/blocked.fr.md) |

La migration a été testée depuis CE 9.3.7, sur MariaDB et PostgreSQL, avec
retour arrière. Aucune image n'est publiée : vous construisez la vôtre, avec la
bibliothèque PKCS#11 de votre fabricant.

## Exploiter au quotidien

- **Après un redémarrage de la CA**, un jeton à activation manuelle est hors
  ligne jusqu'à la saisie du PIN. L'activation automatique évite cette étape,
  mais EJBCA garde alors le PIN dans sa base, masqué et non chiffré.
- **Après une coupure du HSM**, la CA peut ne pas se reconnecter seule. Dans
  la démonstration séparée, il faut la redémarrer après le HSM, puis réactiver
  les jetons.
- **Deux jetons sur le même emplacement** partagent la même session :
  désactiver l'un met l'autre hors ligne.

## Tests et limites

La suite de tests fait passer chaque algorithme par la vie complète d'une CA :
clés, CA racine et subordonnée, émission, révocation, CRL, OCSP et
renouvellement. Elle couvre aussi la migration, la charge et les pannes du HSM.
Voir [la suite de tests](docs/testing.md) (en anglais).

Les limites à connaître avant de choisir :

- **Aucun HSM matériel n'a été testé.**
- **Pas de récupération de clés avec le jeton PKCS#11 3.2** : il ne fait que
  signer. Avec le jeton classique, les clés de chiffrement n'ont pas été
  testées.
- **Les grappes de serveurs n'ont pas été testées**, et aucune mesure de
  performance n'est publiée.

La liste complète : [limites](docs/limits.fr.md).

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
| [Installation](docs/install.fr.md) | De l'image au premier test de clé |
| [Migration](docs/migration.fr.md) | Faire passer une CA existante |
| [EJBCA ne démarre plus](docs/blocked.fr.md) | Débloquer une CA après une mise à jour |
| [Le jeton PKCS#11 3.2](docs/token.fr.md) | Algorithmes, clés, PIN, hachage |
| [Compatibilité des HSM](docs/hsm-compatibility.md) | Les HSM réellement essayés (en anglais) |
| [Zone HSM séparée](docs/separated-hsm.fr.md) | Le HSM logiciel dans son propre conteneur |
| [Limites](docs/limits.fr.md) | Ce qui ne marche pas ou n'a pas été testé |
| [La suite de tests](docs/testing.md) | Ce qui est testé, et comment (en anglais) |

## Contribuer, sécurité et licence

- [CONTRIBUTING.md](CONTRIBUTING.md) : règles de contribution. Aucun code de
  l'édition Enterprise n'est accepté.
- [SECURITY.md](SECURITY.md) : signaler une vulnérabilité.
- Licence LGPL 2.1 ou ultérieure, comme le code de CE réutilisé. Voir
  [LICENSE](LICENSE) et [NOTICE](NOTICE).

**Projet indépendant**, ni affilié à Keyfactor, ni approuvé ou pris en charge
par Keyfactor. EJBCA est une marque déposée de son titulaire, citée ici
seulement pour décrire la compatibilité. Le projet ne contient aucun code de
l'édition Enterprise.
