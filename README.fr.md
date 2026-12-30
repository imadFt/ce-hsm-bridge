# ce-hsm-bridge

Utiliser un HSM avec EJBCA® Community Edition, avec les signatures
post-quantiques de PKCS#11 3.2.

[![CI](https://github.com/imadFt/ce-hsm-bridge/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/imadFt/ce-hsm-bridge/actions/workflows/ci.yml)
[![Version](https://img.shields.io/github/v/release/imadFt/ce-hsm-bridge?include_prereleases&label=version)](https://github.com/imadFt/ce-hsm-bridge/releases)
[![Licence](https://img.shields.io/badge/licence-LGPL--2.1--or--later-blue)](LICENSE)
![EJBCA CE 9.6.3](https://img.shields.io/badge/EJBCA%20CE-9.6.3-informational)

[Essayer](#essayer) · [Installation](docs/install.fr.md) ·
[Migration](docs/migration.fr.md) · [Versions publiées](https://github.com/imadFt/ce-hsm-bridge/releases) ·
[English](README.md)

> [!WARNING]
> Ce projet est expérimental. Chaque version est testée sur quatre HSM logiciels
> et simulateurs (SoftHSM2, Kryoptic, Bouncy HSM et l'image de test de NetHSM)
> et sur une carte à puce simulée : [ce qui est testé](#tests-et-limites).
>
> Il n'a pas encore été testé sur un HSM matériel, et n'a pas eu d'audit de
> sécurité indépendant. Validez-le avec votre propre HSM avant de l'utiliser
> pour une CA de production.

Si votre CA ne démarre plus après une mise à jour, voir
[EJBCA ne démarre plus](docs/blocked.fr.md).

## Le problème

Une autorité de certification (CA) signe des certificats avec une clé privée.
Pour la protéger, on la place dans un HSM, un équipement qui signe à la
demande sans laisser sortir la clé.

Depuis la version 9.6.2, l'édition Community officielle n'accepte plus les
HSM. Elle refuse même de démarrer si sa base contient un jeton HSM. Une
installation existante doit alors rester sur une ancienne version, déplacer
ses clés ou changer d'édition.

Avec ce-hsm-bridge, elle peut passer à CE 9.6.3 avec le même HSM et les mêmes
clés.

## Essayer

Prérequis : Docker avec Compose, Git, Python 3, curl et OpenSSL, sous Linux ou
macOS (arm64 ou x86-64). Pour vérifier ML-DSA, il faut OpenSSL 3.5 ou plus
récent. Avec une version plus ancienne, la démonstration saute ce contrôle et
le signale.

```bash
git clone https://github.com/imadFt/ce-hsm-bridge.git
cd ce-hsm-bridge
./scripts/demo.sh
```

La démonstration crée une CA racine, une CA subordonnée et un certificat, une
fois en ECDSA et une fois en ML-DSA-65, avec les clés dans un HSM logiciel.
OpenSSL vérifie ensuite les certificats et les CRL :

```text
Ecdsa    root: ecdsa-with-SHA256, subordinate: ecdsa-with-SHA256, end entity: ecdsa-with-SHA256 -- chain and CRLs verified by OpenSSL
MlDsa    root: ML-DSA-65, subordinate: ML-DSA-65, end entity: ML-DSA-65 -- chain and CRLs verified by OpenSSL
private keys in the HSM: 5, generated on board and never extractable: 5
```

Les clés, vues dans l'interface d'EJBCA, à l'adresse
<https://127.0.0.1:18443/ejbca/adminweb/> :

![Cinq paires de clés de la démonstration dans l'interface d'EJBCA : trois ECDSA P-256 et deux ML-DSA-65](docs/images/admin-keys.png)

Le premier lancement construit les images, ce qui prend 4 à 5 minutes sur une
machine de GitHub. Ensuite, la démonstration dure environ 2 minutes sur un
Apple M4 Max. Le conteneur de la CA utilise environ 1 Go de mémoire.

Le navigateur signale un certificat de test. Toute personne qui ouvre ces
pages est administrateur, c'est pourquoi elles ne sont joignables que depuis
votre machine.

Pour arrêter la démonstration et effacer ses données :

```bash
./scripts/demo.sh down
```

Une [autre démonstration](docs/separated-hsm.fr.md) place le HSM logiciel dans
un conteneur séparé, sans réseau. Elle n'accepte que les algorithmes
classiques.

## Comment ça marche

Le projet ajoute à EJBCA deux « jetons cryptographiques ». Un jeton indique
à EJBCA quelle bibliothèque charger et quel emplacement du HSM ouvrir. Il ne
contient pas les clés.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture.fr-dark.svg">
  <img alt="EJBCA CE envoie ses demandes de signature à l'un des deux jetons de ce-hsm-bridge. Le jeton les transmet à la bibliothèque PKCS#11 du fabricant. Le HSM signe et les clés privées n'en sortent jamais." src="docs/images/architecture.fr-light.svg" width="100%">
</picture>

Quand la CA signe :

1. EJBCA prépare le certificat et demande une signature au jeton.
2. Le jeton transmet la demande à la bibliothèque PKCS#11.
3. Le HSM signe avec la clé privée.
4. La signature revient à EJBCA, qui termine le certificat.

Les signatures sont calculées par le HSM. Le projet n'ajoute aucun code
cryptographique.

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

| HSM | Jeton classique | Jeton PKCS#11 3.2 | Post-quantique |
|---|---|---|---|
| SoftHSM2 | Oui | Oui | Avec une version de développement |
| Kryoptic 1.5.5 | Oui | Oui | Oui |
| Bouncy HSM 2.4.0 | Oui, avec un réglage | Oui | Oui |
| NetHSM 5.1, image de test | Une seule clé par emplacement | Oui | Non |
| Carte à puce simulée | Oui | Oui | Non |
| Tout HSM matériel | Pas testé | Pas testé | Pas testé |

Seule EJBCA CE 9.6.3 est prise en charge. Les réglages nécessaires à certains
HSM sont dans [Compatibilité des HSM](docs/hsm-compatibility.md) (en anglais).
Si vous en essayez un autre, [signalez le résultat](https://github.com/imadFt/ce-hsm-bridge/issues/new?template=hsm-report.yml),
même si c'est un échec.

## Installer ou migrer

| Votre situation | Guide |
|---|---|
| Nouvelle installation, ou votre propre HSM | [Installation](docs/install.fr.md) |
| CE 9.6.1 ou plus ancienne, avec un HSM | [Migration](docs/migration.fr.md) |
| EJBCA ne démarre plus après une mise à jour | [EJBCA ne démarre plus](docs/blocked.fr.md) |

La migration a été testée depuis CE 9.3.7, sur MariaDB et PostgreSQL, avec
retour arrière. Aucune image n'est publiée. Vous construisez la vôtre avec la
bibliothèque PKCS#11 de votre fabricant.

## Exploiter au quotidien

- Après un redémarrage de la CA, un jeton à activation manuelle est hors
  ligne jusqu'à la saisie du PIN. L'activation automatique évite cette étape,
  mais EJBCA garde alors le PIN dans sa base, masqué et non chiffré.
- Après un redémarrage du HSM, le jeton PKCS#11 3.2 se reconnecte seul si son
  PIN est enregistré. Le jeton classique peut demander un redémarrage de la CA
  ([détails](docs/limits.fr.md)). Dans la démonstration séparée, il faut la redémarrer après le HSM, puis réactiver
  les jetons.
- Deux jetons sur le même emplacement partagent la même session. Désactiver
  l'un met donc l'autre hors ligne.

## Tests et limites

La suite de tests fait passer chaque algorithme par les clés, la CA racine et
subordonnée, l'émission, la révocation, les CRL, OCSP et le
renouvellement. Elle couvre aussi la migration, la charge et les pannes du HSM.

| Environnement | Ce qui est testé | Cas |
|---|---|---|
| SoftHSM2 | Vie d'une CA avec les deux jetons, OCSP, redémarrage, pages web, REST | 41 |
| Kryoptic | Les mêmes cas | 41 |
| Bouncy HSM | Les mêmes cas, par le réseau, et un redémarrage du HSM | 43 |
| NetHSM, image de test | Les mêmes cas en algorithmes classiques, et un redémarrage du HSM, x86-64 seulement | 28 |
| Carte à puce simulée | Les deux jetons, redémarrage, carte pleine | 3 |
| CE 9.3.7 vers 9.6.3 | Migration, retour arrière, déblocage d'une CA | 25 |
| Pannes du HSM et charge | HSM perdu ou absent, mauvais PIN, émissions en parallèle | 8 |
| HSM dans une zone séparée | Isolation, vie d'une CA à travers le canal | 25 |
| Guide d'installation | L'image et les fichiers du guide | 7 |
| Deux nœuds | Une base et un HSM, un nœud ou le HSM redémarré, nœuds remplacés un par un | 13 |

Ce sont les cas du niveau rapide, lancé avant chaque version sur x86-64 et
arm64. Le niveau complet a plus d'algorithmes et teste aussi la migration sur
PostgreSQL. Les rapports sont dans l'[onglet Actions](https://github.com/imadFt/ce-hsm-bridge/actions/workflows/suite.yml).
Pour lancer la suite vous-même, voir [docs/testing.md](docs/testing.md) (en
anglais).

Aucun HSM matériel n'a été testé. Le jeton PKCS#11 3.2 ne fait que signer : il
ne permet pas la récupération de clés. Les clés de chiffrement n'ont pas été
testées avec le jeton classique, ni les performances. Un
[cluster](docs/cluster.fr.md) n'a été testé qu'avec deux nœuds. Les autres
limites sont dans
[docs/limits.fr.md](docs/limits.fr.md).

## Quand une nouvelle version d'EJBCA sort

Seule CE 9.6.3 est prise en charge aujourd'hui. Le projet remplace quelques
classes d'EJBCA, et chaque version demande donc sa propre construction
et ses propres tests.

- Une tâche hebdomadaire guette les nouvelles versions et ouvre un ticket qui
  dit si les correctifs s'appliquent encore.
- Une version est prise en charge quand les correctifs sont adaptés et que la
  suite complète passe. D'ici là, restez sur la version prise en charge.
- C'est un travail bénévole, sans délai promis, y compris pour une mise à jour
  de sécurité d'EJBCA. Si votre production en dépend, prévoyez de pouvoir
  adapter vous-même les [correctifs](ce-patches/r9.6.3).
- Si vous arrêtez d'utiliser ce-hsm-bridge, les clés sont toujours dans le HSM,
  en objets PKCS#11 standard.

## Suite prévue

- Tester avec un HSM matériel.
- Réunir des résultats sur les HSM d'autres fabricants.
- Suivre les prochaines versions d'EJBCA CE.

Il n'y a pas de dates. Les deux premiers points dépendent de l'accès au
matériel : si vous avez un HSM, un
[rapport](https://github.com/imadFt/ce-hsm-bridge/issues/new?template=hsm-report.yml)
nous aide.

## Petit lexique

| Mot | Sens |
|---|---|
| CA | Autorité de certification : elle signe les certificats |
| CRL | Liste signée des certificats révoqués |
| OCSP | Protocole pour demander si un certificat est révoqué |
| Jeton cryptographique | Dans EJBCA, la connexion vers un emplacement de clés |
| Slot | Un emplacement du HSM, avec son nom et son PIN |
| PQC | Cryptographie conçue pour résister à un ordinateur quantique |
| ML-DSA, SLH-DSA | Signatures post-quantiques du NIST (FIPS 204 et 205) |
| Composite | Une signature ML-DSA et une signature classique, réunies |

## Pour aller plus loin

| Document | Contenu |
|---|---|
| [Installation](docs/install.fr.md) | De l'image au premier test de clé |
| [Migration](docs/migration.fr.md) | Faire passer une CA existante |
| [EJBCA ne démarre plus](docs/blocked.fr.md) | Débloquer une CA après une mise à jour |
| [Le jeton PKCS#11 3.2](docs/token.fr.md) | Algorithmes, clés, PIN, hachage |
| [Compatibilité des HSM](docs/hsm-compatibility.md) | Les HSM testés et leurs réglages (en anglais) |
| [Zone HSM séparée](docs/separated-hsm.fr.md) | Le HSM logiciel dans son propre conteneur |
| [Plusieurs nœuds](docs/cluster.fr.md) | Ce qu'il faut pour un cluster, et ce qui a été testé |
| [Limites](docs/limits.fr.md) | Ce qui ne marche pas ou n'a pas été testé |
| [La suite de tests](docs/testing.md) | Ce qui est testé, et comment (en anglais) |

## Contribuer, sécurité et licence

- [CONTRIBUTING.md](CONTRIBUTING.md) : règles de contribution. Aucun code de
  l'édition Enterprise n'est accepté.
- [SECURITY.md](SECURITY.md) : signaler une vulnérabilité.
- Licence LGPL 2.1 ou ultérieure, comme le code de CE réutilisé. Voir
  [LICENSE](LICENSE) et [NOTICE](NOTICE).

Projet indépendant, ni affilié à Keyfactor, ni approuvé ou pris en charge
par Keyfactor. EJBCA est une marque déposée de son titulaire, citée ici
seulement pour décrire la compatibilité. Le projet ne contient aucun code de
l'édition Enterprise.
