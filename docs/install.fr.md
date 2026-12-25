# Installer EJBCA CE avec ce-hsm-bridge et votre HSM

*[English version](install.md)*

Ce guide part de zéro et arrive à une CA qui signe avec une clé de votre HSM,
en conteneurs : EJBCA CE 9.6.3, une base MariaDB et la bibliothèque PKCS#11
de votre HSM. Il utilise les fichiers de
[examples/install](../examples/install).

- Vous avez déjà une CA avec un HSM : lisez d'abord le
  [guide de migration](migration.fr.md), qui dit quoi reprendre ici. **Ne
  lancez pas l'étape 3 de vous-même** : elle démarre une base neuve et vide.
- Vous utilisez EJBCA sans conteneur : voir [Sans conteneur](#sans-conteneur).

**Ce qui a été testé.** La suite de tests suit ce guide avec ces mêmes
fichiers (`scripts/suite.sh --stage install`), mais avec un HSM logiciel dans
le rôle de la bibliothèque du fabricant. Aucun HSM matériel n'a été testé.
Essayez d'abord sur une partition de test, jamais directement sur celle d'une
CA en production.

## Ce qu'il faut

- Docker avec Compose 2.24 ou plus récent, `curl`, `openssl` ; `git` pour
  compiler vous-même.
- Le **client PKCS#11 de votre HSM pour Linux** : la bibliothèque (`.so`), sa
  configuration, et les certificats ou clés qui lui servent à joindre le HSM.
  - Elle doit être faite pour l'architecture du serveur (x86-64 ou arm64).
  - L'image est une AlmaLinux 9 : prenez la version du fabricant pour RHEL 9.
- Une partition, aussi appelée slot ou jeton, déjà initialisée avec les outils
  du fabricant, avec son nom et son PIN utilisateur.
- Pour le post-quantique : un HSM et une bibliothèque qui offrent ML-DSA ou
  SLH-DSA par les mécanismes de PKCS#11 3.2, et non par des mécanismes
  propriétaires.

## 1. Construire l'image

Les deux façons donnent la même image : celle, officielle, d'EJBCA CE 9.6.3,
avec les deux jetons et les quelques classes modifiées par les correctifs.
Elle ne contient aucune bibliothèque de HSM.

### Avec le téléchargement, sans compiler

```bash
curl -fLO https://github.com/imadFt/ce-hsm-bridge/releases/download/v0.1.1/ce-hsm-bridge-0.1.1-ce9.6.3.tar.gz
```

```bash
curl -fLO https://github.com/imadFt/ce-hsm-bridge/releases/download/v0.1.1/ce-hsm-bridge-0.1.1-ce9.6.3.tar.gz.sha256
```

Vérifiez le fichier ; la réponse doit être `OK` (ou `Réussi`) :

```bash
sha256sum -c ce-hsm-bridge-0.1.1-ce9.6.3.tar.gz.sha256
```

Ouvrez-le, puis construisez l'image :

```bash
tar -xzf ce-hsm-bridge-0.1.1-ce9.6.3.tar.gz && cd ce-hsm-bridge-0.1.1-ce9.6.3
```

```bash
docker build -f docker/Dockerfile.release -t ce-hsm-bridge:9.6.3 .
```

Docker télécharge l'image officielle et y ajoute les classes déjà compilées.
Passez à [l'étape 2](#2-ajouter-les-fichiers-de-votre-hsm).

### Depuis le code source

```bash
git clone https://github.com/imadFt/ce-hsm-bridge.git
```

```bash
cd ce-hsm-bridge
```

```bash
docker build -f docker/Dockerfile --target bridge -t ce-hsm-bridge:9.6.3 .
```

`--target bridge` est important : les autres cibles contiennent des HSM
logiciels et servent aux tests.

Pour comparer un téléchargement au code source, lancez `scripts/release.sh`
dans un clone placé sur l'étiquette de la version : il redonne la même archive,
avec la même empreinte SHA-256.

## 2. Ajouter les fichiers de votre HSM

```bash
cd examples/install
```

Placez les fichiers du fabricant dans `hsm/`. Ils arrivent dans `/opt/hsm`
dans l'image. Par exemple, `hsm/lib/libvendor.so` devient
`/opt/hsm/lib/libvendor.so`.

Créez `.env` avec les réglages, sans aucun secret :

```properties
HSM_LIBRARY=/opt/hsm/lib/libvendor.so
HSM_NAME=Mon HSM
EJBCA_HOSTNAME=ca.example.org
```

| Réglage | Sens |
|---|---|
| `HSM_LIBRARY` | Chemin de la bibliothèque **dans l'image** |
| `HSM_NAME` | Nom affiché dans l'interface d'administration |
| `EJBCA_HOSTNAME` | Nom par lequel les administrateurs joignent la CA ; il va dans le certificat TLS |
| `EJBCA_BIND` | Adresse sur laquelle les ports sont ouverts ; `127.0.0.1` par défaut, donc cette machine seulement. Pour un accès depuis d'autres machines, mettez l'adresse du serveur, et faites pointer `EJBCA_HOSTNAME` vers elle |

Si la bibliothèque a besoin de variables d'environnement, comme le chemin de
son fichier de configuration, écrivez-les dans `hsm.env`, une ligne
`NOM=valeur` par variable. Les chemins sont ceux de l'image, sous `/opt/hsm`.
**N'y mettez jamais le PIN.**

`hsm/`, `hsm.env`, `.env` et `secrets/` sont ignorés par git. Ne publiez pas
l'image que vous construisez : elle contient les fichiers du fabricant.

## 3. Démarrer

Créez le mot de passe de la base :

```bash
install -d -m 700 secrets && openssl rand -hex 24 > secrets/db_password
```

Le dossier est fermé aux autres utilisateurs ; le fichier lui-même doit
rester lisible par l'utilisateur du conteneur de base de données. L'image
officielle de CE ne lit ce mot de passe que dans l'environnement :
exportez-le dans votre terminal.

```bash
export DB_PASSWORD="$(cat secrets/db_password)"
```

```bash
docker compose up -d --build
```

La construction s'arrête avec un message si la bibliothèque n'est pas à
l'endroit indiqué par `HSM_LIBRARY`, si elle est faite pour une autre
architecture, ou s'il lui manque une bibliothèque système. Dans ce dernier
cas, installez-la dans `examples/install/Dockerfile`.

Le premier démarrage prend quelques minutes. Ensuite :

```bash
docker compose logs ejbca | grep -A 6 "SuperAdmin client certificate"
```

affiche une adresse et un code à usage unique, pour obtenir le certificat du
premier administrateur. Ouvrez cette adresse avec votre port (8443 par défaut)
et téléchargez le certificat, un fichier `.p12` ; le même code sert à l'ouvrir.
Importez-le dans votre navigateur, puis ouvrez
`https://<EJBCA_HOSTNAME>:8443/ejbca/adminweb/`.

Ce premier démarrage crée aussi `ManagementCA`, une petite CA interne avec une
clé logicielle. Elle n'émet que les certificats TLS et d'administration.

## 4. Connecter le HSM

Dans l'interface : **CA Functions → Crypto Tokens**, puis créez un
nouveau jeton.

| Champ | Valeur |
|---|---|
| Type | `PKCS#11 v3.2` pour une nouvelle CA, `PKCS#11` pour le jeton classique |
| Library | le nom choisi dans `HSM_NAME` |
| Reference Type | `Slot/Token Label` |
| Reference | votre partition, à choisir dans la liste |
| Authentication Code | le PIN utilisateur, deux fois |
| Auto-activation | voir [Au quotidien](#au-quotidien) |

Ou en ligne de commande ; le PIN est demandé à l'invite :

```bash
docker compose exec ejbca /opt/keyfactor/bin/ejbca-tty.sh cryptotoken create \
    --token MonJeton --type Pkcs11V32CryptoToken \
    --lib /opt/hsm/lib/libvendor.so --slotlabeltype SLOT_LABEL --slotlabel ma-partition \
    --pin null --autoactivate false
```

Utilisez `ejbca-tty.sh` : le `ejbca.sh` de l'image officielle ne sait pas
poser de question. N'écrivez jamais le PIN dans la commande.

**Quel type choisir ?** Le [README](../README.fr.md#quel-jeton-choisir) les compare.
Deux jetons sur la même partition partagent leur connexion : donnez à chacun
la sienne.

## 5. Vérifier avant de créer une vraie CA

Générez une clé et testez-la :

```bash
docker compose exec ejbca /opt/keyfactor/bin/ejbca.sh cryptotoken generatekey --token MonJeton --alias testKey --keyspec secp256r1
```

```bash
docker compose exec ejbca /opt/keyfactor/bin/ejbca.sh cryptotoken testkey --token MonJeton --alias testKey
```

Attendu : `Key pair tested successfully`. Regardez ensuite la clé avec l'outil
du fabricant : elle doit y être, sensible et non extractible. Supprimez-la
avec `cryptotoken removekey`.

Pour le post-quantique, faites de même avec `--keyspec ML-DSA-65`. Un HSM qui
ne le prend pas en charge répond `MECHANISM_INVALID`, et aucune clé n'est
créée.

Vous pouvez alors créer la CA comme d'habitude, sous **Certification
Authorities**, sur ce jeton. Merci aussi de
[signaler le résultat](hsm-compatibility.md) pour votre modèle de HSM, bon ou
mauvais.

## Au quotidien

- **PIN.** Sans activation automatique, quelqu'un donne le PIN après chaque
  redémarrage (`cryptotoken activate` avec `ejbca-tty.sh`, ou l'interface).
  Avec, EJBCA garde le PIN dans sa base, masqué mais non chiffré par défaut :
  protégez la base et ses sauvegardes en conséquence.
- **Après une coupure du HSM**, un jeton peut rester hors ligne. Réactivez-le ;
  si cela ne suffit pas, redémarrez le conteneur `ejbca`.
- **Sauvegarde.** Sauvegardez la base, le volume `ejbca-data`, et le HSM selon
  la procédure du fabricant. Une base sans les clés du HSM ne restaure pas
  une CA.
- **Mettre l'image à jour.** Construisez la nouvelle image `bridge`, puis
  `docker compose up -d --build`. La base et le HSM ne sont pas touchés.
  Sauvegardez d'abord la base si la version de CE change.
- **`docker compose down` garde les données ; `down --volumes` efface la
  base.**

## Quand cela ne marche pas

| Symptôme | Où regarder |
|---|---|
| La construction s'arrête sur `no file ...` | `HSM_LIBRARY` est un chemin dans l'image, qui commence par `/opt/hsm` |
| La construction s'arrête sur `not found` | Il manque une bibliothèque système : ajoutez-la dans `examples/install/Dockerfile` |
| La bibliothèque n'est pas dans la liste de l'interface | `docker compose exec ejbca tail -2 /opt/keyfactor/ejbca/conf/web.properties` |
| Aucune partition dans la liste | La bibliothèque ne joint pas le HSM : sa configuration, `hsm.env`, le réseau, les droits sur les fichiers (la CA tourne avec l'utilisateur 10001) |
| `MECHANISM_INVALID` | Le HSM ou sa politique refuse le mécanisme. Pour RSA et ECDSA, essayez `hashing = hsm` ([token.fr.md](token.fr.md)) |
| `Authorization Denied` | Utilisez `https` et choisissez le certificat d'administrateur |

La plupart des fabricants savent journaliser les appels PKCS#11 de leur
bibliothèque : c'est le diagnostic le plus rapide. Un tel journal peut
contenir des données sensibles ; relisez-le avant de le partager.

## Sans conteneur

Pour une CE déployée à la main sur WildFly, construisez un `ejbca.ear` depuis
les sources de CE, avec les correctifs et les deux JAR des jetons. Il faut un
JDK 17. Dans un dossier qui contient déjà le clone de `ce-hsm-bridge` :

```bash
git clone --depth 1 --branch r9.6.3 https://github.com/Keyfactor/ejbca-ce.git
```

```bash
git -C ejbca-ce apply "$PWD"/ce-hsm-bridge/ce-patches/r9.6.3/*.patch
```

```bash
(cd ce-hsm-bridge && ./gradlew -PceHome="$PWD/../ejbca-ce" :pkcs11-token:jar :p11v32-token:jar)
```

```bash
mkdir -p bridge-jars && cp ce-hsm-bridge/*/build/libs/*.jar bridge-jars/
```

```bash
(cd ejbca-ce && ./gradlew -Pedition=ce -PextraEarLibDir="$PWD/../bridge-jars" ear)
```

Le résultat est `ejbca-ce/build/libs/ejbca.ear`. Déployez-le à la place de
l'officiel, en suivant la documentation d'installation d'EJBCA CE pour le
reste : WildFly, la source de données `java:/EjbcaDS`, TLS.

À savoir :

- **Ce qui a été testé :** cet EAR, déployé dans le WildFly 39 du conteneur
  officiel avec MariaDB ; il démarre, et les deux types de jeton génèrent une
  clé. Aucun WildFly installé à la main sur un serveur n'a été testé.
- Cette construction vise MariaDB ou MySQL par défaut. Pour une autre base,
  réglez-la comme pour toute construction de CE.
- La ligne de commande de CE est corrigée elle aussi. Tant que vous n'en avez
  pas déployé une corrigée, créez les jetons `PKCS#11 v3.2` dans l'interface.
- Pour voir votre bibliothèque dans l'interface, ajoutez-la à
  `web.properties` : voir [plus bas](#une-bibliothèque-absente-de-linterface).

## Une bibliothèque absente de l'interface

L'interface ne propose que les bibliothèques d'une liste, et seulement si le
fichier existe sur le serveur. Pour un autre chemin, ajoutez deux lignes à
`conf/web.properties`, avec un numéro libre entre 0 et 255, puis redémarrez :

```properties
cryptotoken.p11.lib.84.name=Mon HSM
cryptotoken.p11.lib.84.file=/chemin/vers/bibliotheque.so
```

`ejbca.sh cryptotoken create --lib` accepte tout chemin sans cette étape.
