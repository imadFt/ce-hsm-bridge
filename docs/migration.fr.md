# Migrer une EJBCA CE avec HSM vers ce-hsm-bridge

*[English version](migration.md)*

**Vous avez déjà mis à jour et EJBCA ne démarre plus ?** Commencez par
[ce guide](blocked.fr.md).

Une installation CE officielle qui utilise un jeton PKCS#11 passe à CE 9.6.3
avec ce-hsm-bridge **en remplaçant seulement l'application**. Rien n'est fait
sur le HSM, et aucune ligne de la base n'est modifiée à la main.

**Testé** depuis la CE 9.3.7 officielle, sur MariaDB 11.4 et PostgreSQL 17,
avec un HSM logiciel : mêmes jetons, mêmes clés, mêmes certificats de CA,
chaque CA signe, et le retour arrière retrouve l'état d'origine.

**Pas testé :** un HSM matériel, et un départ depuis une autre version. La
9.3.7 est la dernière CE publique avec le jeton PKCS#11 ; il n'existe ni image
publique ni tag source pour les 9.6.0 et 9.6.1. La mise à niveau de la base est
celle de CE.

## Ce qui change et ce qui ne change pas

| | Avant | Après |
|---|---|---|
| Application | CE officielle, jusqu'à 9.6.1 | CE 9.6.3 avec les trois correctifs et les deux JAR de jetons |
| Clés | Dans le HSM | Les mêmes objets, au même endroit |
| Bibliothèque PKCS#11, slot, PIN | Les vôtres | Inchangés |
| Jeton dans la base | Type `PKCS11CryptoToken` | Inchangé : le jeton classique porte le même nom de classe |
| Base de données | Version de l'ancienne CE | Mise à niveau par CE au démarrage, comme pour toute montée de version |

La CE officielle, à partir de la 9.6.2, refuse de démarrer si la base contient
un jeton autre que Soft ou Null. Une tentative n'abîme ni les clés ni la base :
l'application ne démarre simplement pas.

## Avant de commencer

- La migration concerne les jetons de type `PKCS11CryptoToken`. Azure Key
  Vault, AWS KMS et les autres types absents de CE ne sont **pas** couverts :
  la CA démarre, mais ces jetons restent hors ligne.
- Répéter d'abord sur une copie : base restaurée ailleurs, HSM ou partition de
  test.
- Prévoir un arrêt : l'ancienne et la nouvelle version ne doivent jamais
  tourner en même temps sur la même base.
- Avoir le PIN de chaque jeton sans activation automatique.
- Le nouveau serveur a besoin de la même bibliothèque PKCS#11 **au même
  chemin**, de sa configuration, de l'accès réseau au HSM, et du fichier
  d'attributs PKCS#11 au même chemin si un jeton en utilise un. Ces chemins
  sont dans la base.
- Lire les notes de mise à niveau de CE pour les versions traversées.

## Procédure

Les deux scripts de [scripts/migrate](../scripts/migrate) ne lisent ni n'écrivent aucun PIN. `collect.sh` s'exécute là où tourne la ligne de commande de la CA (hôte ou conteneur). `compare.sh` s'exécute n'importe où avec `bash` et `openssl`.

### 1. Relever l'état de départ

Sur l'ancienne version, tous les jetons activés :

```bash
sh collect.sh /chemin/avant
```

Le script enregistre la liste des jetons, les clés de chacun (alias et identifiant de clé publique), la liste des CA et leurs certificats. Il doit annoncer `0 problems`. Hors conteneur officiel, indiquer la ligne de commande par `EJBCA_CLI=/chemin/vers/ejbca.sh`.

### 2. Arrêter et sauvegarder

1. Arrêter l'ancienne version (tous les nœuds).
2. Sauvegarder la base avec l'outil habituel de l'exploitant. Exemple MariaDB, le mot de passe venant d'un fichier et jamais de la ligne de commande :

```bash
MYSQL_PWD="$(cat /run/secrets/db_root_password)" mariadb-dump -u root --single-transaction --databases ejbca > ejbca-avant.sql
```

Cette sauvegarde est sensible : si un jeton est auto-activé, elle contient son PIN, masqué mais non chiffré.

Ne rien sauvegarder ni exporter côté HSM : les clés ne bougent pas.

### 3. Installer la nouvelle version

En conteneurs, suivre les étapes 1 et 2 du [guide d'installation](install.fr.md), avec ces différences. **Ne pas lancer son étape 3** : elle démarre une base neuve et vide.

- **La bibliothèque reste à son ancien chemin**, car ce chemin est enregistré en base. Dans `examples/install/Dockerfile`, copier les fichiers du fabricant là où ils étaient, et non dans `/opt/hsm`, puis donner ce chemin à `HSM_LIBRARY`.
- **La base est la vôtre.** Utiliser `compose.existing-db.yaml`, qui ne démarre que la CA, et régler `DB_JDBC_URL` et `DB_USER` dans `.env`. Exporter `DB_PASSWORD` depuis un fichier, comme dans le guide.
- **TLS et administrateurs.** Sur une base qui contient déjà des CA, l'image officielle ne crée ni CA ni administrateur. Elle ne se fabrique un certificat TLS qu'avec une CA nommée `ManagementCA` ; sinon, fournir le vôtre comme l'indique sa documentation.

**Vérifier qui administre la CA avant de commencer, sur l'ancienne version :**

```bash
ejbca.sh roles listadmins --role "Super Administrator Role"
```

Si aucun administrateur n'apparaît en dehors de l'utilisateur `ejbca` de la ligne de commande, et qu'il n'existe aucun autre rôle, l'image officielle ouvre l'interface d'administration à **tout le monde** au démarrage. Dans ce cas, ajouter d'abord un certificat d'administrateur à ce rôle.

Sans conteneur, voir [la fin du guide d'installation](install.fr.md#sans-conteneur).

### 4. Démarrer et activer

Démarrer, en conteneurs avec `docker compose -f compose.existing-db.yaml up -d --build`. CE met la base à niveau au premier démarrage ; le journal contient `Database content version: <ancienne>, current application version: 9.6.3 -> Starting upgrade.`

Activer les jetons qui ne sont pas auto-activés (le PIN est demandé à l'invite ; ne pas le passer en argument) :

```bash
ejbca.sh cryptotoken activate --token "NomDuJeton"
```

Dans notre image, utiliser `/opt/keyfactor/bin/ejbca-tty.sh` à la place d'`ejbca.sh`, qui ne sait pas y poser cette question.

Ouvrir ensuite l'interface avec un navigateur qui n'a **pas** de certificat d'administrateur : l'accès doit être refusé.

### 5. Vérifier

```bash
sh collect.sh /chemin/apres --new-crl
bash compare.sh /chemin/avant /chemin/apres
```

`--new-crl` fait signer une nouvelle CRL par chaque CA : c'est la preuve que la CA utilise sa clé dans le HSM. **Cela publie une CRL de plus pour chaque CA** ; l'omettre revient à ne pas tester la signature, et `compare.sh` le signalera.

`compare.sh` doit se terminer par `MIGRATION CHECK PASSED`. Il vérifie, pour chaque jeton : même identifiant, nom, type et propriétés, mêmes alias et mêmes identifiants de clé publique ; pour chaque CA : même certificat, et CRL d'après signée par la clé du certificat d'avant. Une ligne `note` sur la désignation des courbes (`prime256v1` devenu `P-256`) est sans conséquence : c'est le même identifiant de clé publique, seul le libellé affiché change.

### 6. Post-upgrade

CE sépare la mise à niveau en deux temps : la première partie est automatique au démarrage, la seconde (« post-upgrade ») est lancée par l'exploitant. Une fois les contrôles passés :

```bash
ejbca.sh upgrade
```

La commande doit répondre `Post Upgrade completed.` Puis refaire l'étape 5.

### Retour arrière

1. Arrêter la nouvelle version.
2. Restaurer la sauvegarde de l'étape 2.
3. Redémarrer l'ancienne version.

Les certificats et CRL émis entre-temps par la nouvelle version ne sont plus dans la base restaurée, mais ils ont été émis et restent valides cryptographiquement : noter leurs numéros de série avant de revenir en arrière. Le HSM n'est pas concerné par le retour arrière.

## Et le post-quantique ?

La migration garde le jeton classique. Pour le post-quantique, créer **en
plus** un jeton `Pkcs11V32CryptoToken`, avec de nouvelles CA dessus. Une CA
existante, en RSA ou en ECDSA, peut aussi passer au nouveau jeton, puis
revenir, avec `ejbca.sh ca changecatoken` ; c'est testé sur une installation
9.6.3, pas juste après une migration. Une clé créée par le nouveau jeton n'est
pas visible du jeton classique.

## Ce qui n'a pas été vérifié non plus

- Oracle et MS SQL, les grappes à plusieurs nœuds, une mise à niveau sans arrêt.
- La migration d'un jeton avec fichier d'attributs, ou désigné par numéro ou
  index de slot.
- Les installations hors conteneur.
- Après la migration : l'interface d'administration, l'OCSP, les services, les
  publieurs et les profils personnalisés.
- `compose.existing-db.yaml` sur une base 9.3.7 : il a été essayé sur une base
  9.6.3. La migration testée utilise `docker/compose.migration.yaml`.
- Les clés de chiffrement (`keyEncryptKey`), la récupération de clés et un
  volume réaliste.
