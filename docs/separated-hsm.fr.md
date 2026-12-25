# Le HSM logiciel dans une zone séparée

*[English version](separated-hsm.md)*

Un labo où le HSM vit dans son propre conteneur. La CA n'a pas accès aux
fichiers des clés et parle au HSM par un canal, comme à un HSM réseau.

```bash
scripts/separated.sh up
```

```text
 Zone HSM (sans réseau)                   Zone CA
 +----------------------------+           +-------------------------------+
 | SoftHSM2 + fichiers de clés|           | EJBCA CE + ce-hsm-bridge      |
 | p11-kit server             |<- socket->| p11-kit-proxy.so              |
 | n'expose que certains      |   Unix    | PIN utilisateur : fichier     |
 | jetons                     |           | monté                         |
 +----------------------------+           +-------------------------------+
```

| Conteneur | Rôle | Réseau |
|---|---|---|
| `hsm-init` | Crée une fois les jetons `root-ca`, `issuing-ca` et `ocsp`. Seul à lire le PIN SO. | Aucun |
| `hsm` | Sert les jetons listés dans `HSM_SERVED_TOKENS`. Ne contient aucun PIN. | Aucun |
| `ejbca` | La CA. Ne contient aucun fichier de jeton. | 18080 et 18443, sur 127.0.0.1 seulement |

L'administration est à l'adresse <https://127.0.0.1:18443/ejbca/adminweb/>.
Toute personne qui s'y connecte est administrateur : c'est un labo. Les PIN
sont aléatoires, dans `.work/separated/secrets`, ignoré par git.

## Bonnes pratiques pour une vraie installation

- Un jeton par rôle, chacun avec son PIN. Dans le labo, les trois jetons ont
  le même.
- N'exposer le jeton de la CA racine que pendant une cérémonie.
- Le PIN SO ne quitte jamais la zone HSM.
- Sauvegarder le dossier des jetons chiffré, depuis la zone HSM seulement.

## Limites

- **Pas de post-quantique à travers p11-kit.** Jusqu'à la version 0.26.6, il ne
  relaie ni ML-DSA, ni SLH-DSA, ni Ed25519, ni SHA-3 : refus avec
  `MECHANISM_INVALID`. Pour le post-quantique, utiliser `scripts/demo.sh`, où
  la CA charge elle-même la bibliothèque.
- **La même version de p11-kit des deux côtés.** Avec 0.25.3 d'un côté et
  0.26.4 de l'autre, la génération de clés échoue (`CKR_DEVICE_MEMORY`).
- **Après un redémarrage de la zone HSM**, redémarrer la zone CA, puis
  réactiver les jetons.
- Un canal entre deux machines, par SSH, n'a pas été testé.

```bash
scripts/separated.sh down
```

arrête le labo et efface ses données.
