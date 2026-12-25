# Le jeton PKCS#11 3.2

*[English version](token.md)*

`Pkcs11V32CryptoToken` signe avec des clés qui restent dans le HSM, y compris
post-quantiques. Cette page décrit son comportement. Pour l'installer, voir le
[guide d'installation](install.fr.md).

## Algorithmes

| Famille | Ce qui est pris en charge |
|---|---|
| ML-DSA | ML-DSA-44, -65, -87 |
| SLH-DSA | Les 12 jeux de paramètres de FIPS 205 |
| Composites | 14 combinaisons de ML-DSA avec ECDSA, RSA-PSS ou Ed25519 |
| RSA | 2048 à 8192 bits. PKCS#1 v1.5 avec SHA-2 ou SHA-3, PSS avec SHA-2 |
| ECDSA | Courbes nommées, comme P-256, P-384, P-521 et brainpool, avec SHA-2 ou SHA-3 |
| EdDSA | Ed25519 |

Un algorithme que le HSM n'a pas est refusé, en général avec
`MECHANISM_INVALID`. Ed448 et les clés RSA de moins de 2048 bits sont refusés.

**Le format composite est encore un projet de norme de l'IETF.** Les
certificats suivent la version du Bouncy Castle livré avec CE ; ils peuvent
être incompatibles avec la norme finale.

## Clés

- Elles sont générées dans le HSM, non extractibles, et ne peuvent que signer.
  Il n'y a pas de déchiffrement, donc ni récupération de clés, ni clé de
  chiffrement de clés.
- Une clé composite, ce sont deux clés dans le HSM : ML-DSA (alias terminé par
  `-COMPQ`) et classique (`-COMPC`).
- Le jeton utilise aussi les clés que le jeton classique a créées sur le même
  slot. L'inverse n'est pas vrai : le jeton classique ne voit pas les siennes.

## PIN et connexion

- C'est le HSM qui vérifie le PIN. Pour un jeton sans activation automatique,
  il est redemandé après chaque redémarrage de la CA.
- Deux jetons sur le même slot partagent la connexion : désactiver l'un met
  l'autre hors ligne.
- Après une panne du HSM, il peut falloir redémarrer la CA pour qu'elle signe
  de nouveau.

## Hachage par la CA ou par le HSM

Pour RSA et ECDSA, la CA hache le message par défaut et le HSM signe
l'empreinte. Certaines politiques de HSM n'autorisent que les mécanismes qui
font les deux. L'option se met dans un fichier de propriétés, donné par
`--attr` à la création du jeton :

```properties
hashing = hsm
```

| Valeur | Qui hache | Mécanismes demandés au HSM |
|---|---|---|
| `ca` (défaut) | La CA | `CKM_RSA_PKCS`, `CKM_RSA_PKCS_PSS`, `CKM_ECDSA` |
| `hsm` | Le HSM | `CKM_SHA256_RSA_PKCS`, `CKM_SHA384_RSA_PKCS_PSS`, `CKM_ECDSA_SHA512`, etc. |

- Les signatures sont du même type dans les deux cas. ML-DSA, SLH-DSA et
  Ed25519 ne sont pas concernés : le HSM reçoit toujours le message entier.
- **Il n'y a pas de repli silencieux.** Si le HSM n'a pas le mécanisme, la
  signature échoue et le message le nomme.
- Une option ou une valeur inconnue est refusée à la création du jeton. Si CE
  demande alors s'il faut continuer, répondre non : le jeton serait
  inutilisable.
- Le fichier est lu à chaque démarrage de la CA. Le laisser en place, sur un
  volume persistant dans un conteneur, et redémarrer la CA après un changement.
- Les signatures composites avec `hashing = hsm` n'ont pas été testées.
