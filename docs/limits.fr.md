# Limites

*[English version](limits.md)*

## Pas testé

- Aucun HSM matériel ni aucune vraie carte à puce. Les tests utilisent des
  HSM logiciels (SoftHSM2, Kryoptic, Bouncy HSM, l'image de test de NetHSM) et
  une carte simulée.
- Les performances.
- Un [cluster](cluster.fr.md) avec une base répliquée ou des HSM synchronisés.
  Deux nœuds sur une base et un HSM ont été testés.
- Les clés de chiffrement avec le jeton classique.
- NetHSM ailleurs que sur x86-64 : son image de test n'existe que pour cette
  architecture.
- La création des clés et des CA dans l'interface : les tests la font en ligne
  de commande. Ils lisent les pages et y créent des jetons.

## Jeton PKCS#11 3.2

- Il signe seulement : pas de déchiffrement, donc pas de récupération de clés
  ni de clé de chiffrement de clés.
- Il demande un Linux ou un macOS 64 bits.
- Le jeton classique ne voit pas les clés qu'il crée. L'inverse fonctionne :
  une CA peut passer du jeton classique au nouveau, et revenir
  (`ca changecatoken`).
- Si le HSM refuse la seconde clé d'une paire composite, EJBCA laisse la
  première dans le HSM (alias terminé par `-COMPQ`). Supprimez-la avec
  `cryptotoken removekey`.

## Les deux jetons

- Deux jetons sur le même emplacement partagent la connexion : désactiver l'un
  met l'autre hors ligne jusqu'à la saisie du PIN.
- Sur un même emplacement, le fichier d'attributs d'un second jeton classique
  est ignoré.
- Après un redémarrage du HSM, le jeton PKCS#11 3.2 signe de nouveau tout seul
  si son PIN est enregistré (activation automatique). Sinon, quelqu'un le
  ressaisit. Testé avec Bouncy HSM et NetHSM (une fois
  [déverrouillé](hsm-compatibility.md#nethsm)). À travers p11-kit, il ne revient
  pas : redémarrez la CA.
- Le jeton classique peut ne pas revenir après un redémarrage du HSM : il
  revient avec NetHSM, pas avec Bouncy HSM. S'il ne revient pas, redémarrez la
  CA.
- Après la perte puis le retour du stockage de SoftHSM2, il a fallu redémarrer
  la CA pour qu'elle signe de nouveau.
- Le jeton classique ne crée pas de clés Ed25519.
- Kryoptic 1.5.5 refuse les courbes brainpool.
- Avec NetHSM, utilisez le jeton PKCS#11 3.2, et pas la version 0.1.0. Voir
  [Compatibilité des HSM](hsm-compatibility.md#nethsm).

## EJBCA

- Seule CE 9.6.3 est prise en charge. Les correctifs doivent être adaptés pour
  chaque autre version.
- CE 9.6.3 ne sait pas renouveler la clé d'une CA SLH-DSA, quel que soit le
  jeton.
- Les images des démonstrations et des tests contiennent un HSM logiciel. Pour
  une installation, construisez la cible `bridge`, qui n'en a pas.
