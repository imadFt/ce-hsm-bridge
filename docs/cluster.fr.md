# Plusieurs nœuds

*[English version](cluster.md)*

Un cluster EJBCA, ce sont plusieurs nœuds sur la même base de données. Cette
page dit ce dont ce-hsm-bridge a besoin dans ce cas, et ce qui a été testé.

## Ce qu'il faut sur chaque nœud

- L'image avec ce-hsm-bridge, dans la même version partout. Un nœud avec
  l'édition officielle CE 9.6.2 ou plus récente refuse de démarrer sur cette
  base. Les autres nœuds continuent de signer.
- La bibliothèque PKCS#11 du HSM, au même chemin : ce chemin fait partie des
  réglages du jeton, qui sont dans la base.
- Les mêmes clés : un HSM que tous les nœuds joignent, ou des HSM que leur
  fabricant synchronise. L'emplacement doit avoir partout le même nom, ou le
  même numéro.

## Activation

Chaque nœud se connecte au HSM pour lui-même. Sans PIN enregistré, activez le
jeton sur chaque nœud. Le désactiver sur un nœud n'arrête pas les autres. Avec
un PIN enregistré (activation automatique), chaque nœud s'active tout seul ; le
PIN s'enregistre une seule fois, sur n'importe quel nœud.

## Clés

Une clé créée sur un nœud, par exemple au renouvellement d'une CA avec une
nouvelle clé, est utilisée par les autres nœuds sans rien faire. Avec le jeton
classique, il faut une version plus récente que la 0.1.3. Jusqu'à la 0.1.3,
désactivez puis activez le jeton sur les autres nœuds après chaque nouvelle clé.

## Redémarrage du HSM

C'est comme avec un seul nœud, sur chaque nœud : voir les
[limites](limits.fr.md). Si le jeton classique ne revient pas, redémarrez les
nœuds l'un après l'autre.

## Mise à jour

Pour changer de version de ce-hsm-bridge sans changer de version de CE,
remplacez les nœuds l'un après l'autre. Pour une migration depuis CE 9.6.1 ou
plus ancien, arrêtez d'abord tous les nœuds, comme le dit le
[guide de migration](migration.fr.md).

## Ce qui a été testé

L'étape `cluster` de la [suite de tests](testing.md) : deux nœuds, MariaDB et
Bouncy HSM, avec les deux jetons. Les deux nœuds signent et émettent en même
temps, un nœud est arrêté brutalement, le HSM redémarre, les nœuds sont
remplacés l'un après l'autre pendant que l'autre signe.

Pas testé : une base répliquée comme Galera, deux HSM synchronisés, un
répartiteur de charge, plus de deux nœuds, et une mise à niveau de CE sans
arrêt.
