# Several nodes

*[Version française](cluster.fr.md)*

A cluster of EJBCA is several nodes on the same database. This page says what
ce-hsm-bridge needs there, and what was tested.

## What each node needs

- The image with ce-hsm-bridge, in the same version on all nodes. A node with
  the official CE 9.6.2 or later refuses to start on that database. The other
  nodes keep signing.
- The PKCS#11 library of the HSM, at the same path: the path is in the
  settings of the crypto token, which are in the database.
- The same keys: one HSM that all nodes reach, or HSMs that their maker keeps
  in sync. The slot must have the same label, or number, everywhere.

## Activation

Each node logs in to the HSM for itself. Without a stored PIN, activate the
crypto token on each node. Deactivating it on one node does not stop the
others. With a stored PIN (auto-activation), each node activates itself; the
PIN is stored once, on any node.

## Keys

A key made on one node, for example when a CA is renewed with a new key, is
used by the other nodes without any action. With the classic token, this needs
a version later than 0.1.3. Up to 0.1.3, deactivate and activate the crypto
token on the other nodes after each new key.

## Restart of the HSM

It is the same as with one node, on each node: see the [limits](limits.md).
When the classic token does not come back, restart the nodes one after the
other.

## Upgrade

To go from one version of ce-hsm-bridge to another for the same version of CE,
replace the nodes one after the other. For a migration from CE 9.6.1 or
earlier, stop all the nodes first, as the [migration guide](migration.md) says.

## What was tested

The stage `cluster` of the [test suite](testing.md): two nodes, MariaDB and
Bouncy HSM, with both crypto tokens. Both nodes sign and issue at the same
time, a node is killed, the HSM restarts, the nodes are replaced one after the
other while the other one signs.

Not tested: a replicated database such as Galera, two HSMs kept in sync, a load
balancer, more than two nodes, and an upgrade of CE without downtime.
