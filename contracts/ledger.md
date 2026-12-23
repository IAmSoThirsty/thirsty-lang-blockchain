# Local fixture ledger contract

The demo starts with a manifest containing a single fixture leader, an
Ed25519 public key per account, initial balances, and an upper limit for
each transfer. It creates fresh throwaway private keys in memory. These
keys are discarded at exit and no private key is included in the bundle.
The manifest is the local trust root, not a certificate or remote identity.
Only supply a manifest received from a source you already trust.

A transfer signs a canonical typed message containing the manifest hash,
sender, recipient, amount and next nonce. A block is signed by the leader
and binds its height, previous block hash, manifest hash and Merkle root to
the full list of transactions. Validators independently check all links,
signatures and transaction data, then run the same Thirsty-Lang rule on each
transfer. Transactions are applied to a prospective copy of local state; an
invalid transaction rejects the whole block without changing live state.
The fixed contract refuses self transfers, replay, balance underflow, and
amounts beyond the manifest cap.

`demo` requires publish and verify grants and emits a public bundle and
state. `replay` takes the bundle object (manifest and blocks) on stdin,
requires verify authority and emits the independently derived state.
Bounds: 16 blocks, eight transactions per block, 16 public accounts,
128 KiB input. Manifests are local, bundles are public fixtures, and the
state is only in memory. Successful runs exit 0; malformed input and
refusals exit 2. This is not distributed fault-tolerant consensus, custody
software, real-money code, or a network protocol.
