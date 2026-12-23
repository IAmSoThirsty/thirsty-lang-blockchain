# Thirsty-Lang Local Ledger

An educational, offline ledger using throwaway keys and simulated units.
Two independent local validators check signed blocks, transaction signatures
and Merkle roots. Thirsty-Lang 0.9.25 enforces local publish/replay authority
and transfer constraints. The maintained cryptography library supplies
Ed25519; Python's standard SHA-256 supplies integrity hashes.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install .
tl-chain --grant publish --grant verify demo
```

This demonstrates fixed-authority validation, not decentralized consensus
or a production wallet. No network, funds, mining, credential storage, or
arbitrary contracts are supported. See [the local fixture contract](contracts/ledger.md).
MIT.
