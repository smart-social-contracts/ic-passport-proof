# UltraHonk test vectors (bb v5.0.0, Keccak transcript)

Copied unchanged from [zkVerify/ultrahonk_verifier](https://github.com/zkVerify/ultrahonk_verifier) at
`689f627c39403e09e9de08a0778cbfbda71fc412` (the revision the verifier canister is pinned to), licensed MIT or
Apache-2.0. They are zkVerify's own test circuits, not ours: they show that the canister verifies real proofs, and what
that costs. Proofs of our circuits will come from `circuits/fixtures/`.

| Folder | Source path | Flavour | log n | Proof bytes |
|---|---|---|---:|---:|
| `zk_log12` | `tests/data/zk` | ZK | 12 | 7,232 |
| `plain_log12` | `tests/data/plain` | plain | 12 | 6,368 |
| `zk_log20` | `tests/data/recursive/valid/zk` | ZK | 20 | 10,304 |

Each folder holds `vk` (1,888 bytes), `proof` and `pubs` (32-byte big-endian public inputs).
`zk_log12` and `plain_log12` share one key.
