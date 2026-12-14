# Interface inventory (pinned postfiatd 0085a1ff)

Source: `outputs/inventory.log`, re-extracted fresh from the pinned
checkout; CI re-extracts and byte-diffs it.

| Surface | Evidence | Anchor |
|---|---|---|
| ML-KEM / Kyber code | term hits 0 | `outputs/inventory.log` |
| liboqs dependency | term hits 0 | `outputs/inventory.log` |
| Lattice code | 2 hits, both vendored secp256k1 prose/author name | `external/secp256k1/src/scalar_impl.h:102` |
| Key types | secp256k1=0, ed25519=1 only | `include/xrpl/protocol/KeyType.h:28-31` |
| Public key size | fixed 33 bytes | `include/xrpl/protocol/PublicKey.h:65` |
| Crypto subdirectories | secp256k1 + ed25519-donna | `CMakeLists.txt:98-100` |
| Candidate ML-KEM-512/768/1024 | liboqs 0.16.0, FIPS 203 sizes | `outputs/harness.log` |
| Candidate hybrid combiner | X25519+ML-KEM-768 drill | `scripts/hybrid_kex.c`, `outputs/drill.log` |
