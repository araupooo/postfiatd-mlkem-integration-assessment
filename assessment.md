# ML-KEM integration assessment

Pinned upstream postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`
contains no ML-KEM, Kyber, liboqs, or X25519 code
(`outputs/inventory.log`: mlkem/liboqs term hits 0; `KeyType` is
secp256k1/ed25519 only, `include/xrpl/protocol/KeyType.h:28-31`;
`PublicKey` fixed 33 bytes, `include/xrpl/protocol/PublicKey.h:65`).
Everything below is a candidate-library measurement (liboqs 0.16.0)
plus a combiner drill, not in-tree behavior.

## Parameter sets (fresh, two full runs, ALL_CHECKS: OK)

| Set | ek B | dk B | ct B | ss B | decaps median | tampered/valid ratio |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 800 | 1632 | 768 | 32 | 12.0 us | 1.000 |
| ML-KEM-768 | 1184 | 2400 | 1088 | 32 | 19.3 us | 1.000 |
| ML-KEM-1024 | 1568 | 3168 | 1568 | 32 | 25.1 us | 1.000 |

Sizes match FIPS 203 in all sets. Valid baseline 200/200 agree per
set; tampered ciphertext 1200/1200 implicit rejection per set,
deterministic on repeat; wrong key 100/100 diverged.

## Malformed inputs

- dk ek-region / H(ek)-region bitflip and all-zero dk: explicit
  error (`status_success=0`, 50/50 per set) — not implicit rejection.
- dk_pke bitflip: implicit rejection (50/50 success, diverged).
- dk z-region bitflip: invisible on valid ct (diverged=0).
- ek bitflip: encaps usually succeeds (98-99/100, run-dependent) and
  the peer decapsulates to a different secret — silent mismatch.
- all-zero ek: encaps succeeds 50/50, decaps diverged 50/50.
- Caller-side exact-length gate rejects 15/15 truncated/oversized/
  cross-set cases before any library call.

## Hybrid X25519 + ML-KEM-768 drill (DRILL_SUMMARY pass=17 fail=0)

Combiner model: HKDF-SHA256, IKM = x25519_ss || mlkem_ss,
salt = SHA256(transcript), info = "hybrid-x25519-mlkem768-v1";
transcript binds suite id, both X25519 public keys, ML-KEM ek and ct;
HMAC key confirmation over the transcript. Results
(`outputs/drill.log`):

- Agreement and confirmation pass; tampered ML-KEM ct and tampered
  X25519 pk are rejected by confirmation mismatch (ML-KEM decaps
  itself returns success — implicit rejection never errors).
- Wrong ML-KEM dk yields a different combined key.
- Downgrade offers (classical-only, PQ-only, older version) are
  rejected by suite policy before derivation; exact suite accepted.
- Transcript binding: same secrets under a different suite string
  derive a different key.
- All-zero X25519 peer pk rejected by contributory check.
- Truncated ct/ek rejected by length gate; replayed transcript is
  detectable by transcript-hash session id; fresh encaps randomized.
- Timing (2000 samples, single machine): ML-KEM-768 encaps median
  16.0 us, X25519 derive 62.1 us, hybrid initiator total 91.3 us.
  The classical component dominates; ML-KEM adds ~18% over X25519
  alone in this drill. Measurement only, not a side-channel claim.

## Recommendation (ANALYSIS)

Integrate as hybrid X25519 + ML-KEM-768 with transcript-bound HKDF
and mandatory key confirmation; never deploy ML-KEM alone where a
classical fallback path could be negotiated down, and never rely on
decaps error returns to detect tampering — confirmation is the
detection mechanism. Enforce exact-length gates and ek validation at
the caller; treat malformed-dk explicit errors as a distinct failure
class in logging. ML-KEM-768 is the balanced default; 1024 costs
~30% more decaps time and 44% larger ct for the higher category.
