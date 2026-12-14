# Findings (severity-ranked)

## F-01 (HIGH) — No ML-KEM or X25519 exists in the pinned tree
mlkem/liboqs term hits 0; `KeyType` secp256k1/ed25519 only
(KeyType.h:28-31); PublicKey fixed 33 B cannot hold an 1184 B ek.
Integration is greenfield: key type, storage, wire format, dependency.
Claims C-01, C-02.

## F-02 (MEDIUM) — Tampering is invisible without key confirmation
Tampered ct decapsulates with success (implicit rejection); only the
transcript-bound confirmation tag detects it in the drill. A hybrid
design without confirmation silently derives mismatched keys.
Claims C-04, C-09.

## F-03 (MEDIUM) — Malformed dk breaks pure implicit rejection
ek/H(ek)-region flips and all-zero dk return explicit errors
(50/50), while dk_pke flips stay implicit. Callers must handle both
failure classes. Claim C-06.

## F-04 (MEDIUM) — Malformed ek fails silently
Bitflipped/all-zero ek encapsulates successfully; peer derives a
different secret. ek validation is the caller's problem. Claim C-07.

## F-05 (LOW) — Downgrade surface must be policy-closed
Classical-only/PQ-only/older-version offers are only rejected
because the drill enforces exact-suite policy; nothing in-tree
enforces it today. Claim C-10.

## F-06 (LOW) — Hybrid cost dominated by X25519 in this drill
Initiator total median 91.3 us vs ML-KEM encaps 16.0 us; PQ
component is not the bottleneck at ML-KEM-768. Claim C-11.
