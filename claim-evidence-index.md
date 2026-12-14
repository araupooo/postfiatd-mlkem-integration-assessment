# Claim-evidence index

| ID | Claim | Label | Evidence |
|---|---|---|---|
| C-01 | No ML-KEM/Kyber/liboqs code in pinned tree | SOURCE | mlkem/liboqs hits 0, outputs/inventory.log |
| C-02 | KeyType classical only; PublicKey 33 B | SOURCE | KeyType.h:28-31; PublicKey.h:65 |
| C-03 | FIPS 203 sizes match, all sets | HARNESS | sizes_match_fips203 YES x3, harness.log |
| C-04 | Tampered ct implicit rejection 1200/1200/set | HARNESS | tampered_ciphertext lines, harness.log |
| C-05 | Wrong key diverged 100/100/set | HARNESS | wrong_key lines, harness.log |
| C-06 | Malformed dk ek/H(ek)/all-zero explicit error | HARNESS | malformed_dk_* status_success=0 |
| C-07 | Malformed ek silent encaps success | HARNESS | malformed_ek_* lines |
| C-08 | Length gate 15/15 per set | HARNESS | length_gate lines |
| C-09 | Hybrid agreement + confirmation tamper detection | HARNESS | DRILL_SUMMARY pass=17, drill.log |
| C-10 | Downgrade offers rejected by suite policy | HARNESS | downgrade_* PASS, drill.log |
| C-11 | Hybrid timing medians (single machine) | HARNESS | TIMING lines, drill.log |
| C-12 | Recommendation hybrid X25519+ML-KEM-768 | ANALYSIS | assessment.md |
| C-13 | Live node handshake behavior | UNTESTABLE | no node run |
| C-14 | Constant-time / side-channel resistance | UNTESTABLE | timing ratio measurement only |
| C-15 | Other commits / postfiatl1v2 surfaces | UNSUPPORTED | only pinned tree assessed |
| C-16 | Cross-machine timing | UNTESTED | single machine |
