# Capability matrix

| Capability | Status | Evidence |
|---|---|---|
| ML-KEM in pinned tree | UNSUPPORTED | inventory hits 0 |
| X25519 in pinned tree | UNSUPPORTED | no hits in include/src scan |
| FIPS 203 sizes 512/768/1024 (candidate) | SUPPORTED | harness sizes_match_fips203 YES x3 |
| Implicit rejection, tampered ct | SUPPORTED | 1200/1200 per set |
| Malformed dk explicit error | SUPPORTED | status_success=0 50/50 |
| Malformed ek detection by library | UNSUPPORTED | silent encaps success |
| Hybrid combiner agreement | SUPPORTED | drill pass=17 |
| Downgrade rejection (policy model) | SUPPORTED | drill suite checks |
| Key confirmation tamper detection | SUPPORTED | drill confirmation checks |
| Live node handshake | UNTESTABLE | no node binary run |
| Constant-time guarantee | UNTESTABLE | timing measurement only |
| Cross-machine timing | UNTESTED | single machine |
| FIPS 203 KAT conformance | UNTESTABLE | no KAT vectors run |
