# ML-KEM key-encapsulation integration assessment for postfiatd

Commit-pinned assessment of ML-KEM (FIPS 203) integration readiness:
parameter sets, implicit rejection, malformed inputs, a hybrid
X25519 + ML-KEM-768 key-exchange combiner drill with transcript-bound
HKDF and key confirmation, and timing measurements. Candidate-library
results are measured fresh; in-tree support is inventoried separately
and is absent at the pinned commit.

- Pinned upstream: postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`
- Candidate library: liboqs 0.16.0 (commit
  `5a1a854b0dc9f2141bdc771c555ee60c37950183`, asserted in CI)
- Classical component: X25519 + HKDF-SHA256 via OpenSSL
- Primary digest = SHA-256 of the `SHA256SUMS` file itself (full
  64-char hex), recorded in `manifest.json`, printed by
  `scripts/verify_digests.py`

## Published links

- Repository: https://github.com/araupooo/postfiatd-mlkem-integration-assessment
- Assessment: https://raw.githubusercontent.com/araupooo/postfiatd-mlkem-integration-assessment/main/assessment.md
- Claim-evidence index: https://raw.githubusercontent.com/araupooo/postfiatd-mlkem-integration-assessment/main/claim-evidence-index.md
- Fresh-clone transcript: https://raw.githubusercontent.com/araupooo/postfiatd-mlkem-integration-assessment/main/fresh-clone-transcript.md
- SHA-256 manifest: https://raw.githubusercontent.com/araupooo/postfiatd-mlkem-integration-assessment/main/SHA256SUMS
- Harness output: https://raw.githubusercontent.com/araupooo/postfiatd-mlkem-integration-assessment/main/outputs/harness.log
- Hybrid drill output: https://raw.githubusercontent.com/araupooo/postfiatd-mlkem-integration-assessment/main/outputs/drill.log
- Clean-runner CI: https://github.com/araupooo/postfiatd-mlkem-integration-assessment/actions

## Reproduce

```sh
python3 scripts/verify_digests.py
python3 scripts/inventory.py <postfiatd-checkout-at-pinned-commit>
python3 scripts/run_harness.py 100
python3 scripts/run_drill.py
```

`run_harness.py` / `run_drill.py` need a liboqs build (`$LIBOQS_DIR`,
else `scripts/vendor/liboqs/build`, else `~/_oqs`); without one they
print `UNMEASURED` and exit 2. Timing lines and the malformed-ek
bitflip count vary between runs; verdict counts are deterministic.

## Layout

- `assessment.md` — integration assessment and recommendation
- `interface-inventory.md` — file:line inventory of the pinned tree
- `capability-matrix.md` — supported / unsupported / untested
- `findings.md` — severity-ranked findings mapped to claims
- `claim-evidence-index.md` — every claim labeled and anchored
- `scripts/` — inventory, ML-KEM harness, hybrid drill, digest check
- `outputs/` — unedited run outputs
- `fresh-clone-transcript.md`, `SHA256SUMS`, `manifest.json`
