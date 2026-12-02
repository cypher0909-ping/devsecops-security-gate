# Sample Security Reports

Pre-generated scanner output, so the team (and the policy engine) has real data
to work against before the full pipeline is wired up.

## Files

| File | What it is |
|------|------------|
| `semgrep.native.json` | Raw Semgrep output (real run) |
| `gitleaks.native.json` | Raw Gitleaks output (real run) |
| `checkov.native.json` | Raw Checkov output (real run) |
| `trivy.native.json` | Trivy output in Trivy's real schema (offline sample — see note) |
| `*.normalized.json` | Each scanner after `normalize.py` — the common schema |
| `consolidated.vulnerable.json` | All four merged for the **vulnerable** fixtures → the gate should BLOCK |
| `consolidated.clean.json` | All four merged for the **clean** fixtures → the gate should PASS |

The policy engine consumes a file shaped exactly like
`consolidated.vulnerable.json` / `consolidated.clean.json` (in the live pipeline
it is written to `reports/consolidated.json`).

## Regenerating

```bash
scanners/run_all.sh tests/vulnerable      # -> reports/consolidated.json (BLOCK)
scanners/run_all.sh tests/clean           # -> reports/consolidated.json (PASS)
```

## Note on `trivy.native.json`

The Trivy sample was produced offline in Trivy's exact JSON schema (using real
published CVEs for the pinned versions in `tests/vulnerable/deps/requirements.txt`)
because the build environment blocked Trivy's binary and vulnerability database.
The live GitHub Actions run produces real Trivy output; the normalizer parses
both identically.
