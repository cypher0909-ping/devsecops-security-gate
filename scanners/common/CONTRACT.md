# Scanner → Policy Engine Contract

This is the interface between the **Security Scanning** workstream (Najiyah) and
the **Security Policy & AI** workstream (Yihui). Agree on this before Week 3 —
once it's fixed, both sides can build independently.

## The one rule

Every scanner is normalized into a single JSON file,
`reports/consolidated.json`, that follows
[`findings.schema.json`](./findings.schema.json). **The policy engine reads only
this file.** It never parses Semgrep, Gitleaks, Trivy, or Checkov native output.

## What the policy engine can rely on

1. `schema_version` is `"1.0"`. If it changes, the shape changed.
2. `summary.by_severity` gives counts for `critical / high / medium / low / info`.
   A simple gate can be written against just this block:

   ```python
   report = json.load(open("reports/consolidated.json"))
   counts = report["summary"]["by_severity"]
   if counts["critical"] > 0 or counts["high"] > 0:
       decision = "BLOCK"
   else:
       decision = "PASS"
   ```

3. `findings[]` is the full list, already sorted most-severe-first. Each finding
   has a normalized `severity`, a `category` (`sast | secret | vulnerability |
   iac`), a stable `id`, and a `location`. This is enough to build a
   severity-based or category-based policy, and to produce an explainable
   decision ("blocked because finding `<id>` — `<rule_id>` — in `<file>` is
   `critical`").
4. Finding IDs are unique within a report. The normalizer collapses identical
   duplicate records and records their count in `metadata.duplicate_count`;
   conflicting evidence with the same ID is an error, not silently discarded.
5. The report validator checks finding-ID uniqueness and verifies total,
   per-severity, and per-scanner counts against `findings[]`.

## Normalized severity mapping (how each tool is mapped)

| Scanner  | Native severity          | Normalized         |
|----------|--------------------------|--------------------|
| Semgrep  | ERROR / WARNING / INFO   | high / medium / low |
| Gitleaks | (none)                   | **critical** (any committed secret) |
| Trivy    | CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN | same, lowercased; UNKNOWN → info |
| Checkov  | (null in community ed.)  | **medium** default; mapped if a severity is present |

The policy engine owns the final block/warn thresholds. The scanner side only
guarantees a consistent, normalized `severity` to threshold against. If the team
wants specific Checkov checks (e.g. public S3) to be treated as `high`, that is a
one-line elevation the policy engine applies by `rule_id` — the scanner output
stays truthful about what the tool reported.

## Validation

`validate_report.py reports/consolidated.json` checks the file against the
schema. Run it in CI right after normalization so a malformed report fails the
build instead of silently feeding the gate bad data.

## Change process

If either side needs a new field, add it to `findings.schema.json`, bump
`schema_version`, and tell the other owner. Treat the schema file as the source
of truth.
