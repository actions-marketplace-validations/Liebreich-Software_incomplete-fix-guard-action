# Incomplete-Fix Guard Action

Deterministic, zero-runtime-dependency GitHub Action that reviews pull request diffs for a recurring enterprise failure mode: a real security fix lands in one place, but the same trust-boundary invariant is missing in sibling routes, serializers, checks, tests, or accounting branches.

The analyzer is pure Python 3 standard library. It runs locally in the workflow runner, never sends source code to an external service, writes GitHub Step Summary Markdown, can update one sticky PR comment, and emits SARIF 2.1.0 for GitHub Code Scanning.

## Quickstart

```yaml
- uses: actions/checkout@v4
  with: { fetch-depth: 0 }
- uses: Liebreich-Software/incomplete-fix-guard-action@v1.0.0
```

For SARIF upload and a sticky PR comment:

```yaml
name: incomplete-fix-guard
on:
  pull_request:

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - id: guard
        uses: Liebreich-Software/incomplete-fix-guard-action@v1.0.0
        with:
          fail-on: high
          min-score: "80"
          comment-pr: "true"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: incomplete-fix-guard.sarif
```

`fetch-depth: 0` is recommended so the action can resolve the pull request base and inspect sibling source files in the checked-out tree.

## What it detects

| Rule | Severity | Signal |
|---|---:|---|
| `SIBLING_GUARD_GAP` | high | A guard, sanitizer, auth check, ownership check, replay control, reentrancy control, transaction boundary, exclusion, redirect/origin validation, or rounding control is added in one handler while a sibling entrypoint in the same module lacks that coverage. |
| `GUARD_REMOVAL` | high | A removed `assert`, `require`, `ensure`, `Authorize`, `Validate`, `check_*`, `onlyOwner`, `nonReentrant`, or signer check has no equivalent replacement in the diff. |
| `AUTH_FILTER_BYPASS` | high | Auth headers, redirect URIs, origins, scopes, roles, claims, hosts, or paths are accepted with raw equality, prefix, suffix, or substring matching without nearby canonicalization or boundary validation. |
| `ROUNDING_ASYMMETRY` | high | Fee, collateral, share, debt, reward, balance, mint, withdrawal, or liquidation math uses truncating division without explicit ceiling/rounding direction or a conservation invariant. |
| `EXCLUSION_LEAK_RISK` | medium | A new `exclude`, `redact`, `mask`, `omit`, `filter`, or `projection` control is adjacent to a serializer, query, response, log, or cache-key path that does not visibly reuse it. |
| `SECURITY_FIX_NO_REGRESSION_TEST` | medium | A PR explicitly marked as security/auth/bypass/CVE-related changes production code but adds or updates no test file. |

Supported source-file extensions: Python, JavaScript/TypeScript, C#/.NET, Go, Rust, and Solidity.

## Example output

```text
INCOMPLETE_FIX_GUARD_FAIL risk_score=60 findings=2 files=2
[HIGH] SIBLING_GUARD_GAP api/users.py:1 — Sibling entrypoint 'user_list' lacks the newly added access guard coverage visible elsewhere in this module. Evidence: user_list
[HIGH] GUARD_REMOVAL programs/vault.rs:2 — A defensive check was deleted and no equivalent replacement is visible in the changed lines. Evidence: -require(is_signer);
```

The Markdown report contains the same findings in a review table plus a defensive remediation checklist. SARIF results include stable partial fingerprints and exact `file:line` locations.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `base-ref` | PR base SHA / push before-SHA / `HEAD^` fallback | Base git ref or SHA. |
| `head-ref` | PR head SHA / push after-SHA / `HEAD` fallback | Head git ref or SHA. |
| `fail-on` | `high` | Severity threshold: `never`, `any`, `low`, `medium`, `high`, or `critical`. |
| `comment-pr` | `false` | Create/update one sticky PR comment. Requires `pull-requests: write`. |
| `min-score` | `80` | Minimum passing guard score. Guard score is `100 - risk-score`. |
| `sarif-path` | `incomplete-fix-guard.sarif` | SARIF output path; empty disables file generation. |
| `github-token` | `${{ github.token }}` | Token used only for the optional PR comment API call. |

## Outputs

| Output | Meaning |
|---|---|
| `risk-score` | Weighted incomplete-fix risk, 0-100. Higher means more risk. |
| `findings-count` | Number of deduplicated findings. |
| `status` | `pass` or `fail` after applying `fail-on` and `min-score`. |
| `sarif-path` | Generated SARIF path. |

## Interpreting the score

Each finding contributes a severity weight (`medium=15`, `high=30`, `critical=45`, `low=5`), capped at 100. The gate fails when either:

1. at least one finding reaches the `fail-on` severity threshold, or
2. `100 - risk-score` is below `min-score`.

Set `fail-on: never` and `min-score: "0"` for report-only mode.

## Scope and honest limitations

This is a deterministic heuristic regression alarm, not a proof of exploitability and not a substitute for review, threat modeling, or tests. It intentionally favors actionable, inspectable findings over broad claims. Sibling scanning currently focuses on direct sibling source files in the same directory/module; large framework-specific route registries can require human confirmation.

The rule families are distilled from incomplete-fix patterns validated at 95%+ triage acceptance in real enterprise vulnerability reviews in Liebreich Software's audit pipeline. The public implementation is deterministic and self-contained; it does not use AI inference, network analysis, or hidden telemetry.

## Commercial operations path & Liebreich ecosystem

The open-source action is fully usable offline. Teams that need managed continuous private-repository audits, proof-backed compliance artifacts, IDE/Jira controls, or EU E-Rechnung / NIS2 / BFSG gates can use the Liebreich Software ecosystem:

- **Interactive Ed25519 proof verifier:** <https://liebreichsoftware.com/verify/>
- **Zero-Egress Atlassian Forge Apps (19 Live in Marketplace):** <https://liebreichsoftware.com/apps/> (Jira & Confluence — EU DORA, NIS2, ISO 27001, EU AI Act, DLP)
- **JetBrains IDE Plugins (4 Live in Marketplace):** <https://liebreichsoftware.com/apps/#jetbrains-marketplace> (XRechnung/ZUGFeRD 01.01.2027, BFSG/WCAG, NIS2/DORA)
- **Germany E-Rechnung `01.01.2027` Validator & 48h Fixpaket (€390 final, § 19 UStG):** <https://liebreichsoftware.com/tools/de/xrechnung-zugferd-pruefen/>
- **Zero-Auth Remote MCP Server & CLI (`npm`):** [`liebreich-mcp-compliance`](https://github.com/Liebreich-Software/liebreich-mcp-compliance) · **Python SDK (`PyPI`):** [`liebreich`](https://github.com/Liebreich-Software/liebreich-python)
- **NIS2 evidence pack (€199) & REST API Pro (€49/mo):** <https://liebreichsoftware.com/pricing/?plan=nis2-199> · <https://liebreichsoftware.com/pricing/?plan=api-pro-49>

## Development

```bash
python -m pip install pytest
python -m pytest -v -W error
python -m py_compile guard.py test_guard.py
```

The test suite includes red negative controls for every rule and green controls for equivalent replacements, canonicalization, ceiling rounding, safe serializers, test coverage, guarded siblings, and clean diffs.

## License

MIT © [Liebreich Software](https://liebreichsoftware.com)
