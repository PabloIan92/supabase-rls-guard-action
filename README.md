# Supabase RLS Guard Action

Block exposed Supabase tables, permissive `USING (true)` policies, unguarded `SECURITY DEFINER` RPCs, orphaned frontend `.rpc()` calls, and leaked `service_role` keys on every Pull Request in under 1 second. Built for **Supabase developers, SaaS founders, and backend DevOps teams** who want automated GitHub PR reviews and Code Scanning SARIF alerts with zero credentials and zero `pip install` overhead.

- **Free Open-Source GitHub Action (MIT License):** Copy-paste the 12-line workflow below.
- **Upgrade to Pro Kit (`$99` one-time):** [Get Supabase RLS Pro Kit on Gumroad](https://pablian.gumroad.com/l/dtczmd?utm_source=github-marketplace&utm_medium=readme&utm_campaign=supabase-rls-guard-action) (unlocks auto-generated SQL remediation patches, custom `.rlsguardignore.json` rules, and production multi-tenant RLS templates).
- **Use Inside Cursor / Claude / Windsurf (`$0.05/audit`):** [Run Apify Standby MCP Auditor](https://apify.com/pabloian92/mcp-supabase-rls-auditor?utm_source=github-marketplace&utm_medium=readme&utm_campaign=supabase-rls-guard-action).

## Quickstart (Copy-Paste in Under 60 Seconds)

Add `.github/workflows/supabase-rls-guard.yml` to your repository:

```yaml
name: Supabase RLS Guard

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  rls-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Audit Supabase Migrations & Client Code
        id: rls_guard
        uses: PabloIan92/supabase-rls-guard-action@v1
        with:
          path: '.'
          fail-on: 'critical'
          sarif-file: 'supabase-rls-guard.sarif'
          comment-pr: 'true'
          # Optional: unlock SQL autofix patches and custom ignore rules
          pro-license-key: ${{ secrets.RLS_GUARD_PRO_LICENSE }}

      - name: Upload SARIF to GitHub Security Tab
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.rls_guard.outputs.sarif-path }}
```

Or run the zero-dependency Python 3 scanner locally without installing any packages:

```bash
git clone https://github.com/PabloIan92/supabase-rls-guard-action.git
python3 supabase-rls-guard-action/src/audit.py ./your-project --format json --sarif-file rls.sarif --fail-on high
```

## 5 Static Security Rules Checked (12 Unit Tests Passing in 0.05s)

| Rule ID | Severity | What It Catches |
| :--- | :---: | :--- |
| `RLS-001` | **CRITICAL** | `CREATE TABLE public.<name>` without an `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` statement across migrations. |
| `RLS-002` | **HIGH** | `CREATE POLICY` using `USING (true)` or `WITH CHECK (true)` exposed to `anon`/`public` or missing `TO authenticated`. |
| `RPC-001` | **HIGH** | `SECURITY DEFINER` function missing `SET search_path` or an authorization check (`auth.uid()`, `auth.role()`, `request.jwt`). |
| `RPC-002` | **HIGH** | Frontend `.rpc('<name>')` call referencing a function missing or dropped in chronological `.sql` migrations. |
| `SEC-001` | **CRITICAL** | Leaked `SUPABASE_SERVICE_ROLE_KEY`, `VITE_*_SECRET`, `service_role` markers, or JWTs in `src/` or non-placeholder `.env.example` values. |

## Sample PR Comment Output

When `comment-pr: 'true'` is enabled, the action posts (and updates in place on new commits) a clean summary directly on the Pull Request:

```markdown
## Supabase RLS Guard Audit - FAIL (Score: 0/100)

| Metric | Value |
| :--- | :--- |
| Security Score | 0/100 |
| Critical Findings | 3 |
| High Findings | 3 |
| Total Findings | 6 |
| Files Scanned | 3 |
| Fail Gate (fail-on) | critical |
| Mode | Free (OSS) |

### Findings

| Rule | Severity | Location | Issue |
| :--- | :--- | :--- | :--- |
| RLS-001 | CRITICAL | migrations/001_vulnerable.sql:2 | Public table has RLS disabled |
| RLS-002 | HIGH | migrations/001_vulnerable.sql:16 | Policy grants unrestricted access |
| RPC-001 | HIGH | migrations/001_vulnerable.sql:22 | SECURITY DEFINER function lacks a search path or authorization guard |
| RPC-002 | HIGH | src/client.ts:7 | Frontend calls a missing RPC function |
| SEC-001 | CRITICAL | src/client.ts:3 | Potential secret exposed in client material |
```

## Sample SARIF 2.1.0 Output (GitHub Code Scanning)

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "Supabase RLS Guard",
          "semanticVersion": "1.0.0",
          "rules": [
            {
              "id": "RLS-001",
              "shortDescription": { "text": "Public table has RLS disabled" },
              "defaultConfiguration": { "level": "error" },
              "properties": { "security-severity": "9.1" }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "RLS-001",
          "level": "error",
          "message": {
            "text": "Public table has RLS disabled. Fix: ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;"
          },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "migrations/001_vulnerable.sql" },
                "region": { "startLine": 2 }
              }
            }
          ]
        }
      ]
    }
  ]
}
```

## Inputs & Outputs

### Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `path` | `.` | Directory containing `.sql` migrations, `src/` client files, and `.env.example`. |
| `fail-on` | `critical` | Fail gate severity: `critical`, `high`, or `none`. |
| `sarif-file` | `supabase-rls-guard.sarif` | Output path for the SARIF 2.1.0 Code Scanning report. |
| `comment-pr` | `true` | Post or update a single Markdown audit summary on Pull Requests. |
| `pro-license-key` | `""` | Optional Gumroad Pro license key (verified via Gumroad License API; skipped with zero network calls when empty). |

### Outputs

| Output | Example | Description |
| :--- | :--- | :--- |
| `score` | `100` | Deterministic security score (`0` to `100`). |
| `findings-count` | `0` | Total findings across all 5 rules. |
| `critical-count` | `0` | Count of `CRITICAL` findings (`RLS-001`, `SEC-001`). |
| `sarif-path` | `supabase-rls-guard.sarif` | Path to the generated SARIF 2.1.0 file. |

## Pricing: Free Open Source vs Pro Kit & MCP

| Tier | What Is Included | Pricing |
| :--- | :--- | :--- |
| **Free GitHub Action (OSS)** | All 5 static rules (`RLS-001/002`, `RPC-001/002`, `SEC-001`), SARIF 2.1.0 export, PR comments, CI exit codes | **`$0` Free** (MIT License) |
| **[Supabase RLS Pro Kit](https://pablian.gumroad.com/l/dtczmd?utm_source=github-marketplace&utm_medium=readme&utm_campaign=supabase-rls-guard-action)** | Unlocks `pro-license-key` in CI (auto-generated SQL remediation patches, `.rlsguardignore.json` & inline ignore comments for monorepos) + hardened multi-tenant RLS migration templates and audit playbooks | **`$99` one-time** (no subscription) |
| **[Apify Standby MCP Auditor](https://apify.com/pabloian92/mcp-supabase-rls-auditor?utm_source=github-marketplace&utm_medium=readme&utm_campaign=supabase-rls-guard-action)** | Pay-Per-Event MCP server for Claude Desktop, Cursor, and Windsurf | **`$0.05` per event** (`$0` on errors) |

One exposed `public` table or leaked `service_role` key in a production SaaS costs far more than `$99`. Teams use the Free Action to catch regressions on every commit and upgrade to the Pro Kit for turnkey SQL autofix patches and monorepo policy controls.

## Security, Zero-Credentials & Privacy

- **Zero-credentials & read-only:** Never asks for your Supabase URL, Postgres password, or `service_role` key. It never opens a database connection or mutates repository files.
- **Local-first & stateless:** Runs 100% inside your GitHub Actions runner using only the Python 3 standard library. No SQL schemas or source code leave your runner, and no data is stored externally.
- **Automatic secret redaction:** Any detected JWT or key assignment is automatically replaced with `<redacted>` before writing Markdown, JSON, or SARIF output.
- **Open-source MIT license:** Inspect every line in [`src/audit.py`](src/audit.py) before enabling it on private repositories.

## FAQ & Limitations

### Does this action send my SQL migrations or code to an external server?
No. In Free mode, the scanner makes zero outbound network requests (except posting the PR summary to the GitHub API when `comment-pr: 'true'`). When `pro-license-key` is supplied, only the license key is verified against `https://api.gumroad.com/v2/licenses/verify`; your code and SQL never leave your runner.

### Why does `RPC-002` flag an RPC function that exists in my Supabase Dashboard?
Because the scan is 100% static and read-only, `RPC-002` tracks functions declared in your repository's `.sql` migration files in filename order. Functions created manually in the Supabase Studio UI should be dumped into migrations (or ignored via `.rlsguardignore.json` in Pro mode).

### Does this action require `pip install` or Node.js setup?
No. `src/audit.py` uses only the Python 3 standard library pre-installed on GitHub-hosted `ubuntu-latest` runners, keeping execution time under 1 second.

### What if a PR comes from a forked repository without write permissions?
If `GITHUB_TOKEN` lacks `pull-requests: write` permission on a fork PR, the action prints a non-fatal notice, skips the PR comment cleanly, and still writes the GitHub Step Summary, SARIF file, and exit code.
