# Lab 7: CI security gates and regression testing

## Part A: the pipeline

![All four jobs green](../evidence/07-ci-green.png)

My first Semgrep run failed with 118 findings. When I grouped them by file and rule, 111 were `plaintext-http-link` hits in my own ZAP HTML reports, so I added `evidence/` to `.semgrepignore`. The other 7 were real. My workflow used mutable tags like `@v4`, which the action's owner can move to different code at any time. I pinned every action to a full commit SHA and checked one myself with `git ls-remote`. So on its first run, my own gate found a supply-chain weakness in the pipeline itself.

## Why these workflow lines matter

1. **`permissions: contents: read`** – Limits the GITHUB_TOKEN to read-only access, so a compromised action cannot push malicious commits, modify workflows or tamper with releases.

2. **`--error`** – Makes Semgrep return a non-zero exit code when findings exist; without it, the job could pass despite 118 security findings.

3. **`fetch-depth: 0`** – Gives Gitleaks the full Git history to detect secrets that were committed and later deleted, which a shallow clone would miss.

## Part B: break it on purpose

| Broken fix | My prediction | pytest | Semgrep | gitleaks | Blocked? |
|---|---|---|---|---|---|
| SQLi | pytest and Semgrep both fail, because Semgrep caught the f-string query in Lab 6 | fail | pass | pass | no |
| XSS | Only pytest fails. Semgrep missed my HTML string building in Lab 6 | fail | pass | pass | no |
| IDOR | Only pytest fails. No scanner understands ownership | fail | pass | pass | no |
| SSRF | Only pytest fails. My `# nosemgrep` comment will hide the `urlopen` finding even with the allowlist gone | fail | pass | pass | no |
| Fake secret | Only gitleaks fails. My tests don't look for secrets | pass | pass | fail | no |

**Where my predictions were off:**
- **SQLi gate gap:** CI Semgrep passed on `break/sqli` because `p/python` and `p/owasp-top-ten` (156 rules) do not include the formatted-SQL rules that `auto` ran in Lab 6. When I tighten the gate after all five breaks, I will add the two pinned rules (`r/python.lang.security.audit.formatted-sql-query.formatted-sql-query` and `r/python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query`) instead of `p/default`, because they keep CI repeatable and avoid pulling in 290 unchosen rules that would turn `main` red on `urlopen`.
- **SSRF reason:** The outcome matched, but for a different reason than I predicted. `main` did not actually have a `# nosemgrep` comment on `urlopen`, and CI Semgrep passed because `p/python` and `p/owasp-top-ten` do not include `dynamic-urllib-use-detected`.

**Before and after (tightening the gate):**
After adding the two pinned SQLi rules to `.github/workflows/security.yml` and merging `main` into `break/sqli`, `main` stayed green while `break/sqli` failed both `tests` and `semgrep`. That closed the SQLi gap I found in Part B without pulling in 290 unchosen rules from `p/default`.

## Part C: enforcing the gate

![Blocked PR merge box](../evidence/07-pr-blocked.png)

Red CI checks alone are only advisory—without branch protection, anyone can still click Merge. Turning on the `protect-main` ruleset with all four checks required (`tests`, `semgrep`, `gitleaks`, `pip-audit`) and an empty bypass list means even as the repo owner I cannot merge a failing PR, so the gate actually blocks regressions.
