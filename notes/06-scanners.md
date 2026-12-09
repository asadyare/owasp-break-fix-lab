# Lab 6: Scanners vs manual testing

**Date:** 8 December 2026
**Goal:** Run Semgrep and OWASP ZAP against each bug I planted in Labs 2 to 5, and compare what they found with what I found by hand.

## Tools and method

- **Semgrep 1.188 OSS**, `semgrep --config=auto` (290 rules, not logged in). My first run used an old 1.56 copy that couldn't parse the registry rules. After the upgrade I needed `hash -r` before the shell picked up the new version.
- **OWASP ZAP 2.17** in Docker Desktop. `--network=host` doesn't reach WSL2, so I ran the app with `uvicorn --host 0.0.0.0` and pointed ZAP at the WSL IP.
  - The baseline scan, `zap-baseline.py`, found only three URLs, all 404s, because the app has no links to crawl.
  - The API scan, `zap-api-scan.py -t http://$WSL_IP:PORT/openapi.json -f openapi`, uses the OpenAPI spec, so it reaches every endpoint.
- I checked out each plant commit with `git worktree add` and scanned it on its own port, so every tool saw the vulnerable code rather than the fixed code.

| Plant | Commit | Bug |
|---|---|---|----
| SQLi | `f9b9f0d` | f-string query in `/search` |
| Stored XSS | `0e0693d` | unescaped notes in `/notes` |
| IDOR | `ff3075c` | no ownership check in `/orders` |
| SSRF | `9f750d8` | `urlopen()` on any URL in `/fetch` |

## Results

| Bug | Me | Semgrep | ZAP | Why the tool missed it |
|---|---|---|---|---|--
| SQLi | ✅ | ✅ two rules on line 27 (`formatted-sql-query`, `sqlalchemy-execute-raw-query`) | ⚠️ 40018 SQL Injection, but only as WARN (`?category='` returned 500) | ZAP found it, but a WARN wouldn't fail CI without a rules file |
| Stored XSS | ✅ | ❌ 0 findings | ❌ only "CSP Header Not Set" on `/notes` | ZAP's payloads were stored raw but weren't `<script>` payloads, so it never confirmed the XSS. Semgrep has no rule for my HTML string building |
| IDOR | ✅ | ❌ 0 findings | ❌ | The code is valid. Knowing that alice shouldn't see bob's order is business logic |
| SSRF | ✅ | ⚠️ generic `dynamic-urllib-use-detected` on `urlopen` (line 85), still fires after the fix (line 91) | ❌ | ZAP got 200 from `/internal/admin` and the token, but has no idea that it's internal |

Evidence is in `evidence/06-semgrep-*`, `evidence/06-zap-*` and `evidence/06-xss-plant-proof.txt`, where my curl proof shows `<script>alert(1)</script>` served raw.

ZAP on the fixed app: 0 FAIL, 6 WARN, all missing security headers (X-Content-Type-Options, Cross-Origin-Resource-Policy, anti-clickjacking, CSP without frame-ancestors or form-action, Permissions-Policy, and an unexpected Content-Type on `/notes`).

## What surprised me

I expected the scanners to catch most of the bugs I had planted and found through manual testing, but they caught very few. I expected ZAP to flag the stored XSS because my `<script>alert(1)</script>` was served raw, but it only reported a missing CSP header. It also reached `/internal/admin` and got the token back without raising anything. I was also surprised that ZAP's baseline scan found only three 404 URLs and reported 67 PASS results, even though it had barely tested the application. This showed me that a passing scan does not mean an application is secure. Tools can identify technical patterns, but they cannot reliably understand business logic, resource ownership or whether an internal service is exposed.

## Triage: the Semgrep finding that survived my fix

The `dynamic-urllib-use-detected` rule still flags `urlopen` in `/fetch` after the fix, because it matches any `urlopen` with a variable URL. It doesn't check whether the URL was validated. My fix only allows http and https URLs whose host is in `ALLOWED_FETCH_HOSTS`, so I've triaged it as accepted, with the reason written next to the code:

```python
# nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected -- scheme and host allowlisted above
```

Known limit: the allowlist checks the host name, not the resolved IP, and `urlopen` follows redirects.

## How I'd put this in CI

```mermaid
flowchart LR
  PR[Pull request] --> S[Semgrep]
  PR --> T[pytest security tests]
  S --> M{All pass?}
  T --> M
  M -->|yes| D[Deploy preview]
  D --> Z[ZAP API scan with rules file]
  Z -->|40018 / XSS = FAIL| B[Block merge]
  Z -->|clean| OK[Merge]
```

- Semgrep on every PR. It's fast and doesn't need a running app.
- ZAP API scan against a deployed preview or on a schedule, with a rules file (`-g zap-rules.conf`, then `-c zap-rules.conf`) that sets 40018, 40012 and 40014 to FAIL.
- pytest regression tests for IDOR and SSRF, because neither scanner caught them.

## Answers

**1. What did Semgrep catch and miss?**
It caught the SQL injection with two rules. It missed the stored XSS and the IDOR. It flagged SSRF's `urlopen` only as a generic warning, and that warning still fires after the fix.

**2. What did ZAP catch and miss?**
ZAP flagged SQL injection (40018), but only as a warning, so a default scan would still pass. It missed the stored XSS completely, even though my `<script>alert(1)</script>` was served raw, and it only reported that the CSP header was missing. It also missed IDOR and SSRF, and the baseline scan only found three 404 URLs, so its passes didn't test anything. Scanners can't reliably prove that authorisation and business logic are secure.

**3. How would you use these in CI?**
Run Semgrep on every PR, because it's fast and needs no running app. Run the ZAP API scan against a deployed preview or on a schedule, with a rules file that turns 40018 and the XSS rules into FAIL so a finding actually breaks the build. Add pytest regression tests for IDOR and SSRF, because neither tool caught them. That gives fast static analysis, dynamic scanning and targeted security tests.
