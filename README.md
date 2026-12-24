# OWASP Break-Fix Lab

[![security](https://github.com/asadyare/owasp-break-fix-lab/actions/workflows/security.yml/badge.svg)](https://github.com/asadyare/owasp-break-fix-lab/actions/workflows/security.yml) ![Stage 3 progress](https://img.shields.io/badge/labs-7%2F7%20done-brightgreen)

I built this lab to learn how real web vulnerabilities work by breaking my own code and fixing it. In a small FastAPI app I planted four OWASP Top 10 bugs, exploited each one, wrote a failing test to prove it, fixed it, and then checked whether Semgrep and ZAP would have caught it.

> All tokens and secrets in this repo are fake lab values. Testing was done only on my own machine and on PortSwigger Web Security Academy labs.

## Labs

| Lab | Bug | How I proved it | Fix | Notes |
|---|---|---|---|---|
| 1 | OWASP Top 10 map | Mapped my earlier findings to the 2025 list | — | [notes/01-owasp-map.md](notes/01-owasp-map.md) |
| 2 | SQL injection in `/search` | `Gifts' OR 1=1--` leaked an unreleased product | Parameterised query | [notes/02-sqli.md](notes/02-sqli.md) |
| 3 | Stored XSS in `/notes` | Payload stored by alice ran in bob's browser | `html.escape` + CSP | [notes/03-xss.md](notes/03-xss.md) |
| 4 | IDOR in `/orders` | alice read bob's order 2 | Ownership check, 404 | [notes/04-idor.md](notes/04-idor.md) |
| 5 | SSRF in `/fetch` | Fetched `/internal/admin` and its token | Scheme and host allowlist | [notes/05-ssrf.md](notes/05-ssrf.md) |
| 6 | Scanners vs me | Semgrep caught 1 of 4, ZAP 1 of 4 (as WARN) | CI plan | [notes/06-scanners.md](notes/06-scanners.md) |
| 7 | CI security gates and regression testing | Five intentional break branches tested `pytest`, Semgrep, and gitleaks | Pinned SHA workflow, pinned SQLi Semgrep rules, `protect-main` ruleset | [notes/07-ci-regression.md](notes/07-ci-regression.md) |

## What I learned

- A passing scan does not mean an application is secure. Semgrep and ZAP each caught only one of my four planted bugs, and ZAP only reported it as a warning.
- Tools can identify technical patterns, but they cannot reliably understand business logic, resource ownership or whether an internal service is exposed. IDOR and SSRF were only found by manual testing.
- Every fix needs a failing test first. The test proves the bug is real, and it stops the same bug coming back later.

## Run it

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
pytest
```

## Repo layout

```
app/       FastAPI app (vulnerable code lives in the plant commits)
tests/     pytest security regression tests
notes/     my write-up for each lab
evidence/  scan output, curl proofs and screenshots
```
