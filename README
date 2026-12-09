# OWASP Break-Fix Lab

[One or two sentences: what this repo is, and why you built it.]

A small FastAPI app where I planted four OWASP Top 10 bugs, exploited each one, wrote a failing test, fixed it, and then checked whether Semgrep and ZAP would have caught it.

> All tokens and secrets in this repo are fake lab values. Testing was done only on my own machine and on PortSwigger Web Security Academy labs.

## Labs

| Lab | Bug | How I proved it | Fix | Notes |
|---|---|---|---|---|-
| 1 | OWASP Top 10 map | Mapped my earlier findings to the 2025 list | — | [notes/01-owasp-map.md](notes/01-owasp-map.md) |
| 2 | SQL injection in `/search` | `Gifts' OR 1=1--` leaked an unreleased product | Parameterised query | [notes/02-sqli.md](notes/02-sqli.md) |
| 3 | Stored XSS in `/notes` | Payload stored by alice ran in bob's browser | `html.escape` + CSP | [notes/03-xss.md](notes/03-xss.md) |
| 4 | IDOR in `/orders` | alice read bob's order 2 | Ownership check, 404 | [notes/04-idor.md](notes/04-idor.md) |
| 5 | SSRF in `/fetch` | Fetched `/internal/admin` and its token | Scheme and host allowlist | [notes/05-ssrf.md](notes/05-ssrf.md) |
| 6 | Scanners vs me | Semgrep caught 1 of 4, ZAP 1 of 4 (as WARN) | CI plan | [notes/06-scanners.md](notes/06-scanners.md) |

## What I learned

[Three bullets in your own words. The best one is already in your Lab 6 notes: a passing scan doesn't mean the app is secure.]

## Run it

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
pytest
```

## Repo layout

```app/       FastAPI app (vulnerable code lives in the plant commits)
tests/     pytest security regression tests
notes/     my write-up for each lab
evidence/  scan output, curl proofs and screenshots
```
