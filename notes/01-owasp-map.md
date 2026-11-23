# OWASP Top 10:2025 — my map

I wrote this at the start of Stage 3 to link each OWASP category to work I have already done in Stage 1 (`how-systems-talk`) and Stage 2 (`jwt-auth-lab`). Where I haven't tested something yet, I've marked it **Next**.

## The 10 categories

### A01:2025 – Broken Access Control
A user can read data or perform actions they aren't allowed to.
**My lab:** A valid JWT proves who you are, not what you're allowed to do. In `jwt-auth-lab`, Bob could read Alice's note and list all users until I added ownership and role checks.

### A02:2025 – Security Misconfiguration
Wrong or default security settings leave the app open to attack.
**My lab:** `tls_check.py` refuses anything below TLS 1.2 and has no "skip verification" option. My new lab app answers with a `server: uvicorn` header, which tells an attacker exactly what I'm running (see `evidence/01-health-curl.txt`).
**Next:** hide or override the `server` header, and test insecure cookie flags and loose OAuth redirect URI rules myself.

### A03:2025 – Software Supply Chain Failures
Attackers get in through dependencies, build tools or pipelines.
**My lab:** gitleaks scans the full Git history in CI and runs as a pre-commit hook in both repos. The scanner image is pinned to a SHA-256 digest so a changed tag can't swap it out.
**Next:** add `pip-audit` to CI in Stage 3.

### A04:2025 – Cryptographic Failures
Sensitive data is exposed because encryption or hashing is weak or used wrongly.
**My lab:** I verify TLS certificates rather than turning checks off, and I store fingerprints (hashes) of refresh tokens instead of the tokens themselves.

### A05:2025 – Injection
Untrusted input gets run as SQL, a shell command or a script.
**My lab:** XSS is the injection that would let malicious JavaScript read a token from Local Storage.
**Next:** SQL injection and XSS labs in this stage.

### A06:2025 – Insecure Design
The design is missing a security control, so no amount of careful coding fixes it.
**My lab:** My first JWT design had no way to revoke a token, so a stolen token worked until it expired. I added `token_version`, revoked JTIs and refresh-token families.

### A07:2025 – Authentication Failures
Weak login or session handling lets an attacker act as someone else.
**My lab:** I replayed a stolen JWT and reused a refresh token. Now reuse revokes the whole token family.
**Next:** MFA. I haven't built it yet.

### A08:2025 – Software or Data Integrity Failures
The app trusts code or data without checking it hasn't been changed.
**My lab:** The API verifies every JWT signature before trusting any claim, and TLS checks the certificate chain.

### A09:2025 – Security Logging and Alerting Failures
Attacks go unnoticed because the right events aren't logged or alerted on.
**My lab:** Refresh-token reuse logs a WARNING with the username and family ID, never the token itself.

### A10:2025 – Mishandling of Exceptional Conditions
The app handles errors or odd states in a way that leaks data or switches a control off.
**My lab:** Revoked tokens used to disappear on restart, so I now save state to disk. If the state file is corrupt, the app refuses to start (it fails closed).

## Mapping my four findings

| # | Finding | OWASP category | Why |
|---|---------|----------------|-----|
| 1 | Token stored in Local Storage | A05 Injection (the attack) + A07 Authentication Failures (the design) | XSS is how the token gets stolen. Keeping a long-lived token where any script can read it is why the theft pays off. |
| 2 | Bob reading Alice's note | A01 Broken Access Control (object level, BOLA) | Bob changed the note ID and got a record he doesn't own. The fix checks the owner on every read. |
| 3 | Bob listing users | A01 Broken Access Control (function level, BFLA) | Bob called an admin-only endpoint. The fix checks his role before running the function. |
| 4 | Refresh-token reuse | A07 Authentication Failures (+ A09 for the alert) | A reused refresh token means someone may have stolen the session. I revoke the whole token family, return the same 401 as any bad token, and log an alert without the token. |

## Lab 1 setup check

- Burp proxies my PortSwigger lab traffic: `evidence/01-burp-proxy.png` shows `GET /product?productId=16` to the lab host on listener port 8080 (no cookies in the screenshot).
- `app/main.py` has one route, `GET /health`. `tests/test_health.py` checks it returns 200 and `{"status": "ok"}`: `1 passed`.
- `uvicorn app.main:app --host 127.0.0.1 --port 8000` and `curl -i http://127.0.0.1:8000/health` return `200 OK` (`evidence/01-health-curl.txt`).

## My answers

**Why does the app listen on 127.0.0.1 and not 0.0.0.0?**
127.0.0.1 is loopback, so only my own machine can reach the app. 0.0.0.0 listens on every network interface, so anyone on the same Wi-Fi or network could reach it. In this repo I plant bugs on purpose, so keeping the app on loopback is what makes it safe to practise on.

**Which OWASP category can't a scanner find on its own, and why?**
A06 Insecure Design. A scanner tests what the code does, but it doesn't know what the app is supposed to allow, so it can't spot a missing control. No scanner would have told me my first JWT design had no way to revoke a stolen token; I found that by thinking through what an attacker could do with one. A01 is similar: a scanner can't know that Bob shouldn't see Alice's note. That's why threat modelling and manual review are still needed.
