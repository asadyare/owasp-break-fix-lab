# Lab 7: CI security gates and regression testing

## Part A: the pipeline

![All four jobs green](../evidence/07-ci-green.png)

My first Semgrep run failed with 118 findings. When I grouped them by file and rule, 111 were `plaintext-http-link` hits in my own ZAP HTML reports, so I added `evidence/` to `.semgrepignore`. The other 7 were real. My workflow used mutable tags like `@v4`, which the action's owner can move to different code at any time. I pinned every action to a full commit SHA and checked one myself with `git ls-remote`. So on its first run, my own gate found a supply-chain weakness in the pipeline itself.

## Why these workflow lines matter

1. **`permissions: contents: read`** – Limits the GITHUB_TOKEN to read-only access, so a compromised action cannot push malicious commits, modify workflows or tamper with releases.

2. **`--error`** – Makes Semgrep return a non-zero exit code when findings exist; without it, the job could pass despite 118 security findings.

3. **`fetch-depth: 0`** – Gives Gitleaks the full Git history to detect secrets that were committed and later deleted, which a shallow clone would miss.

## Part B: break it on purpose

| Broken fix | My prediction |
|---|---|
| SQLi | pytest and Semgrep both fail, because Semgrep caught the f-string query in Lab 6 |
| XSS | Only pytest fails. Semgrep missed my HTML string building in Lab 6 |
| IDOR | Only pytest fails. No scanner understands ownership |
| SSRF | Only pytest fails. My `# nosemgrep` comment will hide the `urlopen` finding even with the allowlist gone |
| Fake secret | Only gitleaks fails. My tests don't look for secrets |
