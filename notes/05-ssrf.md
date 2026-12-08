# Lab 5: SSRF (Server-Side Request Forgery)

SSRF happens when the server fetches a URL I control. I send a normal-looking request to the app, and the app itself makes a second request to an address I chose — often something I could never reach from my browser, like localhost or an internal host. I practised this on three PortSwigger SSRF labs (6 December 2026), all through Burp Repeater. On the second lab I also used Intruder to find the internal host.

## Part A: PortSwigger labs

### 1. Basic SSRF against the local server
- **What I did:** I opened a product, clicked Check stock, and sent `POST /product/stock` to Repeater. The body had a `stockApi` parameter pointing at a stock URL. I changed it to `http://localhost/admin` and sent it. Then I changed it to `http://localhost/admin/delete?username=carlos`.
- **What happened:** the first request came back with the admin Users page. The second came back with a `302` to `/admin`, and the lab flipped to Solved.
- **What I learned:** my browser never talked to localhost. The shop server fetched the URL for me. That's SSRF.
- **Evidence:** `evidence/05-portswigger-ssrf-local-admin.png`, `evidence/05-portswigger-ssrf-local-delete.png`, `evidence/05-portswigger-ssrf-local-solved.png`

### 2. Basic SSRF against another back-end system
- **What I did:** Same Check stock request, but this time the admin interface was on an internal host in `192.168.0.0/24`, not on localhost. I sent `stockApi=http://192.168.0.§1§:8080/admin` through Burp Intruder with the last octet as a Numbers payload from 1 to 255. Once I found the host, I switched to Repeater and changed the path to `/admin/delete?username=carlos`.
- **What happened:** most addresses returned `500`. Payload `35` came back `200` with a much longer response (length `3376`). `http://192.168.0.35:8080/admin` was the Users page. The delete request returned a `302` to `/admin` on that host, and the lab was solved.
- **What I learned:** SSRF is not only about localhost. The server can also reach other machines on its own network that I can't reach from the internet. Scanning from the server's point of view is how I found the admin host.
- **Evidence:** `evidence/05-portswigger-ssrf-backend-intruder.png`, `evidence/05-portswigger-ssrf-backend-admin.png`, `evidence/05-portswigger-ssrf-backend-delete.png`, `evidence/05-portswigger-ssrf-backend-solved.png`

### 3. SSRF with a blacklist-based input filter
- **What I did:** Same Check stock flow, but the app blocked `localhost`, `127.0.0.1` and the word `admin`. I bypassed the host check with `http://127.1/` (another way of writing loopback) and bypassed the path check by double URL-encoding the letter `a` in admin, so it became `%2561dmin`. The working URL was `http://127.1/%2561dmin`. I used the same trick for the delete: `http://127.1/%2561dmin/delete?username=carlos`.
- **What happened:** the plain `admin` path was blocked. After the bypass, I got the Users page. The delete request returned a `302`, and the lab was solved.
- **What I learned:** a blocklist of strings is easy to walk around. `127.1` is still loopback, and `%2561` decodes to `%61` and then to `a`, so the filter saw encoded bytes and the backend still fetched `/admin`.
- **Evidence:** `evidence/05-portswigger-ssrf-blacklist-blocked.png`, `evidence/05-portswigger-ssrf-blacklist-admin.png`, `evidence/05-portswigger-ssrf-blacklist-delete.png`, `evidence/05-portswigger-ssrf-blacklist-solved.png`

## The pattern

```mermaid
flowchart LR
    A["My browser talks<br/>only to the shop"] --> B["Shop server fetches<br/>a URL I control"]
    B --> C["localhost, internal host,<br/>or cloud metadata"]
```

The root cause is the same in all three labs: the server fetched a URL from user input without checking that the destination was allowed. I plant and fix this in my own app in Part B.

## OWASP category

In the 2021 Top 10, SSRF was its own category: A10 Server-Side Request Forgery. In the 2025 Top 10 it is folded into A01 Broken Access Control. The risk that matters for DevSecOps work is the same: if the app can be pointed at an internal address, it can reach things that were never meant to be public.

On AWS, the classic target is the instance metadata service at `169.254.169.254`. A successful fetch can return IAM credentials for the instance role. That is why cloud metadata, private ranges and link-local addresses should never be reachable from a user-controlled URL fetch, and why redirects have to be treated with the same care as the first request.

## Questions

**1. Who actually made the request to `/admin`, me or the shop server?**
The shop server made the request, not my browser. I only sent `POST /product/stock` to the shop, with `stockApi` pointing at `/admin`. The shop then fetched that URL itself and handed me back the response.

**2. Why didn't blocking my IP from reaching admin help?**
Because the request to `/admin` came from the shop server's IP, not mine. The admin interface never saw my address. Blocking me at the network edge does not help if the trusted server will fetch the page for me.

**3. Why did the blocklist fail, and what should the app use instead?**
The blocklist failed because it matched strings, not where the request actually went. `127.1` is still loopback, and double URL-encoding (`a` → `%2561`) meant the filter did not see the word `admin` while the backend still decoded it. The app should allowlist trusted destinations, refuse private and internal IP ranges after it has resolved the host, and restrict or disable redirects, because a 302 to `169.254.169.254` can still steal cloud credentials.

## Part B: SSRF in my own app

### What I did
1. **Planted the bug.** I added two endpoints to `app/main.py`. `GET /internal/admin` is a simulated internal-only page that returns a user list and `"secret": "lab5-internal-token"`. `GET /fetch?url=...` calls `urlopen()` on whatever URL the client sends and returns the status and body. There is no check on the URL. Commit `9f750d8`.
   ```python
   @app.get("/internal/admin")
   def internal_admin():
       # Simulated admin-only page (Lab 5 target)
       return {"users": ["alice", "bob", "carlos"], "secret": "lab5-internal-token"}


   @app.get("/fetch")
   def fetch_url(url: str):
       # VULNERABLE ON PURPOSE (Lab 5): fetches any URL the client gives
       with urlopen(url, timeout=5) as resp:
           body = resp.read(2000).decode("utf-8", errors="replace")
           status = resp.status
       return {"status": status, "body": body}
   ```

2. **Exploited it.** I pointed `/fetch` at the internal page: `curl -s -i 'http://127.0.0.1:8000/fetch?url=http://127.0.0.1:8000/internal/admin'`. The response was `200 OK` (16:50:05 GMT, 8 December 2026, Europe/London) and the body held `"secret":"lab5-internal-token"`. My request only went to `/fetch`. The app made the request to `/internal/admin` for me and handed me the answer. That is SSRF. Evidence: `evidence/05-ssrf-before.txt`

3. **Wrote failing tests.** `tests/tests/test_ssrf.py` has three cases. `test_fetch_rejects_loopback` sends `/fetch?url=http://127.0.0.1:8000/internal/admin` and expects 400. `test_fetch_rejects_localhost` does the same with `http://localhost/internal/admin`. `test_internal_admin_still_exists` checks that `/internal/admin` still returns 200 with a `secret`, so the fix has to block the proxy, not delete the page. Before the fix: 2 failed, 8 passed. Evidence: `evidence/05-ssrf-tests-failing.png`
   - `test_fetch_rejects_loopback` failed with `assert 200 == 400`: `/fetch` fetched the internal page and returned it.
   - `test_fetch_rejects_localhost` failed with `urllib.error.URLError: [Errno 111] Connection refused`, not with a 200. That URL has no port, so `urlopen` tried port 80, where nothing was listening. The test still failed, and for the same reason: `/fetch` tried to fetch localhost instead of rejecting it first.

4. **Fixed it.** I parse the URL with `urlparse` and only fetch it if the scheme is `http` or `https` and the host is in an allowlist. Anything else gets `400` with `"url not allowed"`, before any request is made:
   ```python
   ALLOWED_FETCH_HOSTS = {"example.com"}

   @app.get("/fetch")
   def fetch_url(url: str):
       # Fixed in Lab 5: only allowlisted hosts; no loopback / private targets
       parsed = urlparse(url)
       host = (parsed.hostname or "").lower()
       if parsed.scheme not in ("http", "https") or host not in ALLOWED_FETCH_HOSTS:
           raise HTTPException(status_code=400, detail="url not allowed")
       with urlopen(url, timeout=5) as resp:
           body = resp.read(2000).decode("utf-8", errors="replace")
           status = resp.status
       return {"status": status, "body": body}
   ```
   I used an allowlist of trusted hosts, not a blocklist of strings like `localhost` or `admin`. In the PortSwigger blacklist lab I got past exactly that kind of filter with `127.1` and `%2561dmin`. With an allowlist, a new spelling of loopback is simply not on the list.

5. **Proved the fix.** All 10 tests passed. The same curl now returns `400 Bad Request` (16:58:36 GMT, 8 December 2026, Europe/London) with `{"detail":"url not allowed"}`. `GET /internal/admin` still works when I call it directly, and `test_internal_admin_still_exists` passes. What changed is that `/fetch` no longer acts as a proxy to it. Evidence: `evidence/05-ssrf-tests-passing.png`, `evidence/05-ssrf-after.txt`

```mermaid
flowchart LR
    A["Client calls<br/>/fetch?url=..."] --> B{"Scheme http/https and<br/>host in allowlist?"}
    B -- "no check (before)" --> C["App fetches<br/>127.0.0.1/internal/admin"]
    C --> D["200: lab5-internal-token"]
    B -- no --> E["400 url not allowed"]
    B -- yes --> F["App fetches<br/>allowed host"]
```

Evidence: `evidence/05-ssrf-before.txt`, `evidence/05-ssrf-tests-failing.png`, `evidence/05-ssrf-tests-passing.png`, `evidence/05-ssrf-after.txt`

One honest limitation: my allowlist checks the host name in the URL, but it does not resolve that host to an IP and check the IP, and `urlopen` follows redirects by default. If an allowed host redirected to an internal address, or its DNS pointed at a private IP, the fetch could still land somewhere internal. I have not added resolve-then-check, private-range blocking or redirect handling yet, and I have not tested those bypasses.

### What I learned
Check the URL before fetching it, and decide with an allowlist of what is trusted rather than a blocklist of what looks bad. The internal page being reachable directly is fine for this lab; the bug was `/fetch` reaching it on my behalf.
