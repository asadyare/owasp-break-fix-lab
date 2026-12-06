# Lab 3: Cross-site scripting (XSS)

XSS happens when an app puts my input into a page as HTML instead of as text. The browser can't tell my input apart from the site's own code, so it runs my script as if the site sent it. I practised the three types on four PortSwigger labs through Burp's browser (30 November and 6 December 2026).

## Part A: PortSwigger labs

### 1. Reflected XSS into HTML context with nothing encoded
- **Payload:** searched for `<script>alert(1)</script>`
- **Where my input landed:** inside the results heading, `0 search results for '...'`
- **What happened:** an alert popped up. The heading showed `0 search results for '` and nothing else, because the browser ran my input as a script tag instead of showing it as text.
- **What I learned:** the server echoes the search term straight back into the HTML. The payload is in the URL (`?search=...`), so an attacker has to get the victim to click a crafted link. Only the person who clicks is hit.
- **Type:** reflected
- **Evidence:** `evidence/03-portswigger-reflected-solved.png`

### 2. Stored XSS into HTML context with nothing encoded
- **Payload:** blog comment body `<script>alert(1)</script>`, with a made-up name and email
- **Where my input landed:** in the comment list on the blog post, saved on the server
- **What happened:** the alert ran when I reopened the post, without searching or clicking anything.
- **What I learned:** this is worse than reflected. My script is saved in the site's database, so every visitor to the post runs it in their own session. The victim isn't the person who posted the comment; it's everyone who reads it.
- **Type:** stored
- **Evidence:** `evidence/03-portswigger-stored-solved.png`

### 3. DOM XSS in `document.write` sink using source `location.search`
- **Payload:** searched for `"><svg onload=alert(1)>`
- **Where my input landed:** I searched for `asad123` first and used Inspect. The page's own JavaScript read the search term from the URL and wrote it into `<img src="/resources/images/tracker.gif?searchTerms=asad123">` with `document.write`.
- **What happened:** `"` closed the `src` value and `>` closed the img tag, so my `<svg onload=...>` became a real element and ran.
- **What I learned:** the bug is in client-side JavaScript, not on the server. The source is `location.search` (the URL) and the sink is `document.write`. I had to break out of an attribute first, so the payload depends on where the input lands.
- **Type:** DOM
- **Evidence:** `evidence/03-portswigger-dom-write-inspect.png`, `evidence/03-portswigger-dom-write-solved.png`

### 4. DOM XSS in `innerHTML` sink using source `location.search`
- **Payload:** searched for `<img src=1 onerror=alert(1)>`
- **Where my input landed:** the page's JavaScript put the search term into the heading with `innerHTML`.
- **What happened:** the image failed to load (`src=1` doesn't exist), so `onerror` ran my code. The heading showed a broken image icon.
- **What I learned:** browsers don't run `<script>` tags inserted through `innerHTML`, so a plain script payload fails here. An event handler such as `onerror` still runs. Blocking `<script>` isn't a fix.
- **Type:** DOM
- **Evidence:** `evidence/03-portswigger-dom-innerhtml-solved.png`

## The three types

```mermaid
flowchart TD
    A["My input"] --> R["Reflected:<br/>server echoes it<br/>from the request"]
    A --> S["Stored:<br/>server saves it,<br/>serves it to everyone"]
    A --> D["DOM:<br/>page JavaScript writes it<br/>(document.write, innerHTML)"]
    R --> X["Browser runs it<br/>as the site's code"]
    S --> X
    D --> X
```

| Type | Where the bug is | Who is hit | Needs a click? |
|---|---|---|---|
| Reflected | Server response | Whoever opens the link | Yes |
| Stored | Server response, from the database | Every visitor | No |
| DOM | Client-side JavaScript | Whoever opens the link | Yes, in these labs |

The root cause is the same every time: my input was treated as HTML instead of text. The fix is to encode output for the place it lands, and to use safe sinks such as `textContent` instead of `innerHTML`. I do this in Part B.

## OWASP 2025 category
A05 Injection. XSS is injection into HTML and JavaScript instead of SQL.

## What Burp showed for the DOM lab
I checked the server's response to the `document.write` lab in Burp's HTTP history. The search term does appear in the `<h1>`, but the server encodes it there. That's why my payload showed up as harmless text in the heading. The `<img src="...tracker.gif?searchTerms=...">` tag isn't in the response at all. The response only contains a script that runs `new URLSearchParams(window.location.search).get('search')` and passes the value to `document.write`. The vulnerable tag is built in my browser, after the page loads.

So the server-side output was safe, and the bug lives entirely in the page's JavaScript. A server-side scanner looking for my payload reflected in the HTML would miss it. Evidence: `evidence/03-burp-dom-write-response.png`

## Part B: stored XSS in my own app

### What I did
1. **Planted the bug.** I added a `/notes` feature in `app/main.py`. `POST /notes` stores an author and some text in an in-memory list. `GET /notes` builds the page with an f-string and writes both fields into the HTML with no encoding: `f"<li><b>{n['author']}</b>: {n['text']}</li>"`. Commit `0e0693d`.

2. **Exploited it as two users.** As alice I posted `<img src=x onerror=alert(document.domain)>`. As bob I opened `http://127.0.0.1:8000/notes` in a private window. The alert fired and showed `127.0.0.1`, even though bob never typed the payload. The server log shows why: after bob loaded `/notes`, the browser requested `GET /x` and got a 404. `src=x` is not a real image, so the load fails and the `onerror` handler runs alice's JavaScript in bob's browser. That is stored XSS. Evidence: `evidence/03-xss-before-alert.png`, `evidence/03-xss-before-server-log.png`, `evidence/03-xss-before.txt`

3. **Wrote failing tests.** `tests/test_xss.py` posts a payload, then checks that the raw `<img ...>` is not in the page, that the escaped form `&lt;img ...&gt;` is, and that `GET /notes` sends a `Content-Security-Policy` header containing `default-src 'self'`. Before the fix: 2 failed, 3 passed. The first failure was the raw payload sitting inside the `<li>`. The second was a response with only `content-length` and `content-type`, so no CSP header. Evidence: `evidence/03-xss-tests-failing.png`

4. **Fixed it.** I escape both fields with `html.escape` when they are written into the HTML, and I return the page with a CSP header:
   ```python
   CSP = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'"
   items = "".join(
       f"<li><b>{html.escape(n['author'])}</b>: {html.escape(n['text'])}</li>"
       for n in NOTES
   )
   return HTMLResponse(page, headers={"Content-Security-Policy": CSP})
   ```

5. **Proved the fix.** All 5 tests passed. I posted alice's payload again and opened `/notes` as bob: the payload showed as plain text and no alert appeared. `curl -s -i http://127.0.0.1:8000/notes` now returns `200 OK` (10:50:05 GMT, 6 December 2026, Europe/London) with that `content-security-policy` header, and the body contains `&lt;img src=x onerror=alert(document.domain)&gt;` instead of a live tag. Commit `e091d0b`. Evidence: `evidence/03-xss-tests-passing.png`, `evidence/03-xss-after-page.png`, `evidence/03-xss-after.txt`

```mermaid
flowchart LR
    A["alice posts a note"] --> S["/notes stores it"]
    S --> B["bob opens /notes"]
    B --> X{"Output encoded?"}
    X -- no --> R["Browser runs onerror"]
    X -- yes --> T["Payload shown as text"]
```

Evidence: `evidence/03-xss-before.txt`, `evidence/03-xss-before-alert.png`, `evidence/03-xss-before-server-log.png`, `evidence/03-xss-tests-failing.png`, `evidence/03-xss-tests-passing.png`, `evidence/03-xss-after.txt`, `evidence/03-xss-after-page.png`

### Questions

**1. What are the three types of XSS, and where does the bug live in each one?**
Stored XSS is when malicious input is saved in the database (or other storage; in my app, an in-memory list) and served later. Reflected XSS is when the input comes back immediately in the same response. DOM-based XSS is when vulnerable JavaScript in the browser processes untrusted data.

For stored and reflected, the bug is on the server: it writes untrusted data into the HTML without encoding. Stored hits every viewer of the page, with no click needed. Reflected only hits someone who opens a crafted link. For DOM XSS the bug is in client-side JavaScript: it reads a source such as `location.search` into a sink such as `document.write` or `innerHTML`. The server output can be clean, which is what I saw in the PortSwigger `document.write` lab.

**2. Why is escaping output stronger than filtering input?**
Output escaping makes untrusted data show up as text, not executable code, in the specific place it is written. Input filtering can be bypassed. There are many encodings, case tricks and event handlers, and a filter that blocks `<script>` still misses `<img src=x onerror=...>`, which is the payload I used in the `innerHTML` lab and in this app. Data also arrives by many paths, not only the one form you filter: an API, an import, or a value already in the database. Legitimate text can contain `<` or quotes, so a strict filter either breaks real input or gets relaxed until it is useless. The right escaping also depends on where the data lands (HTML body, an attribute, JavaScript, or a URL), and only the output side knows that.

**3. What does your CSP stop, and what wouldn't it stop if the escaping were removed again?**
CSP restricts which scripts can execute and where they can load from. It cannot reliably prevent all XSS. My policy is `default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'`. Because `script-src 'self'` does not include `'unsafe-inline'`, a modern browser would block the inline `onerror` handler and an inline `<script>` even if I took the escaping out again. It would not stop HTML injection such as a fake login form, defacement, or dangling-markup data theft, because those do not need a script to run. It would also not stop a script served from an allowed origin, for example a `.js` file uploaded onto the same site, or a browser or response that never received the header. In this app the header is only set on `/notes`. Escaping is the fix. CSP is the second layer.

### What I learned
The tests guard both layers, so CI fails if someone later removes the escaping or the CSP header.
