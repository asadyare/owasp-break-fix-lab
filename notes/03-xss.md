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

## Part B: my own app
To do: add a notes feature with autoescaping turned off, store a payload as one user and trigger it as another, then fix it with output encoding and a Content-Security-Policy header, with tests for both.
