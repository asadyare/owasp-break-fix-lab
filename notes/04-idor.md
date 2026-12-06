# Lab 4: IDOR (Insecure Direct Object Reference)

IDOR happens when an app trusts an object ID in the request and never checks that I own the object. If I change the ID, the server still returns the data. I practised this on three PortSwigger Access control labs (6 December 2026), all through Burp's browser.

## Part A: PortSwigger labs

### 1. User ID controlled by request parameter
- **What I did:** I logged in as wiener and opened My account. The URL was `/my-account?id=wiener`. In Burp I sent `GET /my-account?id=wiener` to Repeater, changed it to `id=carlos` and sent it again.
- **What happened:** the response was carlos's account page, including his API key. The server had checked that I was logged in, but not that I was carlos.
- **What I learned:** being logged in is not the same as being allowed to see that record. The session proved who I was. The `id` parameter decided whose account I got, and the server never compared the two.
- **Evidence:** `evidence/04-portswigger-userid-repeater.png`, `evidence/04-portswigger-userid-solved.png`

### 2. User ID controlled by request parameter, with unpredictable user IDs
- **What I did:** I logged in as wiener again. This time `id=` was a long random value (a GUID), so I couldn't guess carlos's. I went back to Home, opened blog posts until I found one written by carlos, and clicked his name. That URL contained his user ID. I swapped it into `GET /my-account?id=` in Repeater and sent it.
- **What happened:** I got carlos's account page again, and I submitted his API key to solve the lab.
- **What I learned:** random IDs only stop guessing. They don't fix IDOR. Once I found the ID somewhere else on the site, the same request still worked, because the server still didn't check ownership.
- **Evidence:** `evidence/04-portswigger-guid-repeater.png`, `evidence/04-portswigger-guid-solved.png`

### 3. Insecure direct object references
- **What I did:** I opened Live chat, sent a couple of messages, and clicked View transcript. A text file downloaded. In Burp's HTTP history the request was `GET /download-transcript/2.txt`, so my chat had been given number 2. I sent that request to Repeater, changed it to `/download-transcript/1.txt` and sent it.
- **What happened:** the response was another user's chat transcript. It contained a password. I logged in as carlos with it, and the lab was solved.
- **What I learned:** the object doesn't have to be a user ID. Here it was a file name that counted up from 1. The server handed out transcripts by number and never checked whether that chat belonged to me.
- **Evidence:** `evidence/04-portswigger-transcript-repeater.png`, `evidence/04-portswigger-transcript-solved.png`

## The pattern

```mermaid
flowchart LR
    A["Authenticated request<br/>with a changed id"] --> B{"Does the caller<br/>own this object?"}
    B -- never checked --> C["Server returns<br/>another user's object"]
```

The root cause in every lab is the same: the server trusted the ID in the request. The fix is an ownership check, which I do in Part B.

## OWASP 2025 category
A01 Broken Access Control.

## Questions

**1. Is changing the ID a problem with authentication or authorisation? Why?**
Authorisation, not authentication. I was already logged in. The server knew who I was, but it failed to check whether I had permission to access that specific resource. In lab 1 I was wiener, I changed `id` to `carlos`, and the same session was enough to get his account. Authentication answers "who are you?". Authorisation answers "are you allowed to see this?". The second check was missing.

**2. Lab 2 used random IDs. Did that fix IDOR? What did it actually change?**
No. Random IDs made guessing harder, but they did not prevent unauthorised access. Once I found carlos's ID on a public blog post and put it in `/my-account?id=`, I still got his account. Secrecy of the ID is not authorisation. If the ID leaks anywhere, or can be found, the same bug is still there.

**3. What check should the server have done in each lab?**
After it authenticates me, the server should load the requested object and check that I own it, or that I have explicit permission to access it, for example `order.owner == current_user`. If I don't, it should return 403 or 404. It should not trust the ID in the URL, the query string or the file name on its own. That check would have stopped all three labs: carlos's account in labs 1 and 2, and transcript `1.txt` in lab 3.

## Part B: IDOR in my own app

Still to do:
1. Plant an IDOR bug in `GET /orders/{id}` in my FastAPI app, so any logged-in user can read any order by changing the number in the URL.
2. Exploit it as alice by reading bob's order.
3. Write a test that fails while the bug is present.
4. Fix it with an ownership check.
5. Prove the fix: the test passes, and alice can no longer read bob's order.
