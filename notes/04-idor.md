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

### What I did
1. **Planted the bug.** I added an in-memory `ORDERS` dict in `app/main.py`: order 1 is alice's Laptop (999) and order 2 is bob's Headphones (89). `GET /orders/{order_id}?user=...` used the `user` query parameter as a stand-in for the logged-in user, because this lab has no real session. The endpoint looked the order up by ID and returned it, with no ownership check. Commit `ff3075c`.

2. **Exploited it.** As alice I requested bob's order: `curl -s -i "http://127.0.0.1:8000/orders/2?user=alice"`. The response was `200 OK` (13:34:56 GMT, 6 December 2026, Europe/London) with `{"id":2,"owner":"bob","item":"Headphones","total":89}`. I only changed the ID in the URL. Evidence: `evidence/04-idor-before.txt`

3. **Wrote failing tests.** `tests/test_idor.py` has two cases. `test_user_cannot_read_another_users_order` sends `GET /orders/2` as alice and expects 403 or 404. `test_owner_can_read_own_order` sends `GET /orders/1` as alice and expects 200 with `"owner": "alice"`. Before the fix: 1 failed, 6 passed. The failure was `assert 200 in (403, 404)`. The owner test already passed, because alice can still read her own order. Evidence: `evidence/04-idor-tests-failing.png`

4. **Fixed it.** I look the order up, then return 404 if it is missing or if `order["owner"]` is not the caller:
   ```python
   @app.get("/orders/{order_id}")
   def get_order(order_id: int, user: str = "alice"):
       # Fixed in Lab 4: only the owner can read the order
       order = ORDERS.get(order_id)
       if order is None or order["owner"] != user:
           raise HTTPException(status_code=404, detail="not found")
       return order
   ```
   I used 404 rather than 403 on purpose, so an attacker can't tell that order 2 exists.

5. **Proved the fix.** All 7 tests passed. The same alice request now returns `404 Not Found` (13:51:41 GMT, 6 December 2026, Europe/London) with `{"detail":"not found"}`. As bob, `GET /orders/2?user=bob` still returns `200 OK` with his Headphones order, so the owner still has access. Commit `2f51beb`. Evidence: `evidence/04-idor-tests-passing.png`, `evidence/04-idor-after.txt`, `evidence/04-idor-after-owner.txt`

```mermaid
flowchart LR
    A["alice requests /orders/2"] --> B{"order.owner == user?"}
    B -- no check --> C["200: bob's Headphones"]
    B -- owner check --> D["404 not found"]
```

Evidence: `evidence/04-idor-before.txt`, `evidence/04-idor-tests-failing.png`, `evidence/04-idor-tests-passing.png`, `evidence/04-idor-after.txt`, `evidence/04-idor-after-owner.txt`

One honest limitation: in this lab the user comes from a query parameter I control. In a real app the user would come from the verified session or JWT, like in my Stage 2 jwt-auth-lab, never from a query param the client sends. The ownership check itself is the same.

### What I learned
The owner-can-read test matters as much as the attacker test, so a fix that just blocks everyone doesn't pass.
