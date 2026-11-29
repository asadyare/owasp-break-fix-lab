# Lab 2: SQL injection

SQL injection happens when an app builds a query by pasting my input into the SQL text. If I add a `'`, I close the string early and everything after it is read as SQL, not data. I practised this on four PortSwigger labs (29 November 2026), all through Burp's browser.

## Part A: PortSwigger labs

### 1. Hidden data in a WHERE clause
- **Payload:** `/filter?category=Pets'+OR+1=1--`
- **SQL I think it ran:** `SELECT * FROM products WHERE category = 'Pets' OR 1=1--' AND released = 1`
- **What happened:** the page showed products from every category, including unreleased ones.
- **What I learned:** my `'` closed the string, `OR 1=1` made every row match, and `--` commented out `AND released = 1`, which was the check hiding unreleased products. The page also printed my payload back as the heading, so this input is worth testing for XSS in Lab 3.
- **Evidence:** `evidence/02-portswigger-where-solved.png`

### 2. Login bypass
- **Payload:** username `administrator'--`, any password
- **SQL I think it ran:** `SELECT * FROM users WHERE username = 'administrator'--' AND password = '...'`
- **What happened:** I was logged in as administrator without knowing the password.
- **What I learned:** `--` removed the password check, so the query only asked whether the user exists. This is worse than lab 1 because it is also an authentication bypass (A07), not only injection (A05).
- **Evidence:** `evidence/02-portswigger-login-solved.png`

### 3. UNION attack: number of columns
- **Payloads:** `Gifts'+UNION+SELECT+NULL--` (500 error), then `NULL,NULL` (error), then `NULL,NULL,NULL` (page loaded)
- **SQL I think it ran:** `SELECT ... FROM products WHERE category = 'Gifts' UNION SELECT NULL,NULL,NULL--' ...`
- **What happened:** the query returns **3 columns**.
- **What I learned:** a UNION only works when both queries return the same number of columns. A 500 error meant the count was wrong. I used `NULL` because it fits any column type.
- **Evidence:** `evidence/02-portswigger-union-columns-solved.png`

### 4. UNION attack: column containing text
- **Payloads:** `Pets'+UNION+SELECT+'<lab string>',NULL,NULL--` (error), then `Pets'+UNION+SELECT+NULL,'<lab string>',NULL--` (worked)
- **What happened:** the lab's string appeared in the product list, so **column 2 holds text**.
- **What I learned:** once I know the column count and which column shows text, I can use that column to pull data out of other tables, such as usernames and passwords.
- **Evidence:** `evidence/02-portswigger-union-text-solved.png`

## The pattern

```mermaid
flowchart LR
    A["Add a ' to the input"] --> B{"Error or<br/>odd result?"}
    B -- yes --> C["Input reaches the SQL"]
    C --> D["Change the logic<br/>(OR 1=1, --)"]
    C --> E["UNION: count columns,<br/>find a text column"]
    E --> F["Read other tables"]
```

The root cause in every lab is the same: the app mixes my input into the SQL text. The fix is to stop doing that and use parameterised queries, which I do in Part B.

## OWASP 2025 category
A05 Injection. Lab 2 is also A07 Authentication Failures, because the injection bypasses the login.

## Part B: my own app
To do: plant the same bug in `/search`, exploit it with curl, write a failing test, fix it with a parameterised query, and prove the test passes.
