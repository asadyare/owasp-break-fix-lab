import html
import sqlite3
from urllib.parse import urlparse
from urllib.request import urlopen

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

app = FastAPI(title="owasp-break-fix-lab")
FAKE_AWS_KEY = "AKIAFAKEKEY987654321"
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("""
CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, released INTEGER);
INSERT INTO products (name, category, released) VALUES
 ('Dog Lead', 'Pets', 1),
 ('Cat Tower', 'Pets', 1),
 ('Gift Card', 'Gifts', 1),
 ('Secret Prototype', 'Gifts', 0);
""")

ORDERS = {
    1: {"id": 1, "owner": "alice", "item": "Laptop", "total": 999},
    2: {"id": 2, "owner": "bob", "item": "Headphones", "total": 89},
}

NOTES = []

CSP = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'"


class Note(BaseModel):
    author: str
    text: str


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/search")
def search(category: str):
    # Fixed in Lab 2: parameterised query, so input is treated as data, not SQL
    sql = "SELECT id, name, category FROM products WHERE category = ? AND released = 1"
    rows = DB.execute(sql, (category,)).fetchall()
    return [{"id": r[0], "name": r[1], "category": r[2]} for r in rows]


@app.post("/notes")
def add_note(note: Note):
    NOTES.append({"author": note.author, "text": note.text})
    return {"ok": True}


@app.get("/notes", response_class=HTMLResponse)
def list_notes():
    # Fixed in Lab 3: escape user input on output, and send a CSP as a second layer
    items = "".join(
        f"<li><b>{html.escape(n['author'])}</b>: {html.escape(n['text'])}</li>"
        for n in NOTES
    )
    page = f"<html><body><h1>Notes</h1><ul>{items}</ul></body></html>"
    return HTMLResponse(page, headers={"Content-Security-Policy": CSP})


@app.get("/orders/{order_id}")
def get_order(order_id: int, user: str = "alice"):
    # Fixed in Lab 4: only the owner can read the order
    order = ORDERS.get(order_id)
    if order is None or order["owner"] != user:
        raise HTTPException(status_code=404, detail="not found")
    return order


@app.get("/internal/admin")
def internal_admin():
    # Simulated admin-only page (Lab 5 target)
    return {"users": ["alice", "bob", "carlos"], "secret": "lab5-internal-token"}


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