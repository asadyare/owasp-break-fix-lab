import sqlite3

from fastapi import FastAPI

app = FastAPI(title="owasp-break-fix-lab")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("""
CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT, released INTEGER);
INSERT INTO products (name, category, released) VALUES
 ('Dog Lead', 'Pets', 1),
 ('Cat Tower', 'Pets', 1),
 ('Gift Card', 'Gifts', 1),
 ('Secret Prototype', 'Gifts', 0);
""")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/search")
def search(category: str):
    # VULNERABLE ON PURPOSE (Lab 2): user input pasted into SQL
    sql = f"SELECT id, name, category FROM products WHERE category = '{category}' AND released = 1"
    rows = DB.execute(sql).fetchall()
    return [{"id": r[0], "name": r[1], "category": r[2]} for r in rows]