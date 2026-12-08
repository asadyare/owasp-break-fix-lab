from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_fetch_rejects_loopback():
    r = client.get("/fetch", params={"url": "http://127.0.0.1:8000/internal/admin"})
    assert r.status_code == 400

def test_fetch_rejects_localhost():
    r = client.get("/fetch", params={"url": "http://localhost/internal/admin"})
    assert r.status_code == 400

def test_internal_admin_still_exists():
    r = client.get("/internal/admin")
    assert r.status_code == 200
    assert "secret" in r.json()