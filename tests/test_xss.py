from fastapi.testclient import TestClient
from app.main import app, NOTES

client = TestClient(app)
PAYLOAD = "<img src=x onerror=alert(1)>"

def setup_function():
    NOTES.clear()

def test_note_payload_is_escaped():
    client.post("/notes", json={"author": "alice", "text": PAYLOAD})
    body = client.get("/notes").text
    assert PAYLOAD not in body
    assert "&lt;img src=x onerror=alert(1)&gt;" in body

def test_notes_page_sends_csp():
    r = client.get("/notes")
    assert "default-src 'self'" in r.headers.get("content-security-policy", "")