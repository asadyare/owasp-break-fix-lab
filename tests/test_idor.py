from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_user_cannot_read_another_users_order():
    r = client.get("/orders/2", params={"user": "alice"})
    assert r.status_code in (403, 404)

def test_owner_can_read_own_order():
    r = client.get("/orders/1", params={"user": "alice"})
    assert r.status_code == 200
    assert r.json()["owner"] == "alice"