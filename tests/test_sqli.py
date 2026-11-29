from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)

HIDDEN = "Secret Prototype"
PAYLOAD = "Gifts' OR 1=1--"


def names(response):
    return [product["name"] for product in response.json()]


def test_normal_search_hides_unreleased_products():
    response = client.get("/search", params={"category": "Gifts"})

    assert response.status_code == 200
    assert "Gift Card" in names(response)
    assert HIDDEN not in names(response)


def test_sqli_payload_cannot_reveal_unreleased_products():
    # Lab 2: this is the payload that worked against the f-string query.
    # It should fail on the vulnerable version and pass once the query is parameterised.
    response = client.get("/search", params={"category": PAYLOAD})

    assert response.status_code == 200
    assert HIDDEN not in names(response)
    assert names(response) == []
