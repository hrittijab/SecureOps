
from fastapi.testclient import TestClient

from dashboard_api.main import app

client = TestClient(app)


def mock_report(monkeypatch):
    incidents = [
        {"incident_id": f"INC-{i}"}
        for i in range(1, 6)
    ]

    monkeypatch.setattr(
        "dashboard_api.main.load_report",
        lambda: {"incidents": incidents},
    )


def test_get_all_incidents(monkeypatch):
    mock_report(monkeypatch)

    response = client.get("/api/incidents")

    assert response.status_code == 200
    assert len(response.json()) == 5


def test_limit_incidents(monkeypatch):
    mock_report(monkeypatch)

    response = client.get("/api/incidents?limit=2")

    assert response.status_code == 200
    assert len(response.json()) == 2


def test_offset_incidents(monkeypatch):
    mock_report(monkeypatch)

    response = client.get("/api/incidents?offset=2")

    assert response.status_code == 200
    assert response.json()[0]["incident_id"] == "INC-3"


def test_limit_and_offset(monkeypatch):
    mock_report(monkeypatch)

    response = client.get("/api/incidents?limit=2&offset=2")

    assert response.status_code == 200
    assert response.json() == [
        {"incident_id": "INC-3"},
        {"incident_id": "INC-4"},
    ]


def test_offset_beyond_available_incidents(monkeypatch):
    mock_report(monkeypatch)

    response = client.get("/api/incidents?offset=10")

    assert response.status_code == 200
    assert response.json() == []


def test_zero_limit_rejected():
    response = client.get("/api/incidents?limit=0")

    assert response.status_code == 422


def test_negative_limit_rejected():
    response = client.get("/api/incidents?limit=-1")

    assert response.status_code == 422


def test_negative_offset_rejected():
    response = client.get("/api/incidents?offset=-1")

    assert response.status_code == 422
