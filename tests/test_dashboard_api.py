feature/incident-pagination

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
=======
import json

import pytest
from fastapi.testclient import TestClient

from dashboard_api import main


SECTIONS = ("incidents", "investigations", "responses")


@pytest.fixture
def client():
    # Return HTTP 500 for unhandled errors instead of raising them.
    return TestClient(main.app, raise_server_exceptions=False)


@pytest.fixture
def write_report(tmp_path, monkeypatch):
    path = tmp_path / "report.json"
    monkeypatch.setattr(main, "REPORT_PATH", path)

    def write(report):
        path.write_text(json.dumps(report), encoding="utf-8")

    return write


def make_report():
    return {
        "incident_count": 1,
        "incidents": [{"incident_id": "A", "severity": "HIGH"}],
        "investigations": [{"incident_id": "A", "timeline": []}],
        "responses": [{"incident_id": "A", "status": "PENDING_REVIEW"}],
    }


def assert_invalid_report(response):
    assert response.status_code == 503
    assert response.json() == {"detail": "Invalid security report"}


def test_valid_report_returns_incident_detail(client, write_report):
    report = make_report()
    write_report(report)

    response = client.get("/api/incidents/A")

    assert response.status_code == 200
    assert response.json() == {
        "incident": report["incidents"][0],
        "investigation": report["investigations"][0],
        "response": report["responses"][0],
    }


@pytest.mark.parametrize("section", SECTIONS)
def test_valid_report_returns_section(client, write_report, section):
    report = make_report()
    write_report(report)

    response = client.get(f"/api/{section}")

    assert response.status_code == 200
    assert response.json() == report[section]


@pytest.mark.parametrize("section", SECTIONS)
def test_missing_section_returns_empty_list(client, write_report, section):
    report = make_report()
    del report[section]
    write_report(report)

    response = client.get(f"/api/{section}")
main

    assert response.status_code == 200
    assert response.json() == []


feature/incident-pagination
def test_zero_limit_rejected():
    response = client.get("/api/incidents?limit=0")

    assert response.status_code == 422


def test_negative_limit_rejected():
    response = client.get("/api/incidents?limit=-1")

    assert response.status_code == 422


def test_negative_offset_rejected():
    response = client.get("/api/incidents?offset=-1")

    assert response.status_code == 422

def test_unknown_incident_returns_404(client, write_report):
    write_report(make_report())

    response = client.get("/api/incidents/UNKNOWN")

    assert response.status_code == 404
    assert response.json() == {"detail": "Incident not found"}


def test_non_dictionary_report_returns_503(client, write_report):
    write_report([])

    assert_invalid_report(client.get("/api/incidents"))


@pytest.mark.parametrize("section", SECTIONS)
@pytest.mark.parametrize("value", [None, "invalid", 1, {}])
def test_non_list_section_returns_503(client, write_report, section, value):
    report = make_report()
    report[section] = value
    write_report(report)

    assert_invalid_report(client.get("/api/incidents/A"))
    assert_invalid_report(client.get(f"/api/{section}"))


@pytest.mark.parametrize("section", SECTIONS)
@pytest.mark.parametrize(
    "record",
    [
        None,
        "invalid",
        1,
        [],
        {},
        {"incident_id": None},
        {"incident_id": 1},
        {"incident_id": ""},
    ],
)
def test_malformed_record_returns_503(client, write_report, section, record):
    report = make_report()
    report[section].insert(0, record)
    write_report(report)

    assert_invalid_report(client.get("/api/incidents/A"))


def test_malformed_record_after_match_returns_503(client, write_report):
    report = make_report()
    report["incidents"].append({})
    write_report(report)

    assert_invalid_report(client.get("/api/incidents/A"))


def test_health_is_available_with_malformed_report(client, write_report):
    write_report({"incidents": None})

    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
main
