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

    assert response.status_code == 200
    assert response.json() == []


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


def test_report_path_can_be_set_with_environment_variable(
    client, tmp_path, monkeypatch
):
    custom = tmp_path / "custom_report.json"
    custom.write_text(json.dumps(make_report()), encoding="utf-8")
    monkeypatch.setenv("SECUREOPS_REPORT_PATH", str(custom))

    response = client.get("/api/incidents")

    assert response.status_code == 200
    assert response.json() == make_report()["incidents"]


def test_default_report_path_used_when_environment_variable_unset(
    client, write_report, monkeypatch
):
    monkeypatch.delenv("SECUREOPS_REPORT_PATH", raising=False)
    write_report(make_report())

    assert client.get("/api/incidents").status_code == 200


def test_missing_report_from_environment_variable_returns_503(
    client, tmp_path, monkeypatch
):
    monkeypatch.setenv("SECUREOPS_REPORT_PATH", str(tmp_path / "nope.json"))

    response = client.get("/api/incidents")

    assert response.status_code == 503
    assert response.json() == {"detail": "Security report is not available"}
