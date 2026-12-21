
import json
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException


REPORT_PATH = (
    Path(__file__).resolve().parent.parent
    / "results"
    / "alert_incident_report.json"
)

REPORT_PATH_ENV = "SECUREOPS_REPORT_PATH"


def get_report_path():
    """Return the report path from $SECUREOPS_REPORT_PATH, else the default."""
    configured = os.environ.get(REPORT_PATH_ENV, "").strip()

    if configured:
        return Path(configured).expanduser()

    return REPORT_PATH


app = FastAPI(
    title="SecureOps Security Investigation API",
    description=(
        "Read-only API for security incidents, "
        "investigations, and remediation findings."
    ),
    version="0.1.0",
)


def validate_records(report):
    for section in ("incidents", "investigations", "responses"):
        records = report.get(section, [])

        if not isinstance(records, list):
            raise HTTPException(
                status_code=503,
                detail="Invalid security report",
            )

        for record in records:
            if (
                not isinstance(record, dict)
                or not isinstance(record.get("incident_id"), str)
                or not record["incident_id"]
            ):
                raise HTTPException(
                    status_code=503,
                    detail="Invalid security report",
                )


def load_report():
    report_path = get_report_path()

    if not report_path.is_file():
        raise HTTPException(
            status_code=503,
            detail="Security report is not available",
        )

    try:
        with report_path.open(encoding="utf-8") as file:
            report = json.load(file)
    except (OSError, json.JSONDecodeError):
        raise HTTPException(
            status_code=503,
            detail="Security report could not be loaded",
        ) from None

    if not isinstance(report, dict):
        raise HTTPException(
            status_code=503,
            detail="Invalid security report",
        )

    validate_records(report)

    return report


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/overview")
def overview():
    report = load_report()

    return {
        "generated_at": report.get("generated_at"),
        "incident_count": report.get("incident_count", 0),
        "investigation_count": report.get(
            "investigation_count", 0
        ),
        "relationship_count": report.get(
            "relationship_count", 0
        ),
        "response_count": report.get("response_count", 0),
        "raw_alert_count": report.get("raw_alert_count", 0),
    }


@app.get("/api/incidents")
def incidents():
    return load_report().get("incidents", [])


@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id: str):
    report = load_report()

    incident = next(
        (
            item
            for item in report.get("incidents", [])
            if item["incident_id"] == incident_id
        ),
        None,
    )

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    investigation = next(
        (
            item
            for item in report.get("investigations", [])
            if item["incident_id"] == incident_id
        ),
        None,
    )

    response = next(
        (
            item
            for item in report.get("responses", [])
            if item["incident_id"] == incident_id
        ),
        None,
    )

    return {
        "incident": incident,
        "investigation": investigation,
        "response": response,
    }


@app.get("/api/investigations")
def investigations():
    return load_report().get("investigations", [])


@app.get("/api/relationships")
def relationships():
    return load_report().get("incident_relationships", [])


@app.get("/api/responses")
def responses():
    return load_report().get("responses", [])
