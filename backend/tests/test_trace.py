"""End-to-end backend tests for TRACE digital forensics platform."""

from __future__ import annotations

import hashlib
import io
import os
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# Isolate tests in temporary DB/storage
_tmp = tempfile.mkdtemp(prefix="trace_test_")
os.environ["DATABASE_URL"] = f"sqlite:///{Path(_tmp) / 'test.db'}"
os.environ["DATA_DIR"] = _tmp
os.environ["EVIDENCE_DIR"] = str(Path(_tmp) / "evidence")
os.environ["REPORTS_DIR"] = str(Path(_tmp) / "reports")
os.environ["DEMO_MODE"] = "true"
os.environ["SECRET_KEY"] = "test-secret-key-for-pytest-only-32-chars-minimum"

from app.main import app  # noqa: E402
from app.database import Base, SessionLocal, engine  # noqa: E402
from app.seed import seed_database  # noqa: E402
from app.models import Evidence  # noqa: E402


@pytest.fixture(scope="session")
def client():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    seed_database(db)
    db.close()
    with TestClient(app) as c:
        yield c


def _login(client: TestClient, username: str, password: str = "TraceDemo!2026") -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"identifier": username, "password": password})
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_and_demo_accounts(client: TestClient):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "operational"
    demo = client.get("/api/auth/demo-accounts")
    assert demo.status_code == 200
    assert len(demo.json()["accounts"]) == 4


def test_auth_invalid_and_register(client: TestClient):
    bad = client.post("/api/auth/login", json={"identifier": "admin", "password": "wrong"})
    assert bad.status_code == 401
    unauth = client.get("/api/cases")
    assert unauth.status_code == 401

    reg = client.post("/api/auth/register", json={
        "full_name": "Test Analyst",
        "username": "pytest.user",
        "email": "pytest@trace.local",
        "password": "StrongPassword!123",
    })
    assert reg.status_code == 201
    assert reg.json()["user"]["role"] == "forensic_analyst"


def test_rbac_viewer_cannot_create_case(client: TestClient):
    viewer_hdr = _login(client, "elena.rostova")
    res = client.post("/api/cases", headers=viewer_hdr, json={
        "title": "Unauthorized Case",
        "category": "Network Intrusion",
        "priority": "low",
        "severity": "low",
    })
    assert res.status_code == 403


def test_dashboard_real_stats(client: TestClient):
    hdr = _login(client, "priya.nair")
    res = client.get("/api/dashboard", headers=hdr)
    assert res.status_code == 200
    m = res.json()["metrics"]
    assert m["total_cases"] >= 6
    assert m["total_evidence"] >= 7
    assert m["total_findings"] > 0


def test_case_evidence_upload_hash_verify_tamper_and_custody(client: TestClient):
    hdr = _login(client, "priya.nair")
    # 1. Create case
    case_res = client.post("/api/cases", headers=hdr, json={
        "title": "Pytest Malware Investigation",
        "description": "Testing end-to-end acquisition and integrity",
        "objective": "Verify hashing and custody chain",
        "category": "Malware Investigation",
        "priority": "high",
        "severity": "high",
        "tags": ["pytest"],
    })
    assert case_res.status_code == 201
    case_id = case_res.json()["id"]

    # 2. Reject unsupported extension
    bad_upload = client.post(
        "/api/evidence/upload",
        headers=hdr,
        data={"case_id": str(case_id)},
        files={"file": ("malware.exe", io.BytesIO(b"MZ1234"), "application/octet-stream")},
    )
    assert bad_upload.status_code == 400

    # 3. Upload valid log file
    payload = b"2026-12-30T10:00:00Z host sshd: Failed password for root from 203.0.113.99 port 22\n" * 6
    expected_sha = hashlib.sha256(payload).hexdigest()
    expected_md5 = hashlib.md5(payload).hexdigest()

    up = client.post(
        "/api/evidence/upload",
        headers=hdr,
        data={"case_id": str(case_id), "collection_source": "pytest-host"},
        files={"file": ("../etc/passwd_auth.log", io.BytesIO(payload), "text/plain")},
    )
    assert up.status_code == 201, up.text
    ev = up.json()
    # Path traversal sanitized
    assert ".." not in ev["original_filename"]
    assert "/" not in ev["original_filename"]
    assert ev["sha256_hash"] == expected_sha
    assert ev["md5_hash"] == expected_md5
    ev_id = ev["id"]

    # 4. Verify intact hash
    v_ok = client.post(f"/api/evidence/{ev_id}/verify", headers=hdr)
    assert v_ok.status_code == 200
    assert v_ok.json()["verified"] is True

    # 5. Run real log forensic analysis
    an = client.post(f"/api/analysis/evidence/{ev_id}/run", headers=hdr, json={"analyzer_type": "log"})
    assert an.status_code == 200
    assert len(an.json()["findings"]) >= 1

    # 6. Verify entire custody chain cryptographically intact
    chain = client.post("/api/custody/verify-all", headers=hdr)
    assert chain.status_code == 200
    assert chain.json()["all_valid"] is True

    # 7. Simulate tampering on disk and confirm detection
    db = SessionLocal()
    row = db.query(Evidence).filter(Evidence.id == ev_id).first()
    assert row is not None
    Path(row.file_path).write_bytes(payload + b"TAMPERED")
    db.close()

    v_bad = client.post(f"/api/evidence/{ev_id}/verify", headers=hdr)
    assert v_bad.status_code == 200
    assert v_bad.json()["verified"] is False
    assert v_bad.json()["integrity_status"] == "tampered"


def test_ai_fallback_and_report_generation(client: TestClient):
    hdr = _login(client, "priya.nair")
    cases = client.get("/api/cases", headers=hdr).json()
    cid = cases[0]["id"]

    ai_res = client.post("/api/ai/query", headers=hdr, json={"case_id": cid, "task": "summarize"})
    assert ai_res.status_code == 200
    assert ai_res.json()["grounded"] is True
    assert len(ai_res.json()["answer"]) > 40

    pdf_res = client.post("/api/reports/generate", headers=hdr, json={"case_id": cid, "format": "pdf"})
    assert pdf_res.status_code == 200
    rpt_id = pdf_res.json()["id"]
    dl_pdf = client.get(f"/api/reports/{rpt_id}/download", headers=hdr)
    assert dl_pdf.status_code == 200
    assert dl_pdf.content.startswith(b"%PDF-")

    csv_res = client.post("/api/reports/generate", headers=hdr, json={"case_id": cid, "format": "csv"})
    assert csv_res.status_code == 200
    dl_csv = client.get(f"/api/reports/{csv_res.json()['id']}/download", headers=hdr)
    assert dl_csv.status_code == 200
    assert b"TRACE FORENSIC REPORT" in dl_csv.content


def test_ioc_and_network_summary(client: TestClient):
    hdr = _login(client, "kenji.sato")
    net = client.get("/api/analysis/network/summary", headers=hdr)
    assert net.status_code == 200
    assert net.json()["total_packets"] > 0

    corr = client.get("/api/iocs/correlations", headers=hdr)
    assert corr.status_code == 200
    assert corr.json()["external_api_enabled"] is False
