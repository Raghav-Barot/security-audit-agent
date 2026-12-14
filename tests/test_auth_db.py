"""Tests for SQLAlchemy models, cookie session authentication, and AuditRun persistence."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
from typing import Generator

import pytest
from fastapi.testclient import TestClient

import db as db_module
from app import MAX_VERIFICATION_ATTEMPTS, app
from models import AuditRun, LoginVerificationCode, User


@pytest.fixture()
def auth_client(tmp_path: Path) -> Generator[TestClient, None, None]:
    """Provide a TestClient backed by an isolated temporary SQLite database."""
    test_db_path = tmp_path / "test_sentinel.db"
    db_module.configure_database(f"sqlite:///{test_db_path.as_posix()}")
    with TestClient(app) as client:
        yield client
    db_module.engine.dispose()


def test_register_login_me_and_logout_flow(
    auth_client: TestClient,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Unauthenticated /api/auth/me returns 401
    unauth = auth_client.get("/api/auth/me")
    assert unauth.status_code == 401

    # Weak password rejected
    bad_pw = auth_client.post(
        "/api/auth/register",
        json={"email": "alice@example.com", "password": "short"},
    )
    assert bad_pw.status_code == 400

    # Successful registration sets HttpOnly cookie and creates Free user
    reg = auth_client.post(
        "/api/auth/register",
        json={"email": "Alice@Example.com", "password": "StrongPassword123!"},
    )
    assert reg.status_code == 201
    reg_data = reg.json()
    assert reg_data["email"] == "alice@example.com"
    assert reg_data["plan"] == "free"

    # Duplicate email returns 409 Conflict
    dup = auth_client.post(
        "/api/auth/register",
        json={"email": "alice@example.com", "password": "StrongPassword123!"},
    )
    assert dup.status_code == 409

    # /api/auth/me succeeds with session cookie
    me = auth_client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["email"] == "alice@example.com"
    assert me.json()["plan"] == "free"
    assert me.json()["recent_runs"] == []

    # Logout clears session
    out = auth_client.post("/api/auth/logout")
    assert out.status_code == 200
    assert auth_client.get("/api/auth/me").status_code == 401

    # Invalid password rejected on login
    bad_login = auth_client.post(
        "/api/auth/login",
        json={"email": "alice@example.com", "password": "WrongPassword999"},
    )
    assert bad_login.status_code == 401

    # Valid password step returns verification challenge without issuing session yet
    capsys.readouterr()
    good_login = auth_client.post(
        "/api/auth/login",
        json={"email": "alice@example.com", "password": "StrongPassword123!"},
    )
    assert good_login.status_code == 200
    login_data = good_login.json()
    assert login_data["verification_required"] is True
    challenge_id = login_data["challenge_id"]
    assert auth_client.get("/api/auth/me").status_code == 401

    captured = capsys.readouterr().out
    match = re.search(rf"challenge_id={re.escape(challenge_id)}\):\s*(\d{{6}})", captured)
    assert match is not None, f"Expected 6-digit verification code in console output: {captured}"
    code = match.group(1)

    # Complete login via /api/auth/verify-code
    verified = auth_client.post(
        "/api/auth/verify-code",
        json={"challenge_id": challenge_id, "code": code},
    )
    assert verified.status_code == 200
    assert verified.json()["user"]["email"] == "alice@example.com"
    assert auth_client.get("/api/auth/me").status_code == 200

    # Reusing a consumed verification code is rejected
    reuse = auth_client.post(
        "/api/auth/verify-code",
        json={"challenge_id": challenge_id, "code": code},
    )
    assert reuse.status_code == 400


def test_verification_code_rejects_expired_and_too_many_invalid_attempts(
    auth_client: TestClient,
    capsys: pytest.CaptureFixture[str],
) -> None:
    auth_client.post(
        "/api/auth/register",
        json={"email": "carol@example.com", "password": "CarolPassword789!"},
    )
    auth_client.post("/api/auth/logout")

    # Challenge 1: invalid attempts lock after MAX_VERIFICATION_ATTEMPTS
    capsys.readouterr()
    c1_resp = auth_client.post(
        "/api/auth/login",
        json={"email": "carol@example.com", "password": "CarolPassword789!"},
    )
    assert c1_resp.status_code == 200
    c1_id = c1_resp.json()["challenge_id"]
    captured = capsys.readouterr().out
    real_code = re.search(rf"challenge_id={re.escape(c1_id)}\):\s*(\d{{6}})", captured).group(1)
    wrong_code = "000000" if real_code != "000000" else "999999"

    for attempt_num in range(1, MAX_VERIFICATION_ATTEMPTS + 1):
        bad_verify = auth_client.post(
            "/api/auth/verify-code",
            json={"challenge_id": c1_id, "code": wrong_code},
        )
        if attempt_num < MAX_VERIFICATION_ATTEMPTS:
            assert bad_verify.status_code == 401
        else:
            assert bad_verify.status_code == 429

    # Even the real code is now blocked once max attempts are exhausted
    locked = auth_client.post(
        "/api/auth/verify-code",
        json={"challenge_id": c1_id, "code": real_code},
    )
    assert locked.status_code == 429

    # Challenge 2: expired code is rejected
    capsys.readouterr()
    c2_resp = auth_client.post(
        "/api/auth/login",
        json={"email": "carol@example.com", "password": "CarolPassword789!"},
    )
    c2_id = c2_resp.json()["challenge_id"]
    c2_code = re.search(rf"challenge_id={re.escape(c2_id)}\):\s*(\d{{6}})", capsys.readouterr().out).group(1)

    with db_module.SessionLocal() as session:
        rec = session.query(LoginVerificationCode).filter(LoginVerificationCode.challenge_id == c2_id).one()
        rec.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        session.commit()

    expired = auth_client.post(
        "/api/auth/verify-code",
        json={"challenge_id": c2_id, "code": c2_code},
    )
    assert expired.status_code == 400
    assert "expired" in expired.json()["detail"].lower()

    # Verify UI includes the 6-digit verification step and Back to login button
    home = auth_client.get("/")
    assert home.status_code == 200
    assert "auth-verify-step" in home.text
    assert "Back to login" in home.text


def test_audit_runs_persist_for_authenticated_and_guest_users(auth_client: TestClient) -> None:
    # 1. Guest/anonymous scan records AuditRun with user_id=None
    guest_resp = auth_client.post("/api/audit-sample")
    assert guest_resp.status_code == 200
    guest_data = guest_resp.json()
    assert "run_id" in guest_data
    assert "posture" in guest_data

    # 2. Register and run authenticated snippet + sample scans
    reg = auth_client.post(
        "/api/auth/register",
        json={"email": "bob@example.com", "password": "SecurePassword456!"},
    )
    assert reg.status_code == 201

    snippet_resp = auth_client.post(
        "/api/audit-upload",
        data={
            "code": "API_KEY = 'sk-test-auth-history-1234567890'\nDEBUG = True\n",
            "filename": "config.py",
        },
    )
    assert snippet_resp.status_code == 200
    sample_resp = auth_client.post("/api/audit-sample")
    assert sample_resp.status_code == 200

    me = auth_client.get("/api/auth/me")
    assert me.status_code == 200
    runs = me.json()["recent_runs"]
    assert len(runs) == 2
    assert runs[0]["target_label"] == "fixtures/sample_vuln_app"
    assert runs[0]["confirmed_count"] >= 4
    assert runs[0]["rejected_count"] >= 1
    assert runs[1]["target_label"] == "snippet:config.py"

    # Verify DB rows directly via SQLAlchemy Session
    with db_module.SessionLocal() as session:
        user = session.query(User).filter(User.email == "bob@example.com").one()
        all_runs = session.query(AuditRun).order_by(AuditRun.id.asc()).all()
        assert len(all_runs) == 3
        assert all_runs[0].user_id is None
        assert all_runs[1].user_id == user.id
        assert all_runs[2].user_id == user.id


def test_verification_code_uses_resend_https_api_when_configured(
    auth_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json
    import urllib.request

    sent_requests: list[dict[str, object]] = []

    class _DummyResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self) -> bytes:
            return b'{"id":"email_123"}'

    def _fake_urlopen(req, timeout=10):
        sent_requests.append(
            {
                "url": req.full_url,
                "auth": req.get_header("Authorization"),
                "body": json.loads(req.data.decode("utf-8")),
            }
        )
        return _DummyResponse()

    monkeypatch.setenv("RESEND_API_KEY", "re_test_key_123")
    monkeypatch.setenv("EMAIL_FROM", "SentinelAudit <onboarding@resend.dev>")
    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    auth_client.post(
        "/api/auth/register",
        json={"email": "resend_user@example.com", "password": "ResendPass123!"},
    )
    auth_client.post("/api/auth/logout")

    resp = auth_client.post(
        "/api/auth/login",
        json={"email": "resend_user@example.com", "password": "ResendPass123!"},
    )
    assert resp.status_code == 200
    assert resp.json()["verification_required"] is True
    assert len(sent_requests) == 1
    assert sent_requests[0]["url"] == "https://api.resend.com/emails"
    assert sent_requests[0]["auth"] == "Bearer re_test_key_123"
    body = sent_requests[0]["body"]
    assert isinstance(body, dict)
    assert body["to"] == ["resend_user@example.com"]
    assert "6-digit verification code" in str(body["subject"])
