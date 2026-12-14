"""Tests for tiered .zip upload limits (10 MB Free vs 100 MB Pro) and billing upgrade."""

from __future__ import annotations

import hmac
import io
import zipfile
from pathlib import Path
from typing import Generator

import pytest
from fastapi.testclient import TestClient

import db as db_module
from app import FREE_MAX_UPLOAD_BYTES, PRO_MAX_UPLOAD_BYTES, app
from models import AuditRun, User


@pytest.fixture()
def tier_client(tmp_path: Path) -> Generator[TestClient, None, None]:
    """Provide a TestClient backed by an isolated temporary SQLite database."""
    test_db_path = tmp_path / "paid_tier.db"
    db_module.configure_database(f"sqlite:///{test_db_path.as_posix()}")
    with TestClient(app) as client:
        yield client
    db_module.engine.dispose()


def _build_large_stored_zip(target_min_bytes: int) -> bytes:
    """Build a valid ZIP_STORED archive larger than target_min_bytes with real audit targets."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(
            "service/app.py",
            (
                "import sqlite3\n"
                "from flask import Flask, request\n"
                "app = Flask(__name__)\n"
                "API_KEY = 'sk-test-pro-tier-secret-1234567890'\n"
                "@app.get('/api/search')\n"
                "def search():\n"
                "    q = request.args.get('q', '')\n"
                "    conn = sqlite3.connect(':memory:')\n"
                "    conn.execute(f\"SELECT * FROM items WHERE name = '{q}'\")\n"
                "    return 'ok'\n"
            ),
        )
        chunk_text = ("# benign padding line for large archive upload test\n" * 16000).encode("utf-8")
        idx = 0
        while buf.tell() < target_min_bytes:
            zf.writestr(f"service/data/chunk_{idx:03d}.txt", chunk_text)
            idx += 1
    data = buf.getvalue()
    assert len(data) > target_min_bytes
    return data


def test_free_tier_rejects_over_10mb_and_requires_auth_to_upgrade(tier_client: TestClient) -> None:
    large_zip = _build_large_stored_zip(FREE_MAX_UPLOAD_BYTES + 512 * 1024)

    # Guest upload > 10 MB returns 413 with upgrade_required=True
    guest_resp = tier_client.post(
        "/api/audit-upload",
        files={"file": ("large_guest.zip", large_zip, "application/zip")},
    )
    assert guest_resp.status_code == 413
    guest_body = guest_resp.json()
    assert guest_body["upgrade_required"] is True
    assert guest_body["max_upload_bytes"] == FREE_MAX_UPLOAD_BYTES
    assert guest_body["pro_max_upload_bytes"] == PRO_MAX_UPLOAD_BYTES

    # Unauthenticated upgrade is rejected with 401
    unauth_upgrade = tier_client.post("/api/billing/upgrade", json={})
    assert unauth_upgrade.status_code == 401


def test_upgrade_to_pro_allows_large_zip_audit(tier_client: TestClient) -> None:
    reg = tier_client.post(
        "/api/auth/register",
        json={"email": "pro_user@example.com", "password": "ProUserPassword123!"},
    )
    assert reg.status_code == 201
    assert reg.json()["plan"] == "free"

    large_zip = _build_large_stored_zip(FREE_MAX_UPLOAD_BYTES + 1024 * 1024)

    # Free user > 10 MB is rejected
    free_resp = tier_client.post(
        "/api/audit-upload",
        files={"file": ("big_repo.zip", large_zip, "application/zip")},
    )
    assert free_resp.status_code == 413
    assert free_resp.json()["upgrade_required"] is True

    # Upgrade authenticated user to Pro (dev/demo mode when no webhook secret is set)
    up_resp = tier_client.post("/api/billing/upgrade", json={})
    assert up_resp.status_code == 200
    up_data = up_resp.json()
    assert up_data["plan"] == "pro"
    assert up_data["limits"]["max_upload_mb"] == 100

    # Verify DB persisted plan="pro" and /api/auth/me reflects it
    me = tier_client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["plan"] == "pro"
    assert me.json()["limits"]["max_upload_bytes"] == PRO_MAX_UPLOAD_BYTES

    # Pro user can now upload and audit the >10 MB .zip archive
    pro_resp = tier_client.post(
        "/api/audit-upload",
        files={"file": ("big_repo.zip", large_zip, "application/zip")},
    )
    assert pro_resp.status_code == 200
    pro_data = pro_resp.json()
    assert pro_data["summary"]["confirmed"] >= 2
    assert pro_data["coverage"]["total_files"] >= 10

    with db_module.SessionLocal() as session:
        user = session.query(User).filter(User.email == "pro_user@example.com").one()
        assert user.plan == "pro"
        runs = session.query(AuditRun).filter(AuditRun.user_id == user.id).all()
        assert len(runs) == 1
        assert runs[0].target_label == "upload:big_repo.zip"


def test_pro_tier_still_blocks_zip_slip_and_enforces_webhook_secret_when_set(
    tier_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reg = tier_client.post(
        "/api/auth/register",
        json={"email": "webhook@example.com", "password": "WebhookPass123!"},
    )
    assert reg.status_code == 201
    user_id = reg.json()["id"]

    monkeypatch.setenv("BILLING_WEBHOOK_SECRET", "top-secret-webhook-key")
    missing_sig = tier_client.post("/api/billing/upgrade", json={})
    assert missing_sig.status_code == 402

    valid_sig = hmac.new(
        b"top-secret-webhook-key",
        f"{user_id}:webhook@example.com:pro".encode("utf-8"),
        "sha256",
    ).hexdigest()
    ok_upgrade = tier_client.post(
        "/api/billing/upgrade",
        json={"webhook_signature": valid_sig},
    )
    assert ok_upgrade.status_code == 200
    assert ok_upgrade.json()["mode"] == "verified_webhook"

    # Zip Slip remains blocked on Pro tier
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../outside.py", "print('x')\n")
    slip = tier_client.post(
        "/api/audit-upload",
        files={"file": ("slip.zip", buf.getvalue(), "application/zip")},
    )
    assert slip.status_code == 400
