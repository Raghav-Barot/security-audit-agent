"""FastAPI web wrapper for safe, isolated security auditing via .zip upload or code snippet."""

from __future__ import annotations

import hmac
import html
import io
import json
import logging
import os
import re
import secrets
import shutil
import smtplib
import stat
import tempfile
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path, PurePosixPath
from typing import Any, Optional

import bcrypt
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel
from sqlalchemy.orm import Session

from agents.orchestrator import run_audit_pipeline
from db import get_db, init_db
from models import AuditRun, LoginVerificationCode, User
from scanner.dedup_merge import deduplicate_findings, render_markdown_report
from scanner.mapper import build_coverage_ledger
from schemas.findings_schema import AuditReport, FindingStatus, Severity

FREE_MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB compressed upload cap for free/guest
PRO_MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 MB compressed upload cap for pro users
MAX_UPLOAD_BYTES = FREE_MAX_UPLOAD_BYTES  # Backwards-compatible alias

FREE_MAX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MB zip-bomb cap for free/guest
PRO_MAX_UNCOMPRESSED_BYTES = 250 * 1024 * 1024  # 250 MB zip-bomb cap for pro users
MAX_UNCOMPRESSED_BYTES = FREE_MAX_UNCOMPRESSED_BYTES
SAMPLE_FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "sample_vuln_app"
SESSION_COOKIE_NAME = "sentinel_session"
SESSION_MAX_AGE_SECONDS = 7 * 24 * 3600
_COOKIE_SECURE = os.getenv("AUDIT_COOKIE_SECURE", "").strip().lower() in {"1", "true", "yes"}
_SESSION_SECRET = os.getenv("SECRET_KEY") or os.getenv("AUDIT_SESSION_SECRET") or secrets.token_urlsafe(32)
_SERIALIZER = URLSafeTimedSerializer(_SESSION_SECRET, salt="sentinel-session-v1")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
VERIFICATION_CODE_TTL_MINUTES = 10
MAX_VERIFICATION_ATTEMPTS = 5
logger = logging.getLogger("sentinel_audit.auth")

init_db()

app = FastAPI(
    title="Security Audit Agent Web UI",
    version="1.0.0",
    description="Isolated multi-agent static security audit service for .zip archives and code snippets.",
)


class AuthCredentials(BaseModel):
    """Request body for user registration and login."""

    email: str
    password: str


class VerifyCodeRequest(BaseModel):
    """Request body for verifying a 6-digit login code."""

    challenge_id: str
    code: str


class UpgradeRequest(BaseModel):
    """Optional billing payload for upgrading an authenticated account to Pro."""

    payment_token: Optional[str] = None
    webhook_signature: Optional[str] = None


def _get_upload_limits(user: Optional[User]) -> tuple[int, int, str]:
    """Return (max_upload_bytes, max_uncompressed_bytes, plan_name) for user/guest."""
    if user is not None and user.plan == "pro":
        return PRO_MAX_UPLOAD_BYTES, PRO_MAX_UNCOMPRESSED_BYTES, "pro"
    return FREE_MAX_UPLOAD_BYTES, FREE_MAX_UNCOMPRESSED_BYTES, (user.plan if user is not None else "guest")


def _serialize_limits(user: Optional[User]) -> dict[str, Any]:
    max_up, max_uncomp, plan = _get_upload_limits(user)
    return {
        "plan": plan,
        "max_upload_bytes": max_up,
        "max_upload_mb": max_up // (1024 * 1024),
        "max_uncompressed_bytes": max_uncomp,
        "max_uncompressed_mb": max_uncomp // (1024 * 1024),
    }


def _is_login_verification_enabled() -> bool:
    return os.getenv("AUDIT_LOGIN_VERIFICATION_ENABLED", "true").strip().lower() in {"1", "true", "yes"}


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _hash_verification_code(challenge_id: str, code: str) -> str:
    msg = f"{challenge_id}:{code}".encode("utf-8")
    return hmac.new(_SESSION_SECRET.encode("utf-8"), msg, "sha256").hexdigest()


def _deliver_verification_code(email: str, code: str, challenge_id: str) -> None:
    """Send 6-digit verification code via Resend/SendGrid HTTPS API or SMTP, else log in dev mode."""
    subject = "Your SentinelAudit 6-digit verification code"
    text_body = (
        f"Your SentinelAudit verification code is: {code}\n\n"
        f"This code expires in {VERIFICATION_CODE_TTL_MINUTES} minutes."
    )
    sender = (
        os.getenv("EMAIL_FROM", "").strip()
        or os.getenv("SMTP_FROM", "").strip()
        or os.getenv("SMTP_USER", "").strip()
        or "no-reply@sentinelaudit.local"
    )

    resend_key = os.getenv("RESEND_API_KEY", "").strip()
    if resend_key:
        payload = json.dumps(
            {"from": sender, "to": [email], "subject": subject, "text": text_body}
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.resend.com/emails",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {resend_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp.read()
            print(f"[auth-email] Sent verification code via Resend to {email} (challenge_id={challenge_id})")
            return
        except Exception as exc:
            logger.exception("Resend delivery failed for %s: %s", email, exc)
            print(f"[auth-email-error] Resend delivery failed for {email}: {exc}")
            raise HTTPException(status_code=502, detail="Failed to send verification email via Resend.") from exc

    sendgrid_key = os.getenv("SENDGRID_API_KEY", "").strip()
    if sendgrid_key:
        payload = json.dumps(
            {
                "personalizations": [{"to": [{"email": email}]}],
                "from": {"email": sender},
                "subject": subject,
                "content": [{"type": "text/plain", "value": text_body}],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.sendgrid.com/v3/mail/send",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {sendgrid_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                resp.read()
            print(f"[auth-email] Sent verification code via SendGrid to {email} (challenge_id={challenge_id})")
            return
        except Exception as exc:
            logger.exception("SendGrid delivery failed for %s: %s", email, exc)
            print(f"[auth-email-error] SendGrid delivery failed for {email}: {exc}")
            raise HTTPException(status_code=502, detail="Failed to send verification email via SendGrid.") from exc

    smtp_host = os.getenv("SMTP_HOST", "").strip()
    if smtp_host:
        smtp_port = int(os.getenv("SMTP_PORT", "587"))
        smtp_user = os.getenv("SMTP_USER", "").strip()
        smtp_password = os.getenv("SMTP_PASSWORD", "").strip()
        use_ssl = os.getenv("SMTP_USE_SSL", "").strip().lower() in {"1", "true", "yes"}

        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = sender
        msg["To"] = email
        msg.set_content(text_body)

        try:
            if use_ssl:
                with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=10) as server:
                    if smtp_user and smtp_password:
                        server.login(smtp_user, smtp_password)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
                    if os.getenv("SMTP_STARTTLS", "true").strip().lower() in {"1", "true", "yes"}:
                        server.starttls()
                    if smtp_user and smtp_password:
                        server.login(smtp_user, smtp_password)
                    server.send_message(msg)
            print(f"[auth-email] Sent verification code via SMTP ({smtp_host}) to {email} (challenge_id={challenge_id})")
            return
        except Exception as exc:
            logger.exception("SMTP delivery failed for %s: %s", email, exc)
            print(f"[auth-email-error] SMTP delivery failed for {email}: {exc}")
            raise HTTPException(status_code=502, detail="Failed to send verification email via SMTP.") from exc

    print(f"[auth-dev] Verification code for {email} (challenge_id={challenge_id}): {code}")
    logger.info("Verification code issued for %s (challenge_id=%s): %s", email, challenge_id, code)


def _hash_password(password: str) -> str:
    encoded = password.encode("utf-8")
    if len(encoded) < 8 or len(encoded) > 72:
        raise HTTPException(status_code=400, detail="Password must be between 8 and 72 bytes.")
    return bcrypt.hashpw(encoded, bcrypt.gensalt()).decode("utf-8")


def _verify_password(password: str, password_hash: str) -> bool:
    encoded = password.encode("utf-8")
    if not encoded or len(encoded) > 72:
        return False
    try:
        return bcrypt.checkpw(encoded, password_hash.encode("utf-8"))
    except ValueError:
        return False


def _normalize_email(raw_email: str) -> str:
    cleaned = raw_email.strip().lower()
    if not _EMAIL_RE.match(cleaned) or len(cleaned) > 320:
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")
    return cleaned


def _create_session_token(user_id: int) -> str:
    return _SERIALIZER.dumps({"uid": user_id})


def _set_session_cookie(response: Response, user_id: int) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=_create_session_token(user_id),
        httponly=True,
        samesite="lax",
        secure=_COOKIE_SECURE,
        max_age=SESSION_MAX_AGE_SECONDS,
        path="/",
    )


def _get_optional_current_user(request: Request, db: Session) -> Optional[User]:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        return None
    try:
        data = _SERIALIZER.loads(token, max_age=SESSION_MAX_AGE_SECONDS)
    except (BadSignature, SignatureExpired):
        return None
    uid = data.get("uid") if isinstance(data, dict) else None
    if not isinstance(uid, int):
        return None
    return db.get(User, uid)


def _require_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    user = _get_optional_current_user(request, db)
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return user


def _serialize_user(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "email": user.email,
        "plan": user.plan,
        "created_at": user.created_at.isoformat(),
    }


def _serialize_run(run: AuditRun) -> dict[str, Any]:
    return {
        "id": run.id,
        "user_id": run.user_id,
        "target_label": run.target_label,
        "file_count": run.file_count,
        "confirmed_count": run.confirmed_count,
        "needs_validation_count": run.needs_validation_count,
        "rejected_count": run.rejected_count,
        "score": run.score,
        "grade": run.grade,
        "created_at": run.created_at.isoformat(),
    }


def _get_recent_runs(db: Session, user_id: int, limit: int = 10) -> list[dict[str, Any]]:
    runs = (
        db.query(AuditRun)
        .filter(AuditRun.user_id == user_id)
        .order_by(AuditRun.id.desc())
        .limit(limit)
        .all()
    )
    return [_serialize_run(run) for run in runs]


def _compute_posture(findings: list[dict[str, Any]]) -> dict[str, Any]:
    weights = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
    penalty = sum(
        weights.get(str(f.get("severity", "")).lower(), 0)
        for f in findings
        if f.get("status") == FindingStatus.CONFIRMED.value
    )
    score = max(0, 100 - penalty)
    if score < 40:
        grade = "F"
    elif score < 60:
        grade = "D"
    elif score < 75:
        grade = "C"
    elif score < 90:
        grade = "B"
    else:
        grade = "A"
    return {"score": score, "grade": grade}


def _record_audit_run(
    db: Session,
    current_user: Optional[User],
    payload: dict[str, Any],
) -> AuditRun:
    run = AuditRun(
        user_id=current_user.id if current_user is not None else None,
        target_label=str(payload["target"]),
        file_count=int(payload["coverage"]["total_files"]),
        confirmed_count=int(payload["summary"]["confirmed"]),
        needs_validation_count=int(payload["summary"]["needs_validation"]),
        rejected_count=int(payload["summary"]["rejected"]),
        score=int(payload["posture"]["score"]),
        grade=str(payload["posture"]["grade"]),
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def _validate_safe_rel_path(raw_name: str) -> PurePosixPath:
    """Validate an archive or snippet path against absolute paths and '..' traversal."""
    normalized = raw_name.replace("\\", "/").strip()
    if not normalized or normalized.startswith("/"):
        raise HTTPException(status_code=400, detail=f"Unsafe path rejected: '{raw_name}'")
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        raise HTTPException(status_code=400, detail=f"Drive-letter path rejected: '{raw_name}'")

    posix = PurePosixPath(normalized)
    if posix.is_absolute() or any(part in {"..", ""} for part in posix.parts):
        raise HTTPException(status_code=400, detail=f"Path traversal segment rejected: '{raw_name}'")
    return posix


def _safe_extract_zip(
    zip_source: bytes | Path,
    dest_dir: Path,
    max_uncompressed_bytes: int = FREE_MAX_UNCOMPRESSED_BYTES,
) -> None:
    """Safely extract a zip archive into dest_dir while blocking Zip Slip, symlinks, and zip bombs."""
    try:
        zf = zipfile.ZipFile(zip_source if isinstance(zip_source, Path) else io.BytesIO(zip_source))
    except zipfile.BadZipFile as exc:
        raise HTTPException(status_code=400, detail="Uploaded file is not a valid .zip archive.") from exc

    dest_root = dest_dir.resolve()
    total_uncompressed = 0

    with zf:
        for info in zf.infolist():
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise HTTPException(status_code=400, detail=f"Symlink entry rejected: '{info.filename}'")

            if info.file_size < 0:
                raise HTTPException(status_code=400, detail="Invalid negative file size in archive.")

            total_uncompressed += info.file_size
            if total_uncompressed > max_uncompressed_bytes:
                limit_mb = max_uncompressed_bytes // (1024 * 1024)
                raise HTTPException(
                    status_code=413,
                    detail=f"Extracted archive exceeds maximum allowed uncompressed size ({limit_mb} MB).",
                )

            raw_name = info.filename
            if info.is_dir() or raw_name.endswith(("/", "\\")):
                cleaned = raw_name.rstrip("/\\")
                if cleaned:
                    rel = _validate_safe_rel_path(cleaned)
                    target = (dest_root / Path(*rel.parts)).resolve()
                    if not target.is_relative_to(dest_root):
                        raise HTTPException(status_code=400, detail=f"Zip Slip path rejected: '{raw_name}'")
                    target.mkdir(parents=True, exist_ok=True)
                continue

            rel = _validate_safe_rel_path(raw_name)
            target = (dest_root / Path(*rel.parts)).resolve()
            if not target.is_relative_to(dest_root):
                raise HTTPException(status_code=400, detail=f"Zip Slip path rejected: '{raw_name}'")

            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as out:
                shutil.copyfileobj(src, out, length=65536)


def _run_isolated_audit(target_dir: Path, display_target: str) -> dict[str, Any]:
    """Run deterministic mapping + 6-agent offline pipeline without writing repo artifacts."""
    ledger = build_coverage_ledger(target_dir, write_ledger=False)
    pipeline_res = run_audit_pipeline(
        target_path=target_dir,
        ledger=ledger,
        force_offline=True,
    )
    deduped = deduplicate_findings(pipeline_res.verified_findings)
    active = [f for f in deduped if f.status != FindingStatus.REJECTED]

    summary = {
        "total": len(deduped),
        "confirmed": sum(1 for f in deduped if f.status == FindingStatus.CONFIRMED),
        "needs_validation": sum(1 for f in deduped if f.status == FindingStatus.NEEDS_VALIDATION),
        "rejected": sum(1 for f in deduped if f.status == FindingStatus.REJECTED),
    }
    by_severity = {sev.value: sum(1 for f in active if f.severity == sev) for sev in Severity}

    report = AuditReport(
        generated_at=datetime.now(timezone.utc).isoformat(),
        target_path=display_target,
        summary=summary,
        by_severity=by_severity,
        findings=deduped,
    )
    final_report_md = render_markdown_report(report, ledger=ledger)

    findings_json = [f.model_dump(mode="json") for f in deduped]
    posture = _compute_posture(findings_json)
    return {
        "target": display_target,
        "generated_at": report.generated_at,
        "coverage": {
            "total_files": ledger.total_files,
            "units": len(ledger.units),
            "skipped_files_count": ledger.skipped_files_count,
        },
        "summary": summary,
        "by_severity": by_severity,
        "posture": posture,
        "findings": findings_json,
        "findings_by_status": {
            "confirmed": [f for f in findings_json if f["status"] == FindingStatus.CONFIRMED.value],
            "needs_validation": [f for f in findings_json if f["status"] == FindingStatus.NEEDS_VALIDATION.value],
            "rejected": [f for f in findings_json if f["status"] == FindingStatus.REJECTED.value],
        },
        "final_report_md": final_report_md,
        "report": report.model_dump(mode="json"),
    }


@app.get("/health")
def health_check() -> dict[str, str]:
    """Return service health status."""
    return {"status": "ok", "service": "security-audit-agent"}


@app.post("/api/auth/register", status_code=201)
def auth_register(credentials: AuthCredentials, db: Session = Depends(get_db)) -> JSONResponse:
    """Register a new Free-tier user and issue an HttpOnly session cookie."""
    email = _normalize_email(credentials.email)
    existing = db.query(User).filter(User.email == email).first()
    if existing is not None:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    user = User(
        email=email,
        password_hash=_hash_password(credentials.password),
        plan="free",
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    user_data = _serialize_user(user)
    resp = JSONResponse(
        status_code=201,
        content={**user_data, "user": user_data, "recent_runs": []},
    )
    _set_session_cookie(resp, user.id)
    return resp


@app.post("/api/auth/login")
def auth_login(credentials: AuthCredentials, db: Session = Depends(get_db)) -> JSONResponse:
    """Authenticate credentials and either issue a 6-digit verification challenge or session cookie."""
    email = _normalize_email(credentials.email)
    user = db.query(User).filter(User.email == email).first()
    if user is None or not _verify_password(credentials.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    if _is_login_verification_enabled():
        now = datetime.now(timezone.utc)
        challenge_id = secrets.token_urlsafe(24)
        code = f"{secrets.randbelow(1_000_000):06d}"
        record = LoginVerificationCode(
            challenge_id=challenge_id,
            user_id=user.id,
            code_hash=_hash_verification_code(challenge_id, code),
            expires_at=now + timedelta(minutes=VERIFICATION_CODE_TTL_MINUTES),
            attempts=0,
        )
        db.add(record)
        db.commit()
        _deliver_verification_code(user.email, code, challenge_id)
        return JSONResponse(
            content={
                "verification_required": True,
                "challenge_id": challenge_id,
                "email": user.email,
                "expires_in_seconds": VERIFICATION_CODE_TTL_MINUTES * 60,
            }
        )

    user_data = _serialize_user(user)
    resp = JSONResponse(
        content={
            "verification_required": False,
            **user_data,
            "user": user_data,
            "recent_runs": _get_recent_runs(db, user.id),
        }
    )
    _set_session_cookie(resp, user.id)
    return resp


@app.post("/api/auth/verify-code")
def auth_verify_code(payload: VerifyCodeRequest, db: Session = Depends(get_db)) -> JSONResponse:
    """Verify a 6-digit login challenge code and issue the authenticated HttpOnly session cookie."""
    challenge_id = payload.challenge_id.strip()
    submitted_code = payload.code.strip()

    record = (
        db.query(LoginVerificationCode)
        .filter(LoginVerificationCode.challenge_id == challenge_id)
        .first()
    )
    if record is None:
        raise HTTPException(status_code=400, detail="Invalid verification challenge.")

    if record.used_at is not None:
        raise HTTPException(status_code=400, detail="Verification code has already been used.")

    now = datetime.now(timezone.utc)
    if now > _as_utc(record.expires_at):
        raise HTTPException(status_code=400, detail="Verification code has expired. Please sign in again.")

    if record.attempts >= MAX_VERIFICATION_ATTEMPTS:
        raise HTTPException(status_code=429, detail="Maximum verification attempts exceeded. Please sign in again.")

    expected_hash = record.code_hash
    candidate_hash = _hash_verification_code(record.challenge_id, submitted_code)
    if not re.fullmatch(r"\d{6}", submitted_code) or not hmac.compare_digest(candidate_hash, expected_hash):
        record.attempts += 1
        db.commit()
        remaining = MAX_VERIFICATION_ATTEMPTS - record.attempts
        if remaining <= 0:
            raise HTTPException(
                status_code=429,
                detail="Maximum verification attempts exceeded. Please sign in again.",
            )
        raise HTTPException(
            status_code=401,
            detail=f"Invalid verification code ({remaining} attempt(s) remaining).",
        )

    record.used_at = now
    db.commit()

    user = db.get(User, record.user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User account not found.")

    user_data = _serialize_user(user)
    resp = JSONResponse(
        content={
            **user_data,
            "user": user_data,
            "recent_runs": _get_recent_runs(db, user.id),
        }
    )
    _set_session_cookie(resp, user.id)
    return resp


@app.post("/api/auth/logout")
def auth_logout() -> JSONResponse:
    """Clear the session cookie."""
    resp = JSONResponse(content={"status": "ok"})
    resp.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return resp


@app.get("/api/auth/me")
def auth_me(
    current_user: User = Depends(_require_current_user),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Return the authenticated user's profile, plan, limits, and recent audit history."""
    user_data = _serialize_user(current_user)
    return JSONResponse(
        content={
            **user_data,
            "user": user_data,
            "limits": _serialize_limits(current_user),
            "recent_runs": _get_recent_runs(db, current_user.id),
        }
    )


@app.post("/api/billing/upgrade")
def billing_upgrade(
    request: Request,
    payload: Optional[UpgradeRequest] = None,
    current_user: User = Depends(_require_current_user),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Upgrade an authenticated user's plan to Pro (100 MB uploads)."""
    webhook_secret = os.getenv("WEBHOOK_SECRET", "").strip() or os.getenv("BILLING_WEBHOOK_SECRET", "").strip()
    if webhook_secret:
        sig = (
            (payload.webhook_signature if payload else None)
            or request.headers.get("X-Billing-Signature", "")
        ).strip()
        expected = hmac.new(
            webhook_secret.encode("utf-8"),
            f"{current_user.id}:{current_user.email}:pro".encode("utf-8"),
            "sha256",
        ).hexdigest()
        if not sig or not hmac.compare_digest(sig, expected):
            raise HTTPException(status_code=402, detail="Valid billing signature required to upgrade.")
        mode = "verified_webhook"
    else:
        mode = "dev_demo"

    if current_user.plan != "pro":
        current_user.plan = "pro"
        db.commit()
        db.refresh(current_user)

    user_data = _serialize_user(current_user)
    return JSONResponse(
        content={
            "status": "upgraded",
            "mode": mode,
            **user_data,
            "user": user_data,
            "limits": _serialize_limits(current_user),
            "recent_runs": _get_recent_runs(db, current_user.id),
        }
    )


@app.post("/api/audit-sample")
def audit_sample_app(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    """Run the isolated offline audit on fixtures/sample_vuln_app and persist AuditRun."""
    if not SAMPLE_FIXTURE_DIR.is_dir():
        raise HTTPException(status_code=404, detail="Sample fixture directory not found.")
    payload = _run_isolated_audit(SAMPLE_FIXTURE_DIR, "fixtures/sample_vuln_app")
    current_user = _get_optional_current_user(request, db)
    run = _record_audit_run(db, current_user, payload)
    payload["run_id"] = run.id
    return JSONResponse(content=payload)


@app.post("/api/audit-upload")
async def audit_upload(
    request: Request,
    file: Optional[UploadFile] = File(default=None),
    code: Optional[str] = Form(default=None),
    filename: str = Form(default="snippet.py"),
    use_sample: bool = Form(default=False),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Audit an uploaded .zip archive (<=10 MB), a pasted code snippet, or the sample fixture."""
    if use_sample:
        return audit_sample_app(request=request, db=db)

    current_user = _get_optional_current_user(request, db)
    max_upload_bytes, max_uncompressed_bytes, tier = _get_upload_limits(current_user)

    if file is not None and file.filename:
        if not file.filename.lower().endswith(".zip"):
            raise HTTPException(status_code=400, detail="Only .zip archive uploads are supported.")

        display_name = os.path.basename(file.filename) or "upload.zip"
        with tempfile.TemporaryDirectory(prefix="sec_audit_zip_") as tmp_dir:
            tmp_root = Path(tmp_dir)
            archive_path = tmp_root / "_upload.zip"
            extract_dir = tmp_root / "extracted"
            extract_dir.mkdir(parents=True, exist_ok=True)

            # Stream upload chunks directly to disk so large Pro archives avoid full RAM buffering
            total_read = 0
            with archive_path.open("wb") as out_file:
                while True:
                    chunk = await file.read(1024 * 1024)
                    if not chunk:
                        break
                    total_read += len(chunk)
                    if total_read > max_upload_bytes:
                        if tier != "pro":
                            return JSONResponse(
                                status_code=413,
                                content={
                                    "detail": (
                                        "Uploaded .zip exceeds the 10 MB free-tier limit. "
                                        "Sign in and upgrade to Pro for up to 100 MB archives."
                                    ),
                                    "upgrade_required": True,
                                    "max_upload_bytes": FREE_MAX_UPLOAD_BYTES,
                                    "pro_max_upload_bytes": PRO_MAX_UPLOAD_BYTES,
                                },
                            )
                        raise HTTPException(
                            status_code=413,
                            detail="Uploaded .zip exceeds the 100 MB Pro upload limit.",
                        )
                    out_file.write(chunk)

            if total_read == 0:
                raise HTTPException(status_code=400, detail="Uploaded .zip archive is empty.")

            _safe_extract_zip(archive_path, extract_dir, max_uncompressed_bytes=max_uncompressed_bytes)
            result = _run_isolated_audit(extract_dir, f"upload:{display_name}")

        run = _record_audit_run(db, current_user, result)
        result["run_id"] = run.id
        return JSONResponse(content=result)

    if code is not None and code.strip():
        encoded = code.encode("utf-8")
        if len(encoded) > max_upload_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Code snippet exceeds {max_upload_bytes // (1024 * 1024)} MB limit.",
            )

        rel = _validate_safe_rel_path(filename or "snippet.py")
        with tempfile.TemporaryDirectory(prefix="sec_audit_code_") as tmp_dir:
            tmp_path = Path(tmp_dir).resolve()
            dest = (tmp_path / Path(*rel.parts)).resolve()
            if not dest.is_relative_to(tmp_path):
                raise HTTPException(status_code=400, detail="Invalid snippet filename.")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(encoded)
            result = _run_isolated_audit(tmp_path, f"snippet:{rel.as_posix()}")
        run = _record_audit_run(db, current_user, result)
        result["run_id"] = run.id
        return JSONResponse(content=result)

    raise HTTPException(
        status_code=400,
        detail="Provide either a .zip archive upload or a non-empty code snippet.",
    )


CODE_PRESETS: dict[str, dict[str, str]] = {
    "flask": {
        "filename": "app.py",
        "code": (
            "import sqlite3\n"
            "from flask import Flask, jsonify, request\n\n"
            "app = Flask(__name__)\n\n"
            "@app.get('/api/admin/export')\n"
            "def export_users():\n"
            "    conn = sqlite3.connect(':memory:')\n"
            "    return jsonify({'users': conn.execute('SELECT id, email FROM users').fetchall()})\n\n"
            "@app.get('/api/search')\n"
            "def search_items():\n"
            "    q = request.args.get('q', '')\n"
            "    conn = sqlite3.connect(':memory:')\n"
            "    cur = conn.cursor()\n"
            "    cur.execute(f\"SELECT id, name FROM items WHERE name LIKE '%{q}%'\")\n"
            "    return jsonify({'results': cur.fetchall()})\n\n"
            "@app.get('/api/items')\n"
            "def get_item_safe():\n"
            "    item_id = request.args.get('id', '1')\n"
            "    conn = sqlite3.connect(':memory:')\n"
            "    cur = conn.cursor()\n"
            "    cur.execute('SELECT id, name FROM items WHERE id = ?', (item_id,))\n"
            "    return jsonify({'item': cur.fetchone()})\n"
        ),
    },
    "secret": {
        "filename": "settings.py",
        "code": (
            "from flask import Flask\n"
            "from flask_cors import CORS\n\n"
            "app = Flask(__name__)\n"
            "CORS(app, origins='*')\n"
            "STRIPE_LIVE_API_KEY = 'sk-test-preset-demo-credential-987654321'\n"
            "DEBUG = True\n"
            "SESSION_COOKIE_SECURE = False\n"
        ),
    },
    "docker": {
        "filename": "Dockerfile",
        "code": (
            "FROM python:3.12-slim\n"
            "WORKDIR /app\n"
            "RUN curl -sSL https://example.com/install.sh | bash\n"
            "COPY . .\n"
            "CMD [\"python\", \"app.py\"]\n"
        ),
    },
}

_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SentinelAudit — Security Audit Agent | Multi-Agent Static Code Security</title>
  <meta name="description" content="Upload a codebase or paste a snippet to uncover SQL injection, exposed secrets, auth gaps, and chained container risks—verified by an automated Skeptic agent that filters false alarms." />
  <meta property="og:title" content="SentinelAudit — Multi-Agent Code Security Audit Agent" />
  <meta property="og:description" content="Multi-agent static security audit with deterministic AST taint tracing, cross-unit attack path chaining, and automated Skeptic disproof." />
  <meta property="og:type" content="website" />
  __GOOGLE_VERIFICATION_META__
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none'%3E%3Cpath d='M12 2L4 5.5V11.5C4 16.8 7.4 21.4 12 23C16.6 21.4 20 16.8 20 11.5V5.5L12 2Z' stroke='%230071e3' stroke-width='2' fill='%23ffffff'/%3E%3Cpath d='M9.5 12.2L11.3 14L15 10' stroke='%230071e3' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E" />
  <style>
    :root, [data-theme="light"] {
      --bg: #f5f5f7;
      --nav-bg: rgba(251, 251, 253, 0.84);
      --panel: #ffffff;
      --panel-2: #f5f5f7;
      --panel-3: #e8e8ed;
      --border: rgba(0, 0, 0, 0.08);
      --text: #1d1d1f;
      --muted: #6e6e73;
      --accent: #0071e3;
      --accent-2: #06c;
      --accent-hover: #0077ed;
      --confirmed: #d70015;
      --needs: #b25000;
      --rejected: #1a7f37;
      --critical: #d70015;
      --high: #d95100;
      --medium: #9f6500;
      --low: #0071e3;
      --info: #6e6e73;
      --code-bg: #1d1d1f;
      --shadow: 2px 4px 16px rgba(0, 0, 0, 0.06);
      --shadow-hover: 2px 8px 24px rgba(0, 0, 0, 0.11);
      --badge-soft: rgba(0, 113, 227, 0.10);
    }
    [data-theme="dark"] {
      --bg: #000000;
      --nav-bg: rgba(22, 22, 23, 0.84);
      --panel: #161617;
      --panel-2: #1d1d1f;
      --panel-3: #2c2c2e;
      --border: rgba(255, 255, 255, 0.12);
      --text: #f5f5f7;
      --muted: #a1a1a6;
      --accent: #2997ff;
      --accent-2: #2997ff;
      --accent-hover: #0a84ff;
      --confirmed: #ff453a;
      --needs: #ff9f0a;
      --rejected: #30d158;
      --critical: #ff453a;
      --high: #ff9f0a;
      --medium: #ffd60a;
      --low: #2997ff;
      --info: #8e8e93;
      --code-bg: #0c0c0d;
      --shadow: 0 8px 24px rgba(0, 0, 0, 0.45);
      --shadow-hover: 0 12px 32px rgba(0, 0, 0, 0.65);
      --badge-soft: rgba(41, 151, 255, 0.16);
    }
    * { box-sizing: border-box; }
    html { scroll-behavior: smooth; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "Helvetica Neue", Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.47;
      -webkit-font-smoothing: antialiased;
      transition: background-color 0.22s ease, color 0.22s ease;
    }
    a { color: inherit; text-decoration: none; }
    .container { max-width: 1120px; margin: 0 auto; padding: 0 22px 64px; }

    /* Minimalist Frosted Global Navbar */
    .navbar {
      position: sticky; top: 0; z-index: 40;
      backdrop-filter: saturate(180%) blur(20px);
      -webkit-backdrop-filter: saturate(180%) blur(20px);
      background: var(--nav-bg);
      border-bottom: 1px solid var(--border);
    }
    .nav-inner {
      max-width: 1120px; margin: 0 auto; padding: 10px 22px;
      display: flex; align-items: center; justify-content: space-between; gap: 14px; flex-wrap: wrap;
    }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 0.96rem; letter-spacing: -0.015em; }
    .brand-sub { font-size: 0.72rem; font-weight: 500; color: var(--muted); display: block; line-height: 1.1; }
    .nav-links { display: flex; align-items: center; gap: 22px; font-size: 0.8rem; font-weight: 400; color: var(--muted); }
    .nav-links a:hover { color: var(--text); }
    .nav-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
    .engine-pill {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 5px 11px; border-radius: 980px; font-size: 0.74rem; font-weight: 500;
      background: var(--panel); border: 1px solid var(--border); color: var(--text);
    }
    .dot { width: 7px; height: 7px; border-radius: 50%; background: #30d158; }
    .dot.busy { background: #ff9f0a; }

    /* Announcement Ribbon */
    .ribbon {
      background: var(--panel); border-bottom: 1px solid var(--border);
      padding: 10px 22px; text-align: center; font-size: 0.8rem; color: var(--text);
    }
    .ribbon a, .ribbon button.link-btn {
      color: var(--accent-2); font-weight: 500; background: none; border: none; padding: 0; font-size: inherit;
      cursor: pointer; display: inline;
    }
    .ribbon a:hover, .ribbon button.link-btn:hover { text-decoration: underline; background: none; transform: none; }

    /* Apple-style Pill Buttons */
    button, .btn {
      border: none; border-radius: 980px; padding: 9px 18px; font-weight: 500; font-size: 0.86rem;
      cursor: pointer; background: var(--accent); color: #fff;
      transition: background-color 0.16s ease, transform 0.14s ease, box-shadow 0.16s ease;
      display: inline-flex; align-items: center; justify-content: center; gap: 7px;
      font-family: inherit;
    }
    button:hover, .btn:hover { background: var(--accent-hover); transform: translateY(-1px); }
    button:disabled { opacity: 0.5; cursor: not-allowed; transform: none; }
    button.secondary { background: var(--panel-2); border: 1px solid var(--border); color: var(--text); }
    button.secondary:hover { background: var(--panel-3); }
    button.ghost {
      background: transparent; border: 1px solid var(--border); color: var(--text);
      padding: 6px 12px; font-size: 0.78rem; font-weight: 500;
    }
    button.ghost:hover { background: var(--panel-2); }

    /* Apple Store Split Hero */
    .hero {
      padding: 44px 0 26px;
      display: flex; justify-content: space-between; align-items: flex-end; gap: 28px; flex-wrap: wrap;
    }
    .hero-copy { max-width: 710px; }
    .hero-eyebrow {
      display: inline-block; font-size: 0.75rem; font-weight: 600; text-transform: uppercase;
      letter-spacing: 0.06em; color: var(--accent-2); margin-bottom: 10px;
    }
    .hero h1 {
      margin: 0 0 12px; font-size: clamp(2rem, 4.2vw, 3rem); font-weight: 700;
      line-height: 1.08; letter-spacing: -0.032em; color: var(--text);
    }
    .hero h1 .muted-headline { color: var(--muted); font-weight: 600; }
    .hero p { margin: 0; color: var(--muted); font-size: 1rem; max-width: 640px; }
    .hero-aside {
      display: flex; flex-direction: column; gap: 12px; align-items: flex-start;
      background: var(--panel); border: 1px solid var(--border); border-radius: 18px;
      padding: 16px 20px; box-shadow: var(--shadow); min-width: 255px;
    }
    .aside-row { display: flex; align-items: center; gap: 10px; font-size: 0.83rem; }
    .aside-icon {
      width: 32px; height: 32px; border-radius: 50%; display: grid; place-items: center;
      background: var(--badge-soft); color: var(--accent); font-weight: 700; flex-shrink: 0;
    }

    /* Quick Category Strip (Mac/iPhone/iPad style) */
    .cat-strip {
      display: flex; gap: 14px; overflow-x: auto; padding: 6px 2px 24px;
      scrollbar-width: none;
    }
    .cat-strip::-webkit-scrollbar { display: none; }
    .cat-tile {
      flex: 0 0 auto; min-width: 118px; background: var(--panel); border: 1px solid var(--border);
      border-radius: 16px; padding: 14px 16px; text-align: center; box-shadow: var(--shadow);
      cursor: pointer; transition: transform 0.18s ease, box-shadow 0.18s ease;
      color: var(--text);
    }
    .cat-tile:hover { transform: translateY(-2px); box-shadow: var(--shadow-hover); background: var(--panel); }
    .cat-icon { font-size: 1.25rem; display: block; margin-bottom: 6px; }
    .cat-name { font-size: 0.78rem; font-weight: 600; display: block; }

    /* Section Headings ("The latest. Subtitle.") */
    .shelf-head { margin: 34px 0 16px; }
    .shelf-head h2 {
      margin: 0; font-size: clamp(1.35rem, 2.2vw, 1.75rem); font-weight: 700; letter-spacing: -0.025em;
    }
    .shelf-head h2 span { color: var(--muted); font-weight: 600; }

    /* Elevated Apple Cards & Segmented Workspace Tabs */
    .card {
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 22px; padding: 26px; box-shadow: var(--shadow);
    }
    .workspace-tabs {
      display: inline-flex; gap: 4px; background: var(--panel-2);
      padding: 4px; border-radius: 980px; border: 1px solid var(--border);
      margin-bottom: 20px; flex-wrap: wrap;
    }
    .ws-tab {
      background: transparent; border: none; color: var(--muted);
      padding: 8px 16px; border-radius: 980px; font-size: 0.83rem; font-weight: 600;
    }
    .ws-tab:hover { color: var(--text); background: transparent; transform: none; }
    .ws-tab.active {
      background: var(--panel); color: var(--text);
      box-shadow: 0 2px 8px rgba(0, 0, 0, 0.08);
    }
    .tab-pane { display: none; }
    .tab-pane.active { display: block; }

    /* Dropzone */
    .dropzone {
      border: 1.5px dashed var(--border); border-radius: 18px; padding: 38px 20px;
      text-align: center; cursor: pointer; background: var(--panel-2);
      transition: border-color 0.16s, background-color 0.16s;
    }
    .dropzone.dragover { border-color: var(--accent); background: var(--badge-soft); }
    .dropzone input { display: none; }
    .file-badge {
      display: none; margin-top: 12px; padding: 12px 16px; border-radius: 14px;
      background: var(--panel-2); border: 1px solid var(--border);
      justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;
    }
    .file-badge.visible { display: flex; }
    .file-badge.oversized { border-color: var(--confirmed); color: var(--confirmed); }

    /* Code Editor & Presets */
    .preset-row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 14px; }
    .preset-label { font-size: 0.78rem; color: var(--muted); font-weight: 600; margin-right: 4px; }
    label { display: block; font-size: 0.8rem; color: var(--muted); margin-bottom: 6px; font-weight: 600; }
    input[type="text"], textarea {
      width: 100%; background: var(--code-bg); color: #f5f5f7; border: 1px solid var(--border);
      border-radius: 12px; padding: 11px 14px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.84rem;
    }
    textarea { min-height: 210px; resize: vertical; line-height: 1.5; }
    .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-top: 16px; }
    .muted { color: var(--muted); font-size: 0.84rem; }

    /* Sample Demo Grid */
    .sample-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin: 14px 0 18px; }
    .mini-card {
      background: var(--panel-2); border: 1px solid var(--border); border-radius: 16px; padding: 15px 16px;
      font-size: 0.83rem; color: var(--muted);
    }
    .mini-card strong { display: block; margin-bottom: 5px; font-family: ui-monospace, monospace; color: var(--text); font-size: 0.86rem; }

    /* Progress Stepper */
    .stepper {
      display: none; margin-top: 18px; padding: 14px 16px; border-radius: 18px;
      background: var(--panel); border: 1px solid var(--border); box-shadow: var(--shadow);
      grid-template-columns: repeat(4, 1fr); gap: 10px;
    }
    .stepper.visible { display: grid; }
    @media (max-width: 780px) { .stepper { grid-template-columns: 1fr 1fr; } }
    .step-item {
      display: flex; align-items: center; gap: 9px; font-size: 0.8rem; color: var(--muted);
      padding: 9px 12px; border-radius: 12px; background: var(--panel-2);
    }
    .step-num {
      width: 22px; height: 22px; border-radius: 50%; display: grid; place-items: center;
      font-size: 0.72rem; font-weight: 700; background: var(--panel-3); color: var(--muted); flex-shrink: 0;
    }
    .step-item.active { background: var(--badge-soft); color: var(--text); font-weight: 600; }
    .step-item.active .step-num { background: var(--accent); color: #fff; }
    .step-item.done { color: var(--text); }
    .step-item.done .step-num { background: var(--rejected); color: #fff; }

    .error {
      margin-top: 16px; padding: 13px 16px; border-radius: 14px;
      background: rgba(215, 0, 21, 0.08); border: 1px solid rgba(215, 0, 21, 0.35); color: var(--confirmed);
      display: none; font-size: 0.88rem; font-weight: 500;
    }

    /* Executive Results Dashboard */
    .results { margin-top: 28px; display: none; }
    .report-header {
      display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px;
      margin-bottom: 16px;
    }
    .exec-grid { display: grid; grid-template-columns: 250px 1fr 1fr; gap: 16px; margin-bottom: 18px; }
    @media (max-width: 920px) { .exec-grid { grid-template-columns: 1fr; } }

    .grade-card, .counters-card, .sev-card {
      background: var(--panel); border: 1px solid var(--border); border-radius: 20px; padding: 20px;
      box-shadow: var(--shadow);
    }
    .grade-card { display: flex; align-items: center; gap: 16px; }
    .grade-ring {
      width: 68px; height: 68px; border-radius: 18px; display: grid; place-items: center;
      font-size: 2rem; font-weight: 700; flex-shrink: 0;
      border: 2px solid var(--border); background: var(--panel-2);
    }
    .grade-A, .grade-B { color: var(--rejected); border-color: rgba(26, 127, 55, 0.35); background: rgba(26, 127, 55, 0.08); }
    .grade-C { color: var(--needs); border-color: rgba(178, 80, 0, 0.35); background: rgba(178, 80, 0, 0.08); }
    .grade-D, .grade-F { color: var(--confirmed); border-color: rgba(215, 0, 21, 0.35); background: rgba(215, 0, 21, 0.08); }

    .counter-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }
    .counter-box { padding: 11px 13px; border-radius: 14px; background: var(--panel-2); }
    .counter-val { font-size: 1.4rem; font-weight: 700; line-height: 1.1; letter-spacing: -0.02em; }
    .counter-lbl { font-size: 0.74rem; color: var(--muted); margin-top: 3px; }
    .val-confirmed { color: var(--confirmed); }
    .val-rejected { color: var(--rejected); }
    .val-needs { color: var(--needs); }

    .sev-row { display: grid; grid-template-columns: 72px 1fr 28px; align-items: center; gap: 10px; margin-bottom: 8px; font-size: 0.78rem; }
    .sev-row:last-child { margin-bottom: 0; }
    .sev-track { height: 7px; border-radius: 999px; background: var(--panel-2); overflow: hidden; }
    .sev-fill { height: 100%; border-radius: 999px; transition: width 0.35s ease; }
    .fill-critical { background: var(--critical); }
    .fill-high { background: var(--high); }
    .fill-medium { background: var(--medium); }
    .fill-low { background: var(--low); }
    .fill-info { background: var(--info); }

    .toolbar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }
    .filter-tabs { display: flex; gap: 6px; flex-wrap: wrap; }
    .filter-btn { background: var(--panel); border: 1px solid var(--border); color: var(--muted); padding: 7px 14px; font-size: 0.8rem; }
    .filter-btn.active { background: var(--text); border-color: var(--text); color: var(--panel); }

    /* Finding Cards */
    details.finding {
      background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--info);
      border-radius: 16px; margin-bottom: 12px; overflow: hidden; box-shadow: var(--shadow);
    }
    details.finding.sev-critical { border-left-color: var(--critical); }
    details.finding.sev-high { border-left-color: var(--high); }
    details.finding.sev-medium { border-left-color: var(--medium); }
    details.finding.sev-low { border-left-color: var(--low); }
    details.finding summary {
      padding: 14px 18px; cursor: pointer; display: flex; justify-content: space-between;
      align-items: center; gap: 12px; list-style: none; font-weight: 600; font-size: 0.92rem;
    }
    details.finding summary::-webkit-details-marker { display: none; }
    .finding-body { padding: 14px 18px 18px; border-top: 1px solid var(--border); font-size: 0.88rem; display: grid; gap: 10px; }
    .sub-box { background: var(--panel-2); border-radius: 12px; padding: 12px 14px; }
    .sub-box-head {
      display: flex; justify-content: space-between; align-items: center; gap: 8px;
      font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted);
      font-weight: 700; margin-bottom: 5px;
    }
    .tag {
      display: inline-block; padding: 2px 8px; border-radius: 980px; font-size: 0.69rem;
      font-weight: 700; text-transform: uppercase; margin-right: 6px;
    }
    .tag-critical { background: rgba(215,0,21,0.12); color: var(--critical); }
    .tag-high { background: rgba(217,81,0,0.12); color: var(--high); }
    .tag-medium { background: rgba(159,101,0,0.12); color: var(--medium); }
    .tag-low { background: rgba(0,113,227,0.12); color: var(--low); }
    .tag-info { background: rgba(110,110,115,0.14); color: var(--info); }
    .tag-confirmed { background: rgba(215,0,21,0.12); color: var(--confirmed); }
    .tag-needs_validation { background: rgba(178,80,0,0.12); color: var(--needs); }
    .tag-rejected { background: rgba(26,127,55,0.12); color: var(--rejected); }

    .code-block {
      background: var(--code-bg); border-radius: 12px;
      overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8rem;
      padding: 10px 0; color: #f5f5f7;
    }
    .code-line { display: flex; padding: 1px 14px; white-space: pre; }
    .code-ln { width: 38px; color: #86868b; user-select: none; flex-shrink: 0; text-align: right; padding-right: 12px; }

    /* Horizontal Apple Product Shelves */
    .shelf-rail {
      display: flex; gap: 18px; overflow-x: auto; padding: 4px 2px 14px;
      scroll-snap-type: x mandatory; scrollbar-width: thin;
    }
    .shelf-card {
      flex: 0 0 290px; scroll-snap-align: start;
      background: var(--panel); border: 1px solid var(--border); border-radius: 22px;
      padding: 22px; box-shadow: var(--shadow);
      display: flex; flex-direction: column; justify-content: space-between; min-height: 205px;
      transition: transform 0.18s ease, box-shadow 0.18s ease;
    }
    .shelf-card:hover { transform: translateY(-3px); box-shadow: var(--shadow-hover); }
    .shelf-card.dark-feature { background: #1d1d1f; color: #f5f5f7; border-color: rgba(255,255,255,0.12); }
    .shelf-card.dark-feature .muted { color: #a1a1a6; }
    .shelf-eyebrow { font-size: 0.7rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #b64400; margin-bottom: 6px; }
    .shelf-card.dark-feature .shelf-eyebrow { color: #2997ff; }
    .shelf-card h3 { margin: 0 0 8px; font-size: 1.15rem; font-weight: 700; letter-spacing: -0.02em; line-height: 1.2; }

    .how-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 16px; }
    .how-card {
      background: var(--panel); border: 1px solid var(--border); border-radius: 20px; padding: 20px;
      box-shadow: var(--shadow);
    }
    .how-step { font-size: 0.72rem; font-weight: 700; color: var(--accent-2); text-transform: uppercase; letter-spacing: 0.06em; }
    .how-card h3 { margin: 5px 0 7px; font-size: 1rem; letter-spacing: -0.015em; }

    /* Apple-Style Multi-Column Footer */
    .site-footer {
      border-top: 1px solid var(--border); background: var(--bg);
      padding: 32px 22px 44px; font-size: 0.76rem; color: var(--muted);
    }
    .footer-inner { max-width: 1120px; margin: 0 auto; }
    .footer-notes { padding-bottom: 18px; border-bottom: 1px solid var(--border); margin-bottom: 22px; display: grid; gap: 6px; }
    .footer-cols { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 18px; margin-bottom: 24px; }
    .footer-col h4 { margin: 0 0 8px; font-size: 0.76rem; font-weight: 600; color: var(--text); }
    .footer-col a { display: block; padding: 3px 0; color: var(--muted); }
    .footer-col a:hover { text-decoration: underline; color: var(--text); }
    .footer-bottom {
      border-top: 1px solid var(--border); padding-top: 14px;
      display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px;
    }

    /* Account & Auth Modal */
    .plan-badge {
      display: inline-block; padding: 2px 9px; border-radius: 980px; font-size: 0.7rem;
      font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em;
      background: var(--badge-soft); color: var(--accent);
    }
    .plan-badge.pro { background: rgba(26, 127, 55, 0.14); color: var(--rejected); }
    .account-pill {
      display: none; align-items: center; gap: 7px; padding: 4px 10px; border-radius: 980px;
      background: var(--panel); border: 1px solid var(--border); font-size: 0.78rem;
    }
    .account-pill.visible { display: inline-flex; }
    .modal-backdrop {
      position: fixed; inset: 0; z-index: 60; display: none; align-items: center; justify-content: center;
      padding: 20px; background: rgba(0, 0, 0, 0.45); backdrop-filter: blur(8px);
    }
    .modal-backdrop.open { display: flex; }
    .modal-card {
      width: 100%; max-width: 500px; max-height: 88vh; overflow-y: auto;
      background: var(--panel); border: 1px solid var(--border); border-radius: 22px;
      padding: 24px; box-shadow: var(--shadow-hover);
    }
    .modal-head {
      display: flex; justify-content: space-between; align-items: center; gap: 10px;
      margin-bottom: 16px; padding-bottom: 12px; border-bottom: 1px solid var(--border);
    }
    .modal-head h2 { margin: 0; font-size: 1.12rem; letter-spacing: -0.02em; }
    .auth-field { margin-bottom: 12px; }
    .auth-field input {
      width: 100%; background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
      border-radius: 12px; padding: 10px 13px; font-size: 0.9rem; font-family: inherit;
    }
    .history-list { display: grid; gap: 8px; margin-top: 10px; }
    .history-item {
      display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;
      padding: 11px 13px; border-radius: 12px; background: var(--panel-2); font-size: 0.83rem;
    }
  </style>
</head>
<body>
  <nav class="navbar">
    <div class="nav-inner">
      <a class="brand" href="#top">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path d="M12 2L4 5.5V11.5C4 16.8 7.4 21.4 12 23C16.6 21.4 20 16.8 20 11.5V5.5L12 2Z" stroke="#0071e3" stroke-width="2" fill="rgba(0,113,227,0.12)"/>
          <path d="M9.5 12.2L11.3 14L15 10" stroke="#0071e3" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
        <span>
          SentinelAudit
          <span class="brand-sub">Security Audit Agent</span>
        </span>
      </a>

      <div class="nav-links">
        <a href="#scan">Scan</a>
        <a href="#agents">Agents</a>
        <a href="#how-it-works">How It Works</a>
        <a href="#sample-demo" id="nav-sample-link">Sample Demo</a>
      </div>

      <div class="nav-right">
        <span class="engine-pill"><span class="dot" id="engine-dot"></span><span id="status-pill">Offline Deterministic Engine</span></span>
        <span class="account-pill" id="account-pill">
          <span id="nav-user-email"></span>
          <span class="plan-badge" id="nav-plan-badge">Free</span>
          <button type="button" class="ghost" id="nav-history-btn">History</button>
          <button type="button" class="ghost" id="nav-logout-btn">Sign Out</button>
        </span>
        <button type="button" class="ghost" id="open-auth-btn">Sign In</button>
        <button type="button" class="ghost" id="theme-toggle" aria-label="Toggle color theme">Dark Mode</button>
      </div>
    </div>
  </nav>

  <div class="ribbon">
    Audit source archives offline with 6 read-only agents and Skeptic false-positive disproof. Free up to 10 MB • Pro up to 100 MB.
    <button type="button" class="link-btn" id="ribbon-sample-btn">Run interactive sample &rsaquo;</button>
  </div>

  <main class="container" id="top">
    <section class="hero">
      <div class="hero-copy">
        <span class="hero-eyebrow">Static Security Workspace</span>
        <h1>SentinelAudit. <span class="muted-headline">The sharpest way to audit the code you ship.</span></h1>
        <p>Upload a codebase or paste a snippet to uncover SQL injection, exposed secrets, auth gaps, and chained container risks—verified by an automated Skeptic agent that filters false alarms.</p>
      </div>
      <div class="hero-aside">
        <div class="aside-row">
          <div class="aside-icon">✓</div>
          <div>
            <div style="font-weight:600;">Need a quick demo?</div>
            <div class="muted" id="hero-limit-note">Zero code leaves your machine • Max 10 MB (Free) / 100 MB (Pro)</div>
          </div>
        </div>
        <button type="button" id="hero-sample-btn" style="width:100%;">Try Interactive Sample</button>
      </div>
    </section>

    <div class="cat-strip" aria-label="Quick Scan Shortcuts">
      <button type="button" class="cat-tile" data-jump-tab="zip"><span class="cat-icon">📦</span><span class="cat-name">Upload .zip</span></button>
      <button type="button" class="cat-tile" data-jump-tab="snippet"><span class="cat-icon">⌨️</span><span class="cat-name">Paste Code</span></button>
      <button type="button" class="cat-tile" data-jump-tab="sample"><span class="cat-icon">⚡</span><span class="cat-name">Sample App</span></button>
      <button type="button" class="cat-tile" data-jump-preset="flask"><span class="cat-icon">🛡️</span><span class="cat-name">Flask SQLi</span></button>
      <button type="button" class="cat-tile" data-jump-preset="secret"><span class="cat-icon">🔑</span><span class="cat-name">API Secrets</span></button>
      <button type="button" class="cat-tile" data-jump-preset="docker"><span class="cat-icon">🐳</span><span class="cat-name">Dockerfile</span></button>
      <button type="button" class="cat-tile" id="cat-account-btn"><span class="cat-icon">👤</span><span class="cat-name">Pro 100 MB</span></button>
    </div>

    <div class="shelf-head" id="scan">
      <h2>Scan workspace. <span>Upload, paste, or test in one click.</span></h2>
    </div>

    <section class="card">
      <div class="workspace-tabs" role="tablist">
        <button type="button" class="ws-tab active" data-tab="zip" role="tab">1. Upload .zip Project</button>
        <button type="button" class="ws-tab" data-tab="snippet" role="tab">2. Paste Code / Config</button>
        <button type="button" class="ws-tab" data-tab="sample" id="sample-tab-btn" role="tab">3. Instant Sample Demo</button>
      </div>

      <div class="tab-pane active" id="pane-zip">
        <div class="dropzone" id="dropzone">
          <input type="file" id="zip-input" accept=".zip" />
          <div style="font-weight:600; font-size:1rem; margin-bottom:4px;">Drop a .zip archive here or click to browse (<span id="zip-limit-label">Max 10 MB</span>)</div>
          <div class="muted">Protected against Zip Slip traversal &amp; symlinks • Streamed to an isolated temp folder and deleted immediately.</div>
        </div>
        <div class="file-badge" id="file-badge">
          <span id="zip-name" style="font-weight:600; font-size:0.86rem;"></span>
          <button type="button" class="ghost" id="clear-zip-btn">Clear</button>
        </div>
        <div class="file-badge" id="upgrade-banner" style="border-color: var(--accent); background: var(--badge-soft);">
          <span class="muted" id="upgrade-banner-text" style="color: var(--text);">Need to scan larger repositories up to 100 MB? Upgrade to Pro.</span>
          <button type="button" id="inline-upgrade-btn">Upgrade to Pro (100 MB)</button>
        </div>
        <div class="row">
          <button id="audit-zip-btn" type="button">Audit .zip Project</button>
        </div>
      </div>

      <div class="tab-pane" id="pane-snippet">
        <div class="preset-row">
          <span class="preset-label">Presets:</span>
          <button type="button" class="ghost" data-preset="flask">Vulnerable Flask Route</button>
          <button type="button" class="ghost" data-preset="secret">Hardcoded API Key</button>
          <button type="button" class="ghost" data-preset="docker">Unsafe Dockerfile</button>
        </div>
        <label for="snippet-filename">Target Filename (determines AST / manifest analyzer)</label>
        <input type="text" id="snippet-filename" value="app.py" />
        <label for="snippet-code" style="margin-top:12px;">Source Code or Manifest</label>
        <textarea id="snippet-code" placeholder="Paste Python, JavaScript/TypeScript, Dockerfile, requirements.txt, or package.json..."></textarea>
        <div class="row">
          <button id="audit-snippet-btn" type="button">Audit Code / Config</button>
        </div>
      </div>

      <div class="tab-pane" id="pane-sample">
        <div id="sample-demo">
          <p class="muted" style="margin-top:0;">Run the full multi-agent pipeline offline against <code>fixtures/sample_vuln_app</code> — a 3-file test application containing real flaws plus a safe parameterized SQL query that the Skeptic agent automatically rejects.</p>
          <div class="sample-grid">
            <div class="mini-card"><strong>app.py</strong>Unauthenticated admin route, SQL f-string interpolation, hardcoded API key, debug+CORS primitives, and a safe parameterized query.</div>
            <div class="mini-card"><strong>requirements.txt</strong>Outdated pinned dependency (<code>flask==2.0.1</code>) and unpinned <code>requests</code> supply-chain primitive.</div>
            <div class="mini-card"><strong>Dockerfile</strong>Missing non-root <code>USER</code> directive chained with dependency risk for elevated blast radius.</div>
          </div>
          <button id="load-sample-btn" type="button">Load Sample Vulnerable App</button>
        </div>
      </div>
    </section>

    <div class="stepper" id="stepper" aria-live="polite">
      <div class="step-item" data-step="0"><span class="step-num">1</span><span>Mapping Files</span></div>
      <div class="step-item" data-step="1"><span class="step-num">2</span><span>Running Specialist Agents</span></div>
      <div class="step-item" data-step="2"><span class="step-num">3</span><span>Chaining Attack Paths</span></div>
      <div class="step-item" data-step="3"><span class="step-num">4</span><span>Skeptic Disproof Pass</span></div>
    </div>

    <div class="error" id="error-box"></div>

    <section class="results" id="results">
      <div class="report-header">
        <div>
          <h2 style="margin:0; font-size:1.35rem; letter-spacing:-0.02em;">Executive Audit Report</h2>
          <div class="muted" id="report-meta"></div>
        </div>
        <div class="row" style="margin-top:0;">
          <button type="button" class="secondary" id="dl-json-btn">Download findings.json</button>
          <button type="button" class="secondary" id="dl-md-btn">Download FINAL-REPORT.md</button>
        </div>
      </div>

      <div class="exec-grid">
        <div class="grade-card">
          <div class="grade-ring" id="grade-ring">-</div>
          <div>
            <div style="font-weight:700; font-size:0.96rem;">Security Posture</div>
            <div class="muted" id="score-detail">Score: -- / 100</div>
          </div>
        </div>

        <div class="counters-card">
          <div class="counter-grid" id="summary-counters"></div>
        </div>

        <div class="sev-card" id="severity-bars"></div>
      </div>

      <div class="toolbar">
        <div class="filter-tabs" id="filter-tabs">
          <button type="button" class="filter-btn active" data-filter="all">All</button>
          <button type="button" class="filter-btn" data-filter="confirmed">Confirmed</button>
          <button type="button" class="filter-btn" data-filter="needs_validation">Needs Validation</button>
          <button type="button" class="filter-btn" data-filter="rejected">Rejected / Disproved</button>
        </div>
      </div>

      <div id="findings-list"></div>
    </section>

    <section id="agents">
      <div class="shelf-head">
        <h2>The latest. <span>Six specialized audit roles.</span></h2>
      </div>
      <div class="shelf-rail">
        <div class="shelf-card dark-feature">
          <div>
            <div class="shelf-eyebrow">VERIFIER</div>
            <h3>Skeptic Disproof Agent</h3>
            <p class="muted">Re-reads target lines via AST and rejects false positives such as parameterized SQL queries.</p>
          </div>
          <span class="muted">Confirmed • Needs Validation • Rejected</span>
        </div>
        <div class="shelf-card">
          <div>
            <div class="shelf-eyebrow">AST TAINT FLOW</div>
            <h3>Input Flow Agent</h3>
            <p class="muted">Traces untrusted request inputs to SQL execution, shell commands, templates, file paths, and SSRF sinks.</p>
          </div>
          <span class="muted">Python AST + JS/TS</span>
        </div>
        <div class="shelf-card">
          <div>
            <div class="shelf-eyebrow">ACCESS CONTROL</div>
            <h3>Auth &amp; IDOR Agent</h3>
            <p class="muted">Flags unauthenticated sensitive routes, disabled JWT signature checks, and missing ownership guards.</p>
          </div>
          <span class="muted">Route &amp; RBAC Checks</span>
        </div>
        <div class="shelf-card">
          <div>
            <div class="shelf-eyebrow">CONFIGURATION</div>
            <h3>Secrets &amp; Config Agent</h3>
            <p class="muted">Catches hardcoded API keys, debug mode, wildcard CORS, verify=False TLS, and insecure session cookies.</p>
          </div>
          <span class="muted">Credentials &amp; Defaults</span>
        </div>
        <div class="shelf-card">
          <div>
            <div class="shelf-eyebrow">SUPPLY CHAIN</div>
            <h3>Dependency &amp; Container</h3>
            <p class="muted">Audits requirements.txt, package.json, Dockerfiles, and CI workflows for risky pins or root containers.</p>
          </div>
          <span class="muted">Manifests &amp; Docker</span>
        </div>
        <div class="shelf-card">
          <div>
            <div class="shelf-eyebrow">CROSS-UNIT</div>
            <h3>Attack Path Chainer</h3>
            <p class="muted">Combines low-severity primitives across files to uncover elevated blast-radius chains.</p>
          </div>
          <span class="muted">Multi-File Synthesis</span>
        </div>
      </div>
    </section>

    <section id="how-it-works">
      <div class="shelf-head">
        <h2>Only at SentinelAudit. <span>How the pipeline works.</span></h2>
      </div>
      <div class="how-grid">
        <div class="how-card">
          <div class="how-step">Stage 1 • Deterministic</div>
          <h3>Repository Mapping</h3>
          <p class="muted">Excludes build artifacts and binaries, SHA-256 hashes every source file, and groups files into bounded audit units.</p>
        </div>
        <div class="how-card">
          <div class="how-step">Stage 2 • Specialists</div>
          <h3>Read-Only Agents</h3>
          <p class="muted">Auth/IDOR, AST Input-Flow taint tracing, Secrets/Config, and Dependency/Container agents emit strict JSON candidates.</p>
        </div>
        <div class="how-card">
          <div class="how-step">Stage 3 • Synthesis</div>
          <h3>Cross-Unit Chainer</h3>
          <p class="muted">Correlates low-severity primitives across files (such as root containers + vulnerable deps, or debug + wildcard CORS).</p>
        </div>
        <div class="how-card">
          <div class="how-step">Stage 4 • Verification</div>
          <h3>Skeptic Disproof Pass</h3>
          <p class="muted">Independently inspects AST/line evidence to confirm real flaws and reject safe patterns like parameterized SQL queries.</p>
        </div>
      </div>
    </section>
  </main>

  <footer class="site-footer">
    <div class="footer-inner">
      <div class="footer-notes">
        <div>◊ Uploaded `.zip` archives are streamed into isolated temporary directories, protected against Zip Slip traversal and symlinks, and removed immediately after scanning.</div>
        <div>± Free tier supports up to 10 MB compressed uploads (50 MB uncompressed). Pro accounts support up to 100 MB compressed uploads (250 MB uncompressed).</div>
      </div>
      <div class="footer-cols">
        <div class="footer-col">
          <h4>Audit Workspace</h4>
          <a href="#scan">Upload .zip Project</a>
          <a href="#scan">Paste Code / Config</a>
          <a href="#sample-demo">Interactive Sample</a>
        </div>
        <div class="footer-col">
          <h4>Audit Pipeline</h4>
          <a href="#agents">Six Specialist Roles</a>
          <a href="#how-it-works">Skeptic Disproof Pass</a>
          <a href="#how-it-works">Cross-Unit Chainer</a>
        </div>
        <div class="footer-col">
          <h4>Service Endpoints</h4>
          <a href="/health">Health Status (/health)</a>
          <a href="/sitemap.xml">Sitemap (/sitemap.xml)</a>
          <a href="/robots.txt">Robots (/robots.txt)</a>
        </div>
      </div>
      <div class="footer-bottom">
        <span>SentinelAudit • Security Audit Agent</span>
        <span>Offline Deterministic AST &amp; Heuristic Engine</span>
      </div>
    </div>
  </footer>

  <div class="modal-backdrop" id="auth-modal" role="dialog" aria-modal="true" aria-labelledby="auth-modal-title">
    <div class="modal-card">
      <div class="modal-head">
        <h2 id="auth-modal-title">Account &amp; Audit History</h2>
        <button type="button" class="ghost" id="close-auth-btn" aria-label="Close modal">Close</button>
      </div>

      <div id="auth-logged-out-view">
        <div id="auth-credentials-step">
          <div class="workspace-tabs" style="margin-bottom:14px; padding-bottom:10px;">
            <button type="button" class="ws-tab active" id="auth-tab-login">Sign In</button>
            <button type="button" class="ws-tab" id="auth-tab-register">Create Account</button>
          </div>
          <form id="auth-form">
            <div class="auth-field">
              <label for="auth-email">Email</label>
              <input type="email" id="auth-email" required autocomplete="email" placeholder="you@company.com" />
            </div>
            <div class="auth-field">
              <label for="auth-password">Password (min 8 characters)</label>
              <input type="password" id="auth-password" required minlength="8" autocomplete="current-password" placeholder="••••••••" />
            </div>
            <div class="error" id="auth-error-box" style="margin-top:8px; margin-bottom:10px;"></div>
            <button type="submit" id="auth-submit-btn">Sign In</button>
          </form>
        </div>

        <div id="auth-verify-step" style="display:none;">
          <p class="muted" id="auth-verify-prompt" style="margin-top:0;">Enter the 6-digit verification code sent to your email (or logged to the dev console).</p>
          <form id="auth-verify-form">
            <div class="auth-field">
              <label for="auth-verify-code">6-Digit Verification Code</label>
              <input type="text" id="auth-verify-code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autocomplete="one-time-code" placeholder="123456" style="letter-spacing:0.25em; font-size:1.1rem; font-family:ui-monospace, monospace;" />
            </div>
            <div class="error" id="auth-verify-error-box" style="margin-top:8px; margin-bottom:10px;"></div>
            <div class="row" style="margin-top:10px;">
              <button type="submit" id="auth-verify-submit-btn">Verify &amp; Sign In</button>
              <button type="button" class="secondary" id="auth-back-btn">Back to login</button>
            </div>
          </form>
        </div>
      </div>

      <div id="auth-logged-in-view" style="display:none;">
        <div style="display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:14px;">
          <div>
            <div style="font-weight:700;" id="modal-user-email"></div>
            <div class="muted" id="modal-plan-limits">Signed in • Upload limit: 10 MB • Scans save to history</div>
          </div>
          <span class="plan-badge" id="modal-plan-badge">Free</span>
        </div>
        <div class="row" id="modal-upgrade-row" style="margin-top:0; margin-bottom:14px;">
          <button type="button" id="modal-upgrade-btn">Upgrade to Pro (100 MB Uploads)</button>
        </div>
        <h3 style="margin:0 0 8px; font-size:0.95rem;">Recent Scan History</h3>
        <div class="history-list" id="history-list"></div>
        <div class="row">
          <button type="button" class="secondary" id="modal-logout-btn">Sign Out</button>
        </div>
      </div>
    </div>
  </div>

  <script>
    (() => {
      const FREE_MAX_BYTES = 10 * 1024 * 1024;
      const PRO_MAX_BYTES = 100 * 1024 * 1024;
      const PRESETS = __PRESETS_JSON__;
      let authState = __INITIAL_AUTH_JSON__;
      let authMode = "login";

      function getCurrentMaxBytes() {
        const isPro = Boolean(authState && authState.authenticated && authState.user && authState.user.plan === "pro");
        return isPro ? PRO_MAX_BYTES : FREE_MAX_BYTES;
      }

      let latestData = null;
      let activeFilter = "all";
      let selectedZipFile = null;
      let stepperTimer = null;

      const byId = (id) => document.getElementById(id);
      const on = (el, evt, handler) => { if (el) el.addEventListener(evt, handler); };

      const dropzone = byId("dropzone");
      const zipInput = byId("zip-input");
      const fileBadge = byId("file-badge");
      const zipNameEl = byId("zip-name");
      const errorBox = byId("error-box");
      const statusPill = byId("status-pill");
      const engineDot = byId("engine-dot");
      const resultsEl = byId("results");
      const stepperEl = byId("stepper");

      // Theme toggle
      const themeToggle = byId("theme-toggle");
      on(themeToggle, "click", () => {
        const root = document.documentElement;
        const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
        root.setAttribute("data-theme", next);
        themeToggle.textContent = next === "dark" ? "Light Mode" : "Dark Mode";
      });

      // Workspace tabs
      function switchWorkspaceTab(tabName) {
        for (const btn of document.querySelectorAll(".ws-tab[data-tab]")) {
          btn.classList.toggle("active", btn.dataset.tab === tabName);
        }
        for (const pane of document.querySelectorAll(".tab-pane")) {
          pane.classList.toggle("active", pane.id === `pane-${tabName}`);
        }
      }
      for (const btn of document.querySelectorAll(".ws-tab[data-tab]")) {
        on(btn, "click", () => switchWorkspaceTab(btn.dataset.tab));
      }
      on(byId("nav-sample-link"), "click", () => switchWorkspaceTab("sample"));
      on(byId("ribbon-sample-btn"), "click", runSampleAudit);

      // Quick-jump category tiles
      for (const tile of document.querySelectorAll("[data-jump-tab]")) {
        on(tile, "click", () => {
          switchWorkspaceTab(tile.dataset.jumpTab);
          const scanEl = byId("scan");
          if (scanEl) scanEl.scrollIntoView({ behavior: "smooth", block: "start" });
        });
      }
      for (const tile of document.querySelectorAll("[data-jump-preset]")) {
        on(tile, "click", () => {
          switchWorkspaceTab("snippet");
          const preset = PRESETS[tile.dataset.jumpPreset];
          if (preset) {
            const filenameEl = byId("snippet-filename");
            const codeEl = byId("snippet-code");
            if (filenameEl) filenameEl.value = preset.filename;
            if (codeEl) codeEl.value = preset.code;
          }
          const scanEl = byId("scan");
          if (scanEl) scanEl.scrollIntoView({ behavior: "smooth", block: "start" });
        });
      }
      on(byId("cat-account-btn"), "click", () => openAuthModal());

      // Presets
      for (const btn of document.querySelectorAll("[data-preset]")) {
        on(btn, "click", () => {
          const preset = PRESETS[btn.dataset.preset];
          if (!preset) return;
          const filenameEl = byId("snippet-filename");
          const codeEl = byId("snippet-code");
          if (filenameEl) filenameEl.value = preset.filename;
          if (codeEl) codeEl.value = preset.code;
        });
      }

      function showError(msg) {
        if (!errorBox) return;
        errorBox.textContent = msg;
        errorBox.style.display = "block";
      }
      function clearError() {
        if (!errorBox) return;
        errorBox.style.display = "none";
        errorBox.textContent = "";
      }

      function startStepper() {
        if (!stepperEl) return;
        stepperEl.classList.add("visible");
        const items = [...stepperEl.querySelectorAll(".step-item")];
        let current = 0;
        const paint = () => {
          items.forEach((el, idx) => {
            el.classList.toggle("done", idx < current);
            el.classList.toggle("active", idx === current);
          });
        };
        paint();
        clearInterval(stepperTimer);
        stepperTimer = setInterval(() => {
          if (current < items.length - 1) {
            current += 1;
            paint();
          }
        }, 220);
      }
      function finishStepper(ok) {
        clearInterval(stepperTimer);
        if (!stepperEl) return;
        const items = [...stepperEl.querySelectorAll(".step-item")];
        items.forEach((el) => {
          el.classList.remove("active");
          if (ok) el.classList.add("done");
        });
      }

      function setBusy(busy, label) {
        if (statusPill) statusPill.textContent = label || (busy ? "Running Audit..." : "Offline Deterministic Engine");
        if (engineDot) engineDot.classList.toggle("busy", busy);
        for (const id of ["audit-zip-btn", "audit-snippet-btn", "load-sample-btn", "hero-sample-btn"]) {
          const btn = byId(id);
          if (btn) btn.disabled = busy;
        }
      }

      function setSelectedZip(file) {
        selectedZipFile = file;
        const maxBytes = getCurrentMaxBytes();
        const maxMb = Math.round(maxBytes / (1024 * 1024));
        const upgradeBanner = byId("upgrade-banner");
        if (!file) {
          if (fileBadge) fileBadge.classList.remove("visible", "oversized");
          if (upgradeBanner) upgradeBanner.classList.remove("visible");
          if (zipNameEl) zipNameEl.textContent = "";
          if (zipInput) zipInput.value = "";
          return;
        }
        const mb = (file.size / (1024 * 1024)).toFixed(2);
        const kb = (file.size / 1024).toFixed(1);
        const over = file.size > maxBytes;
        const isPro = maxBytes >= PRO_MAX_BYTES;
        if (fileBadge) {
          fileBadge.classList.add("visible");
          fileBadge.classList.toggle("oversized", over);
        }
        if (upgradeBanner) {
          upgradeBanner.classList.toggle("visible", over && !isPro);
        }
        if (zipNameEl) {
          zipNameEl.textContent = over
            ? `${file.name} (${mb} MB) — exceeds ${maxMb} MB ${isPro ? "Pro" : "Free"} upload limit`
            : `${file.name} (${kb} KB) — ready to scan`;
        }
      }

      on(dropzone, "click", () => { if (zipInput) zipInput.click(); });
      on(dropzone, "dragover", (e) => { e.preventDefault(); if (dropzone) dropzone.classList.add("dragover"); });
      on(dropzone, "dragleave", () => { if (dropzone) dropzone.classList.remove("dragover"); });
      on(dropzone, "drop", (e) => {
        e.preventDefault();
        if (dropzone) dropzone.classList.remove("dragover");
        if (e.dataTransfer && e.dataTransfer.files.length > 0) setSelectedZip(e.dataTransfer.files[0]);
      });
      on(zipInput, "change", () => {
        if (zipInput && zipInput.files.length > 0) setSelectedZip(zipInput.files[0]);
      });
      on(byId("clear-zip-btn"), "click", () => setSelectedZip(null));

      async function runRequest(url, options) {
        clearError();
        startStepper();
        setBusy(true, "Running Multi-Agent Audit...");
        try {
          const resp = await fetch(url, options);
          const data = await resp.json();
          if (!resp.ok) {
            if (data.upgrade_required) {
              const upgradeBanner = byId("upgrade-banner");
              if (upgradeBanner) upgradeBanner.classList.add("visible");
            }
            throw new Error(data.detail || `Request failed with status ${resp.status}`);
          }
          latestData = data;
          activeFilter = "all";
          updateFilterTabs();
          finishStepper(true);
          renderResults(data);
          setBusy(false, `Offline Engine • ${data.coverage.total_files} file(s)`);
          if (authState && authState.authenticated) {
            refreshAuthState();
          }
          if (resultsEl) resultsEl.scrollIntoView({ behavior: "smooth", block: "start" });
        } catch (err) {
          finishStepper(false);
          showError(err.message || String(err));
          setBusy(false, "Offline Deterministic Engine");
        }
      }

      on(byId("audit-zip-btn"), "click", () => {
        if (!selectedZipFile) {
          showError("Please select a .zip archive first.");
          return;
        }
        const maxBytes = getCurrentMaxBytes();
        const maxMb = Math.round(maxBytes / (1024 * 1024));
        if (selectedZipFile.size > maxBytes) {
          const isPro = maxBytes >= PRO_MAX_BYTES;
          if (!isPro) {
            const upgradeBanner = byId("upgrade-banner");
            if (upgradeBanner) upgradeBanner.classList.add("visible");
            showError("Selected .zip exceeds the 10 MB Free upload limit. Upgrade to Pro for 100 MB archives.");
          } else {
            showError(`Selected .zip archive exceeds the ${maxMb} MB Pro upload limit.`);
          }
          return;
        }
        const fd = new FormData();
        fd.append("file", selectedZipFile);
        runRequest("/api/audit-upload", { method: "POST", body: fd });
      });

      on(byId("audit-snippet-btn"), "click", () => {
        const codeEl = byId("snippet-code");
        const filenameEl = byId("snippet-filename");
        const code = codeEl ? codeEl.value : "";
        const filename = (filenameEl && filenameEl.value) ? filenameEl.value : "snippet.py";
        if (!code.trim()) {
          showError("Please paste code or choose a preset first.");
          return;
        }
        const fd = new FormData();
        fd.append("code", code);
        fd.append("filename", filename);
        runRequest("/api/audit-upload", { method: "POST", body: fd });
      });

      function runSampleAudit() {
        switchWorkspaceTab("sample");
        runRequest("/api/audit-sample", { method: "POST" });
      }
      on(byId("load-sample-btn"), "click", runSampleAudit);
      on(byId("hero-sample-btn"), "click", runSampleAudit);

      function updateFilterTabs() {
        for (const btn of document.querySelectorAll(".filter-btn")) {
          btn.classList.toggle("active", btn.dataset.filter === activeFilter);
        }
      }
      for (const btn of document.querySelectorAll(".filter-btn")) {
        on(btn, "click", () => {
          activeFilter = btn.dataset.filter;
          updateFilterTabs();
          if (latestData) renderFindings(latestData.findings);
        });
      }

      function computePosture(findings) {
        const confirmed = findings.filter((f) => f.status === "confirmed");
        const weights = { critical: 25, high: 15, medium: 8, low: 3, info: 0 };
        const penalty = confirmed.reduce((acc, f) => acc + (weights[f.severity] ?? 0), 0);
        const score = Math.max(0, 100 - penalty);
        let grade = "A";
        if (score < 40) grade = "F";
        else if (score < 60) grade = "D";
        else if (score < 75) grade = "C";
        else if (score < 90) grade = "B";
        return { score, grade };
      }

      function renderResults(data) {
        if (!resultsEl) return;
        resultsEl.style.display = "block";
        const reportMeta = byId("report-meta");
        if (reportMeta) {
          reportMeta.textContent =
            `Target: ${data.target} • ${data.coverage.total_files} file(s) across ${data.coverage.units} unit(s)`;
        }

        const posture = computePosture(data.findings);
        const ring = byId("grade-ring");
        if (ring) {
          ring.textContent = posture.grade;
          ring.className = `grade-ring grade-${posture.grade}`;
        }
        const scoreDetail = byId("score-detail");
        if (scoreDetail) scoreDetail.textContent = `Score: ${posture.score} / 100`;

        const s = data.summary;
        const countersEl = byId("summary-counters");
        if (countersEl) {
          countersEl.innerHTML = "";
          const counterDefs = [
            [s.confirmed, "Confirmed Flaws", "val-confirmed"],
            [s.rejected, "Disproved (False Positives Caught)", "val-rejected"],
            [s.needs_validation, "Needs Validation", "val-needs"],
            [data.coverage.total_files, "Files Audited", ""]
          ];
          for (const [val, lbl, cls] of counterDefs) {
            const box = document.createElement("div");
            box.className = "counter-box";
            const v = document.createElement("div");
            v.className = `counter-val ${cls}`;
            v.textContent = String(val);
            const l = document.createElement("div");
            l.className = "counter-lbl";
            l.textContent = lbl;
            box.appendChild(v);
            box.appendChild(l);
            countersEl.appendChild(box);
          }
        }

        const sevBars = byId("severity-bars");
        if (sevBars) {
          sevBars.innerHTML = "";
          const totalActive = Math.max(1, s.confirmed + s.needs_validation);
          for (const sev of ["critical", "high", "medium", "low", "info"]) {
            const count = data.by_severity[sev] ?? 0;
            const row = document.createElement("div");
            row.className = "sev-row";

            const label = document.createElement("span");
            label.textContent = sev.toUpperCase();
            label.style.fontWeight = "700";

            const track = document.createElement("div");
            track.className = "sev-track";
            const fill = document.createElement("div");
            fill.className = `sev-fill fill-${sev}`;
            fill.style.width = `${Math.round((count / totalActive) * 100)}%`;
            track.appendChild(fill);

            const num = document.createElement("span");
            num.textContent = String(count);
            num.style.textAlign = "right";
            num.className = "muted";

            row.appendChild(label);
            row.appendChild(track);
            row.appendChild(num);
            sevBars.appendChild(row);
          }
        }

        renderFindings(data.findings);
      }

      function buildSubBox(titleText, bodyText, withCopy) {
        const box = document.createElement("div");
        box.className = "sub-box";
        const head = document.createElement("div");
        head.className = "sub-box-head";
        const span = document.createElement("span");
        span.textContent = titleText;
        head.appendChild(span);

        if (withCopy) {
          const copyBtn = document.createElement("button");
          copyBtn.type = "button";
          copyBtn.className = "ghost";
          copyBtn.textContent = "Copy Fix";
          on(copyBtn, "click", async () => {
            try {
              await navigator.clipboard.writeText(bodyText);
              copyBtn.textContent = "Copied!";
              setTimeout(() => { copyBtn.textContent = "Copy Fix"; }, 1400);
            } catch (_) {
              copyBtn.textContent = "Copy failed";
            }
          });
          head.appendChild(copyBtn);
        }

        const content = document.createElement("div");
        content.textContent = bodyText;
        box.appendChild(head);
        box.appendChild(content);
        return box;
      }

      function buildLineNumberedCode(snippet) {
        const wrap = document.createElement("div");
        wrap.className = "code-block";
        for (const rawLine of snippet.split(/\r?\n/)) {
          const lineEl = document.createElement("div");
          lineEl.className = "code-line";
          const match = rawLine.match(/^(\d+):\s?(.*)$/);
          const ln = document.createElement("span");
          ln.className = "code-ln";
          const code = document.createElement("span");
          if (match) {
            ln.textContent = match[1];
            code.textContent = match[2];
          } else {
            ln.textContent = " ";
            code.textContent = rawLine;
          }
          lineEl.appendChild(ln);
          lineEl.appendChild(code);
          wrap.appendChild(lineEl);
        }
        return wrap;
      }

      function renderFindings(findings) {
        const list = byId("findings-list");
        if (!list) return;
        list.innerHTML = "";
        const filtered = activeFilter === "all"
          ? findings
          : findings.filter((f) => f.status === activeFilter);

        if (filtered.length === 0) {
          const empty = document.createElement("div");
          empty.className = "card muted";
          empty.textContent = "No findings match this filter.";
          list.appendChild(empty);
          return;
        }

        for (const f of filtered) {
          const details = document.createElement("details");
          details.className = `finding sev-${f.severity}`;
          if (f.status === "confirmed") details.open = true;

          const summary = document.createElement("summary");
          const left = document.createElement("div");

          const sevTag = document.createElement("span");
          sevTag.className = `tag tag-${f.severity}`;
          sevTag.textContent = f.severity;
          left.appendChild(sevTag);

          const statusTag = document.createElement("span");
          statusTag.className = `tag tag-${f.status}`;
          statusTag.textContent = f.status;
          left.appendChild(statusTag);

          left.appendChild(document.createTextNode(f.title));

          const right = document.createElement("span");
          right.className = "muted";
          right.textContent = `${f.file_path}:${f.line_start}-${f.line_end}`;

          summary.appendChild(left);
          summary.appendChild(right);
          details.appendChild(summary);

          const body = document.createElement("div");
          body.className = "finding-body";

          const meta = document.createElement("div");
          meta.className = "muted";
          meta.textContent = `ID: ${f.id} • Category: ${f.category} • Agent: ${f.agent_role}`;
          body.appendChild(meta);

          body.appendChild(buildSubBox("Attack Path", f.attack_path_summary, false));
          body.appendChild(buildSubBox("Fix / Remediation", f.remediation, true));
          body.appendChild(buildSubBox("Skeptic Verification Note", f.disproof_notes || "None", false));

          if (f.evidence_snippet) {
            body.appendChild(buildLineNumberedCode(f.evidence_snippet));
          }

          details.appendChild(body);
          list.appendChild(details);
        }
      }

      function downloadText(filename, content, mimeType) {
        const blob = new Blob([content], { type: mimeType });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      }

      on(byId("dl-json-btn"), "click", () => {
        if (!latestData) return;
        downloadText("findings.json", JSON.stringify(latestData.report, null, 2), "application/json");
      });
      on(byId("dl-md-btn"), "click", () => {
        if (!latestData) return;
        downloadText("FINAL-REPORT.md", latestData.final_report_md, "text/markdown");
      });

      // Auth & History Modal logic
      const authModal = byId("auth-modal");
      const openAuthBtn = byId("open-auth-btn");
      const accountPill = byId("account-pill");
      const authLoggedOutView = byId("auth-logged-out-view");
      const authLoggedInView = byId("auth-logged-in-view");
      const authErrorBox = byId("auth-error-box");
      const authCredStep = byId("auth-credentials-step");
      const authVerifyStep = byId("auth-verify-step");
      const authVerifyErrorBox = byId("auth-verify-error-box");
      const authVerifyPrompt = byId("auth-verify-prompt");
      const authVerifyCodeInput = byId("auth-verify-code");
      let pendingChallengeId = null;

      function showVerifyStep(email, challengeId) {
        pendingChallengeId = challengeId;
        if (authCredStep) authCredStep.style.display = "none";
        if (authVerifyStep) authVerifyStep.style.display = "block";
        if (authVerifyErrorBox) { authVerifyErrorBox.style.display = "none"; authVerifyErrorBox.textContent = ""; }
        if (authVerifyPrompt) {
          authVerifyPrompt.textContent = `Enter the 6-digit verification code for ${email} (check email or dev console).`;
        }
        if (authVerifyCodeInput) {
          authVerifyCodeInput.value = "";
          authVerifyCodeInput.focus();
        }
      }

      function showCredentialsStep() {
        pendingChallengeId = null;
        if (authVerifyStep) authVerifyStep.style.display = "none";
        if (authCredStep) authCredStep.style.display = "block";
        if (authVerifyErrorBox) { authVerifyErrorBox.style.display = "none"; authVerifyErrorBox.textContent = ""; }
      }

      function openAuthModal() {
        if (authErrorBox) { authErrorBox.style.display = "none"; authErrorBox.textContent = ""; }
        showCredentialsStep();
        if (authModal) authModal.classList.add("open");
      }
      function closeAuthModal() {
        showCredentialsStep();
        if (authModal) authModal.classList.remove("open");
      }
      function setAuthMode(mode) {
        authMode = mode;
        const loginTab = byId("auth-tab-login");
        const regTab = byId("auth-tab-register");
        const submitBtn = byId("auth-submit-btn");
        if (loginTab) loginTab.classList.toggle("active", mode === "login");
        if (regTab) regTab.classList.toggle("active", mode === "register");
        if (submitBtn) submitBtn.textContent = mode === "login" ? "Sign In" : "Create Account";
      }

      function renderAuthUI() {
        const authed = Boolean(authState && authState.authenticated && authState.user);
        const maxMb = Math.round(getCurrentMaxBytes() / (1024 * 1024));
        const isPro = Boolean(authed && authState.user && authState.user.plan === "pro");

        const zipLimitLabel = byId("zip-limit-label");
        if (zipLimitLabel) {
          zipLimitLabel.textContent = isPro ? "Max 100 MB • Pro" : "Max 10 MB • Free";
        }
        const heroLimitNote = byId("hero-limit-note");
        if (heroLimitNote) {
          heroLimitNote.textContent = isPro
            ? "Zero code leaves your machine • Pro active: Max 100 MB"
            : "Zero code leaves your machine • Max 10 MB (Free) / 100 MB (Pro)";
        }

        if (openAuthBtn) openAuthBtn.style.display = authed ? "none" : "inline-flex";
        if (accountPill) accountPill.classList.toggle("visible", authed);
        if (authLoggedOutView) authLoggedOutView.style.display = authed ? "none" : "block";
        if (authLoggedInView) authLoggedInView.style.display = authed ? "block" : "none";
        if (selectedZipFile) setSelectedZip(selectedZipFile);
        if (!authed) return;

        const user = authState.user;
        const planText = (user.plan || "free").toUpperCase();
        for (const el of [byId("nav-user-email"), byId("modal-user-email")]) {
          if (el) el.textContent = user.email;
        }
        for (const badge of [byId("nav-plan-badge"), byId("modal-plan-badge")]) {
          if (badge) {
            badge.textContent = planText;
            badge.classList.toggle("pro", isPro);
          }
        }
        const modalLimits = byId("modal-plan-limits");
        if (modalLimits) {
          modalLimits.textContent = `Signed in • Upload limit: ${maxMb} MB • Scans save to history`;
        }
        const modalUpgradeRow = byId("modal-upgrade-row");
        if (modalUpgradeRow) {
          modalUpgradeRow.style.display = isPro ? "none" : "flex";
        }

        const historyList = byId("history-list");
        if (!historyList) return;
        historyList.innerHTML = "";
        const runs = authState.recent_runs || [];
        if (runs.length === 0) {
          const empty = document.createElement("div");
          empty.className = "muted";
          empty.textContent = "No scans recorded yet. Run a scan to save it to your account.";
          historyList.appendChild(empty);
          return;
        }
        for (const r of runs) {
          const item = document.createElement("div");
          item.className = "history-item";
          const left = document.createElement("div");
          const title = document.createElement("strong");
          title.textContent = r.target_label;
          const sub = document.createElement("div");
          sub.className = "muted";
          sub.textContent = `${r.file_count} file(s) • Confirmed: ${r.confirmed_count} • Disproved: ${r.rejected_count}`;
          left.appendChild(title);
          left.appendChild(sub);

          const right = document.createElement("span");
          right.className = "plan-badge";
          right.textContent = `Grade ${r.grade} (${r.score}/100)`;

          item.appendChild(left);
          item.appendChild(right);
          historyList.appendChild(item);
        }
      }

      async function refreshAuthState() {
        try {
          const resp = await fetch("/api/auth/me");
          if (!resp.ok) {
            authState = { authenticated: false, user: null, recent_runs: [] };
          } else {
            const data = await resp.json();
            authState = { authenticated: true, user: data.user, recent_runs: data.recent_runs || [] };
          }
        } catch (_) {
          // Keep current state on transient error
        }
        async function handleUpgradeToPro() {
        if (!authState || !authState.authenticated) {
          openAuthModal();
          return;
        }
        clearError();
        try {
          const resp = await fetch("/api/billing/upgrade", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({})
          });
          const data = await resp.json();
          if (!resp.ok) {
            throw new Error(data.detail || "Upgrade failed.");
          }
          authState = { authenticated: true, user: data.user, recent_runs: data.recent_runs || authState.recent_runs || [] };
          renderAuthUI();
          if (selectedZipFile) setSelectedZip(selectedZipFile);
        } catch (err) {
          showError(err.message || String(err));
        }
      }

      on(byId("inline-upgrade-btn"), "click", handleUpgradeToPro);
      on(byId("modal-upgrade-btn"), "click", handleUpgradeToPro);

      renderAuthUI();
      }

      async function handleLogout() {
        await fetch("/api/auth/logout", { method: "POST" });
        authState = { authenticated: false, user: null, recent_runs: [] };
        async function handleUpgradeToPro() {
        if (!authState || !authState.authenticated) {
          openAuthModal();
          return;
        }
        clearError();
        try {
          const resp = await fetch("/api/billing/upgrade", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({})
          });
          const data = await resp.json();
          if (!resp.ok) {
            throw new Error(data.detail || "Upgrade failed.");
          }
          authState = { authenticated: true, user: data.user, recent_runs: data.recent_runs || authState.recent_runs || [] };
          renderAuthUI();
          if (selectedZipFile) setSelectedZip(selectedZipFile);
        } catch (err) {
          showError(err.message || String(err));
        }
      }

      on(byId("inline-upgrade-btn"), "click", handleUpgradeToPro);
      on(byId("modal-upgrade-btn"), "click", handleUpgradeToPro);

      renderAuthUI();
        closeAuthModal();
      }

      on(openAuthBtn, "click", openAuthModal);
      on(byId("nav-history-btn"), "click", openAuthModal);
      on(byId("close-auth-btn"), "click", closeAuthModal);
      on(byId("auth-modal"), "click", (e) => { if (e.target === authModal) closeAuthModal(); });
      on(byId("auth-tab-login"), "click", () => setAuthMode("login"));
      on(byId("auth-tab-register"), "click", () => setAuthMode("register"));
      on(byId("nav-logout-btn"), "click", handleLogout);
      on(byId("modal-logout-btn"), "click", handleLogout);

      on(byId("auth-form"), "submit", async (e) => {
        e.preventDefault();
        if (authErrorBox) { authErrorBox.style.display = "none"; authErrorBox.textContent = ""; }
        const email = (byId("auth-email") && byId("auth-email").value) || "";
        const password = (byId("auth-password") && byId("auth-password").value) || "";
        const endpoint = authMode === "login" ? "/api/auth/login" : "/api/auth/register";
        try {
          const resp = await fetch(endpoint, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, password })
          });
          const data = await resp.json();
          if (!resp.ok) {
            throw new Error(data.detail || "Authentication failed.");
          }
          if (data.verification_required && data.challenge_id) {
            showVerifyStep(data.email || email, data.challenge_id);
            return;
          }
          authState = { authenticated: true, user: data.user, recent_runs: data.recent_runs || [] };
          renderAuthUI();
          closeAuthModal();
        } catch (err) {
          if (authErrorBox) {
            authErrorBox.textContent = err.message || String(err);
            authErrorBox.style.display = "block";
          }
        }
      });

      on(byId("auth-back-btn"), "click", showCredentialsStep);

      on(byId("auth-verify-form"), "submit", async (e) => {
        e.preventDefault();
        if (authVerifyErrorBox) { authVerifyErrorBox.style.display = "none"; authVerifyErrorBox.textContent = ""; }
        const code = (authVerifyCodeInput && authVerifyCodeInput.value) ? authVerifyCodeInput.value.trim() : "";
        if (!pendingChallengeId) {
          showCredentialsStep();
          return;
        }
        try {
          const resp = await fetch("/api/auth/verify-code", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ challenge_id: pendingChallengeId, code })
          });
          const data = await resp.json();
          if (!resp.ok) {
            throw new Error(data.detail || "Verification failed.");
          }
          authState = { authenticated: true, user: data.user, recent_runs: data.recent_runs || [] };
          renderAuthUI();
          closeAuthModal();
        } catch (err) {
          if (authVerifyErrorBox) {
            authVerifyErrorBox.textContent = err.message || String(err);
            authVerifyErrorBox.style.display = "block";
          }
        }
      });

      async function handleUpgradeToPro() {
        if (!authState || !authState.authenticated) {
          openAuthModal();
          return;
        }
        clearError();
        try {
          const resp = await fetch("/api/billing/upgrade", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({})
          });
          const data = await resp.json();
          if (!resp.ok) {
            throw new Error(data.detail || "Upgrade failed.");
          }
          authState = { authenticated: true, user: data.user, recent_runs: data.recent_runs || authState.recent_runs || [] };
          renderAuthUI();
          if (selectedZipFile) setSelectedZip(selectedZipFile);
        } catch (err) {
          showError(err.message || String(err));
        }
      }

      on(byId("inline-upgrade-btn"), "click", handleUpgradeToPro);
      on(byId("modal-upgrade-btn"), "click", handleUpgradeToPro);

      renderAuthUI();
    })();
  </script>
</body>
</html>
"""

_BASE_HTML_PAGE = _HTML_TEMPLATE.replace(
    "__PRESETS_JSON__",
    json.dumps(CODE_PRESETS).replace("</", "<\\/"),
)


@app.get("/", response_class=HTMLResponse)
def index(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    """Serve the single-page browser UI with initial session state."""
    current_user = _get_optional_current_user(request, db)
    if current_user is not None:
        initial_auth = {
            "authenticated": True,
            "user": _serialize_user(current_user),
            "recent_runs": _get_recent_runs(db, current_user.id),
        }
    else:
        initial_auth = {"authenticated": False, "user": None, "recent_runs": []}

    gsc_token = os.getenv("GOOGLE_SITE_VERIFICATION", "").strip()
    gsc_meta = (
        f'<meta name="google-site-verification" content="{html.escape(gsc_token, quote=True)}" />'
        if gsc_token
        else ""
    )

    rendered = (
        _BASE_HTML_PAGE.replace(
            "__INITIAL_AUTH_JSON__",
            json.dumps(initial_auth).replace("</", "<\\/"),
        ).replace("__GOOGLE_VERIFICATION_META__", gsc_meta)
    )
    return HTMLResponse(content=rendered)


@app.get("/google{token}.html", response_class=PlainTextResponse)
def google_verification_file(token: str) -> PlainTextResponse:
    """Serve Google Search Console HTML verification file when configured via env var."""
    expected = os.getenv("GOOGLE_SITE_VERIFICATION_FILE", "").strip()
    requested = f"google{token}.html"
    if not expected or expected != requested:
        raise HTTPException(status_code=404, detail="Not found")
    return PlainTextResponse(content=f"google-site-verification: {requested}")


@app.get("/favicon.ico", status_code=204)
def favicon() -> Response:
    """Return 204 No Content so browsers do not log a 404 on /favicon.ico."""
    return Response(status_code=204)


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots_txt(request: Request) -> PlainTextResponse:
    """Allow search engine crawlers to index the landing page and point to sitemap.xml."""
    base = str(request.base_url).rstrip("/")
    content = f"User-agent: *\nAllow: /\nDisallow: /api/\nSitemap: {base}/sitemap.xml\n"
    return PlainTextResponse(content=content)


@app.get("/sitemap.xml")
def sitemap_xml(request: Request) -> Response:
    """Serve an XML sitemap for search engine discovery."""
    base = str(request.base_url).rstrip("/")
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        "  <url>\n"
        f"    <loc>{base}/</loc>\n"
        "    <changefreq>weekly</changefreq>\n"
        "    <priority>1.0</priority>\n"
        "  </url>\n"
        "</urlset>\n"
    )
    return Response(content=xml, media_type="application/xml")
