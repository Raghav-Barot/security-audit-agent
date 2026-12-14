"""Tests for the FastAPI web wrapper (app.py) using TestClient."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from app import MAX_UPLOAD_BYTES, app

client = TestClient(app)


def _build_zip_bytes(entries: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_health_and_ui_routes() -> None:
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    home = client.get("/")
    assert home.status_code == 200
    assert "Security Audit Agent" in home.text
    assert "Load Sample Vulnerable App" in home.text


def test_zip_upload_audit() -> None:
    sample_py = (
        "import sqlite3\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        'API_KEY = "sk-test-sample-zip-secret-12345678"\n'
        '@app.get("/api/search")\n'
        "def search():\n"
        '    q = request.args.get("q", "")\n'
        "    conn = sqlite3.connect(':memory:')\n"
        '    conn.execute(f"SELECT * FROM items WHERE name = \'{q}\'")\n'
        "    return 'ok'\n"
        '@app.get("/api/safe")\n'
        "def safe():\n"
        '    item_id = request.args.get("id", "1")\n'
        "    conn = sqlite3.connect(':memory:')\n"
        '    conn.execute("SELECT * FROM items WHERE id = ?", (item_id,))\n'
        "    return 'ok'\n"
    )
    zip_bytes = _build_zip_bytes({"service/app.py": sample_py, "service/requirements.txt": "flask==2.0.1\n"})

    resp = client.post(
        "/api/audit-upload",
        files={"file": ("repo.zip", zip_bytes, "application/zip")},
    )
    assert resp.status_code == 200
    data = resp.json()

    assert data["coverage"]["total_files"] == 2
    assert data["summary"]["confirmed"] >= 3
    assert data["summary"]["rejected"] >= 1
    assert "# Security Audit Report" in data["final_report_md"]
    assert any(f["category"] == "sql_injection" and f["status"] == "rejected" for f in data["findings"])


def test_zip_slip_path_traversal_rejected() -> None:
    for malicious_name in ("../escape.py", "sub/../../escape.py", "/etc/passwd", "C:\\evil.py"):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(malicious_name, "print('owned')\n")

        resp = client.post(
            "/api/audit-upload",
            files={"file": ("evil.zip", buf.getvalue(), "application/zip")},
        )
        assert resp.status_code == 400, f"Expected 400 for {malicious_name}, got {resp.status_code}"


def test_zip_upload_size_limit_enforced() -> None:
    oversized = b"A" * (MAX_UPLOAD_BYTES + 1024)
    resp = client.post(
        "/api/audit-upload",
        files={"file": ("big.zip", oversized, "application/zip")},
    )
    assert resp.status_code == 413


def test_pasted_code_snippet_audit() -> None:
    snippet = (
        "from flask import Flask, request\n"
        "import subprocess\n"
        "app = Flask(__name__)\n"
        '@app.post("/api/admin/run")\n'
        "def run_cmd():\n"
        '    cmd = request.form.get("cmd", "")\n'
        "    subprocess.run(cmd, shell=True)\n"
        "    return 'done'\n"
    )
    resp = client.post(
        "/api/audit-upload",
        data={"code": snippet, "filename": "routes.py"},
    )
    assert resp.status_code == 200
    data = resp.json()

    assert data["coverage"]["total_files"] == 1
    confirmed_cats = {f["category"] for f in data["findings_by_status"]["confirmed"]}
    assert "command_injection" in confirmed_cats
    assert "missing_authentication" in confirmed_cats
    assert "routes.py" in data["final_report_md"]


def test_pasted_code_rejects_traversal_filename() -> None:
    resp = client.post(
        "/api/audit-upload",
        data={"code": "x = 1\n", "filename": "../outside.py"},
    )
    assert resp.status_code == 400


def test_audit_sample_endpoint() -> None:
    resp = client.post("/api/audit-sample")
    assert resp.status_code == 200
    data = resp.json()
    assert data["target"] == "fixtures/sample_vuln_app"
    assert data["summary"]["confirmed"] >= 4
    assert data["summary"]["rejected"] >= 1


def test_seo_meta_and_crawl_routes() -> None:
    home = client.get("/")
    assert home.status_code == 200
    assert '<meta name="description"' in home.text
    assert '<meta property="og:title"' in home.text
    assert '<meta property="og:description"' in home.text
    assert "SentinelAudit" in home.text
    assert "Try Interactive Sample" in home.text
    assert "Skeptic Disproof Pass" in home.text

    robots = client.get("/robots.txt")
    assert robots.status_code == 200
    assert "User-agent: *" in robots.text
    assert "Sitemap:" in robots.text

    sitemap = client.get("/sitemap.xml")
    assert sitemap.status_code == 200
    assert "application/xml" in sitemap.headers["content-type"]
    assert "<urlset" in sitemap.text
    assert "<loc>" in sitemap.text

    favicon = client.get("/favicon.ico")
    assert favicon.status_code == 204
    assert 'rel="icon"' in home.text


def test_google_search_console_verification_hooks(monkeypatch) -> None:
    monkeypatch.setenv("GOOGLE_SITE_VERIFICATION", "test-gsc-token-123")
    monkeypatch.setenv("GOOGLE_SITE_VERIFICATION_FILE", "googleabc123.html")

    home = client.get("/")
    assert home.status_code == 200
    assert '<meta name="google-site-verification" content="test-gsc-token-123" />' in home.text

    file_ok = client.get("/googleabc123.html")
    assert file_ok.status_code == 200
    assert file_ok.text == "google-site-verification: googleabc123.html"

    file_miss = client.get("/googleother999.html")
    assert file_miss.status_code == 404


def test_inline_script_has_valid_js_presets_and_syntax() -> None:
    import json
    import re
    import shutil
    import subprocess

    home = client.get("/")
    assert home.status_code == 200
    match = re.search(r"<script>(.*?)</script>", home.text, re.DOTALL)
    assert match is not None, "Expected inline <script> block in /"
    script_body = match.group(1)

    presets_match = re.search(r"const PRESETS = (\{.*?\});", script_body)
    assert presets_match is not None
    parsed_presets = json.loads(presets_match.group(1))
    assert set(parsed_presets.keys()) == {"flask", "secret", "docker"}
    assert "SELECT id, name FROM items" in parsed_presets["flask"]["code"]

    node_bin = shutil.which("node")
    if node_bin is not None:
        proc = subprocess.run(
            [node_bin, "--check"],
            input=script_body,
            text=True,
            capture_output=True,
            check=False,
        )
        assert proc.returncode == 0, f"node --check failed: {proc.stderr}"
