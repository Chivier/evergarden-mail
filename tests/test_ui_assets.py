"""Every page links only assets its app serves, and every page loads the
shared i18n runtime, both catalogues, the design tokens and the favicon."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlencode

import pytest
from conftest import message_record
from fastapi.testclient import TestClient

from apps.approval_ui.main import create_app as create_approval_app
from apps.mail_ui.main import create_app as create_mail_app
from evergarden.approvals.service import ApprovalRepository, ApprovalService
from evergarden.archive.sqlite_archive import ArchiveWriter
from evergarden.auth.admin_session import SESSION_COOKIE, AdminSessionAuth, credential_document
from evergarden.config import Settings

ROOT = Path(__file__).resolve().parents[1]
MAIL_PAGES = ["index.html", "login.html", "feedback.html", "settings.html"]
APPROVAL_PAGES = ["review.html", "send.html", "oauth.html", "oauth-callback.html"]
REQUIRED = [
    "/assets/i18n.js",
    "/assets/locale-en.js",
    "/assets/locale-zh-CN.js",
    "/assets/tokens.css",
    "/assets/components.css",
    "/assets/favicon.svg",
]
# Public before login: the login page itself must render and translate.
LOGIN_PUBLIC = {
    "/assets/http.js",
    "/assets/i18n.js",
    "/assets/locale-en.js",
    "/assets/locale-zh-CN.js",
    "/assets/tokens.css",
    "/assets/components.css",
    "/assets/styles.css",
    "/assets/login.js",
    "/assets/logo.svg",
    "/assets/favicon.svg",
}
CONTENT_TYPES = {".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml"}


def _private(path: Path, value: str) -> Path:
    path.write_text(value)
    path.chmod(0o600)
    return path


def _asset_references(page: Path) -> list[str]:
    html = page.read_text()
    return re.findall(r'(?:src|href)="(/assets/[^"]+)"', html)


def _mail_client(tmp_path: Path) -> TestClient:
    password = "correct horse battery staple"
    settings = Settings(
        mail_ui_enabled=True,
        archive_dir=tmp_path / "archive",
        mail_ui_mcp_token_file=tmp_path / "token",
        admin_credential_file=_private(
            tmp_path / "admin.json", json.dumps(credential_document("admin", password))
        ),
        admin_session_key_file=_private(
            tmp_path / "admin-session", base64.urlsafe_b64encode(b"s" * 32).rstrip(b"=").decode()
        ),
        admin_secure_cookies=False,
    )
    return TestClient(create_mail_app(settings)), password


def _approval_client(tmp_path: Path) -> TestClient:
    key = _private(
        tmp_path / "approval-session", base64.urlsafe_b64encode(b"a" * 32).rstrip(b"=").decode()
    )
    token, _session = AdminSessionAuth(session_key_file=key).issue("admin")
    settings = Settings(
        approval_ui_enabled=True,
        oauth_callback_enabled=True,
        admin_session_key_file=key,
        admin_secure_cookies=False,
    )
    client = TestClient(
        create_approval_app(settings, approvals=ApprovalService(ApprovalRepository()))
    )
    client.cookies.set(SESSION_COOKIE, token)
    return client


@pytest.mark.parametrize(
    ("folder", "page"),
    [("mail_ui", page) for page in MAIL_PAGES] + [("approval_ui", page) for page in APPROVAL_PAGES],
)
def test_every_page_loads_i18n_tokens_and_favicon(folder: str, page: str) -> None:
    html = (ROOT / "apps" / folder / "static" / page).read_text()
    references = _asset_references(ROOT / "apps" / folder / "static" / page)
    for asset in REQUIRED:
        assert asset in references, f"{page} does not load {asset}"
    # The runtime loads before its catalogues, and both before the transport.
    order = [references.index(name) for name in REQUIRED[:3]]
    assert order == sorted(order)
    assert references.index("/assets/locale-zh-CN.js") < references.index("/assets/http.js")
    # Light-only pages would ignore the dark tokens.
    assert 'content="light"' not in html
    assert re.search(r"<title[^>]*>[^<]+ · Evergarden</title>", html)
    assert "data-lang-switch" in html


def test_mail_pages_reference_only_served_assets(tmp_path: Path) -> None:
    client, password = _mail_client(tmp_path)
    login_assets = set(_asset_references(ROOT / "apps/mail_ui/static/login.html"))
    assert login_assets <= LOGIN_PUBLIC
    for asset in sorted(login_assets):
        response = client.get(asset)
        assert response.status_code == 200, asset
        expected = CONTENT_TYPES[Path(asset).suffix]
        assert response.headers["content-type"].startswith(expected), asset
    response = client.post("/api/login", json={"username": "admin", "password": password})
    assert response.status_code == 200
    for page in MAIL_PAGES:
        for asset in _asset_references(ROOT / "apps/mail_ui/static" / page):
            assert client.get(asset).status_code == 200, f"{page}: {asset}"


def test_message_reader_links_preserve_id_and_require_login(tmp_path: Path) -> None:
    client, password = _mail_client(tmp_path)
    message_id = "a" * 24
    target = f"/?message_id={message_id}"
    login_url = "/login?" + urlencode({"next": target})
    detail = f"/api/messages/{message_id}"
    writer = ArchiveWriter(tmp_path / "archive")
    writer.upsert(
        replace(
            message_record(message_id),
            body_html=(
                '<table><tr><td style="color:red">Original layout</td></tr></table>'
                '<script>active code</script><img src="https://img.example.test/pixel">'
                '<a href="https://example.test">Read more</a>'
            ),
        )
    )
    writer.upsert(replace(message_record("b" * 24, uid=2), body_html=""))
    for url in (target, f"/mail/{message_id}", f"/message?id={message_id}"):
        assert client.get(url).request.url.path == "/login"
        assert str(client.get(url).request.url).endswith(login_url)
    for url in (detail, f"{detail}/html", f"{detail}/attachments"):
        assert client.get(url).status_code == 401
    assert client.post("/api/login", json={"username": "admin", "password": password}).is_success
    assert client.get(login_url, follow_redirects=False).headers["location"] == target
    assert client.get(target).is_success
    info = client.get(detail)
    assert info.headers["cache-control"] == "no-store"
    assert info.json()["has_html"] is True
    assert client.get(info.json()["feedback_url"], follow_redirects=False).status_code == 200
    assert info.json()["body_html"] is None
    assert client.get(f"/api/messages/{'b' * 24}").json()["has_html"] is False
    assert client.get(f"/api/messages/{'c' * 24}").status_code == 404
    html = client.get(f"{detail}/html")
    assert 'style="color:red"' in html.text
    assert "Original layout" in html.text
    assert 'target="_blank" rel="noopener noreferrer"' in html.text
    assert "active code" not in html.text
    assert "img.example.test" not in html.text
    assert "sandbox" in html.headers["content-security-policy"]
    assert "default-src 'none'" in html.headers["content-security-policy"]
    assert html.headers["x-frame-options"] == "SAMEORIGIN"
    assert html.headers["cache-control"] == "no-store"


def test_mail_assets_revalidate_without_serving_private_scripts_to_anonymous_users(
    tmp_path: Path,
) -> None:
    client, password = _mail_client(tmp_path)
    style = client.get("/assets/styles.css")
    assert style.headers["cache-control"] == "private, no-cache"
    assert (
        client.get(
            "/assets/styles.css", headers={"If-None-Match": style.headers["etag"]}
        ).status_code
        == 304
    )
    assert client.post("/api/login", json={"username": "admin", "password": password}).is_success
    script = client.get("/assets/app.js")
    assert script.headers["cache-control"] == "private, no-cache"
    headers = {"If-None-Match": script.headers["etag"]}
    assert client.get("/assets/app.js", headers=headers).status_code == 304
    client.cookies.clear()
    assert client.get("/assets/app.js", headers=headers).status_code == 401


def test_approval_pages_reference_only_served_assets(tmp_path: Path) -> None:
    client = _approval_client(tmp_path)
    for page in APPROVAL_PAGES:
        for asset in _asset_references(ROOT / "apps/approval_ui/static" / page):
            response = client.get(asset)
            assert response.status_code == 200, f"{page}: {asset}"
            expected = CONTENT_TYPES[Path(asset).suffix]
            assert response.headers["content-type"].startswith(expected), asset
    client.cookies.clear()
    assert client.get("/assets/review.js").status_code == 401
    for asset in _asset_references(ROOT / "apps/approval_ui/static/oauth-callback.html"):
        assert client.get(asset).status_code == 200, asset


def test_shared_catalogues_are_served_byte_for_byte(tmp_path: Path) -> None:
    client, _password = _mail_client(tmp_path)
    shared = ROOT / "apps/shared_static"
    for asset, path in {
        "/assets/locale-en.js": shared / "locales/en.js",
        "/assets/locale-zh-CN.js": shared / "locales/zh-CN.js",
        "/assets/i18n.js": shared / "i18n.js",
        "/assets/logo.svg": shared / "logo.svg",
    }.items():
        assert client.get(asset).content == path.read_bytes()


def test_server_error_bodies_are_english_with_reason_codes() -> None:
    sources = "\n".join(
        (ROOT / path).read_text()
        for path in [
            "apps/mail_ui/main.py",
            "apps/approval_ui/main.py",
            "evergarden/auth/google_oauth.py",
            "evergarden/mail/credential_admin.py",
            "evergarden/approvals/service.py",
        ]
    )
    assert not re.search(r"[一-鿿]", sources)
    catalogue = (ROOT / "apps/shared_static/locales/en.js").read_text()
    for code in sorted(set(re.findall(r'"([A-Z][A-Z0-9_]{3,}): ', sources))):
        assert f'"server.{code}"' in catalogue, f"{code} has no UI translation"
    for code in sorted(set(re.findall(r'"reason_code": "([A-Z_]+)"', sources))):
        assert f'"server.{code}"' in catalogue, f"{code} has no UI translation"
    # The nginx gateway answers some failures itself with JSON reason codes.
    gateway = (ROOT / "deploy/nginx/evergarden-gateway.conf").read_text()
    gateway_codes = set(re.findall(r'\\?"reason_code\\?":\s*\\?"([A-Z_]+)', gateway))
    assert gateway_codes, "gateway reason codes moved; update this test"
    for name in ["en.js", "zh-CN.js"]:
        text = (ROOT / "apps/shared_static/locales" / name).read_text()
        for code in sorted(gateway_codes):
            assert f'"server.{code}"' in text, f"{code} has no {name} translation"
