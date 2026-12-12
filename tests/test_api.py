"""FastAPI tests covering zero-cookie Bearer auth, Google OAuth/GIS, and SQLite/RAM state."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from email_agent.api import create_app
from email_agent.config import Settings
from email_agent.services.auth_service import UserSession
from email_agent.services.email_provider import MockEmailProvider


def test_health_and_missing_api_key_handling(monkeypatch: pytest.MonkeyPatch) -> None:
    """Health check reports Gemini+Groq+Zero-Cookie status and /chat returns 503 when unset."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    app = create_app(
        model="google_genai:gemini-3.5-flash-lite",
        fallback_model="groq:openai/gpt-oss-120b",
        checkpoint_db=":memory:",
    )
    with TestClient(app) as client:
        ui_res = client.get("/")
        assert ui_res.status_code == 200
        assert "text/html" in ui_res.headers["content-type"]
        assert "Email Agent" in ui_res.text
        assert "set-cookie" not in ui_res.headers

        assert client.get("/static/styles.css").status_code == 200
        assert client.get("/static/app.js").status_code == 200
        assert client.get("/static/legal.js").status_code == 200

        info_res = client.get("/api/v1/info")
        assert info_res.status_code == 200
        assert info_res.json()["service"] == "email-agent"
        assert info_res.json()["privacy_url"] == "/privacy"

        health_res = client.get("/health")
        assert health_res.status_code == 200
        body = health_res.json()
        assert body["status"] == "ok"
        assert body["zero_cookies"] is True
        assert body["ephemeral_ram_mode"] is True
        assert body["primary_key_configured"] is False
        assert body["fallback_key_configured"] is False
        assert body["api_key_configured"] is False

        chat_res = client.post("/api/v1/chat", json={"message": "Hello"})
        assert chat_res.status_code == 503
        assert "GEMINI_API_KEY" in chat_res.json()["detail"]

        demo_res = client.post(
            "/api/v1/chat",
            json={"message": "Check my inbox", "provider_mode": "mock"},
        )
        assert demo_res.status_code == 200
        assert demo_res.json()["authenticated"] is False
        assert len(client.cookies) == 0


def test_full_api_workflow_with_optional_sqlite(tmp_path: Path) -> None:
    """Verify multi-turn auth, inbox, HITL conflict guard, edit resume, and zero cookies."""
    sqlite_file = tmp_path / "test_checkpoints.sqlite"
    provider = MockEmailProvider()
    app = create_app(
        model="mock",
        provider=provider,
        checkpoint_db=str(sqlite_file),
    )

    with TestClient(app) as client:
        assert client.get("/api/v1/threads/does-not-exist").status_code == 404

        r1 = client.post("/api/v1/chat", json={"message": "Read my inbox"})
        assert r1.status_code == 200
        thread_id = r1.json()["thread_id"]
        assert r1.json()["authenticated"] is False

        r2 = client.post(
            "/api/v1/chat",
            json={
                "thread_id": thread_id,
                "message": "Login as julie@example.com with password password123",
            },
        )
        assert r2.status_code == 200
        assert r2.json()["authenticated"] is True

        r3 = client.post(
            "/api/v1/chat",
            json={"thread_id": thread_id, "message": "Check my inbox"},
        )
        assert "jane@example.com" in r3.json()["reply"]

        r4 = client.post(
            "/api/v1/chat",
            json={
                "thread_id": thread_id,
                "message": "Send email to jane@example.com subject: Coffee body: Friday at 3pm?",
            },
        )
        assert r4.json()["status"] == "interrupted"

        conflict = client.post(
            "/api/v1/chat",
            json={"thread_id": thread_id, "message": "Another message"},
        )
        assert conflict.status_code == 409

        r5 = client.post(
            "/api/v1/chat/resume",
            json={
                "thread_id": thread_id,
                "decisions": [
                    {
                        "type": "edit",
                        "args": {"body": "Thursday at 2pm works even better!"},
                    }
                ],
            },
        )
        assert r5.status_code == 200
        assert r5.json()["status"] == "completed"
        assert provider.sent[0].body == "Thursday at 2pm works even better!"
        assert len(client.cookies) == 0


def test_dedicated_bearer_auth_login_and_logout_zero_cookies() -> None:
    """POST /api/v1/auth/login issues stateless Bearer token with zero cookies."""
    provider = MockEmailProvider()
    app = create_app(model="mock", provider=provider, checkpoint_db=":memory:")

    with TestClient(app) as client:
        bad = client.post(
            "/api/v1/auth/login",
            json={"thread_id": "auth-t", "email": "julie@example.com", "password": "wrong"},
        )
        assert bad.status_code == 401
        assert "set-cookie" not in bad.headers

        ok = client.post(
            "/api/v1/auth/login",
            json={
                "thread_id": "auth-t",
                "email": "julie@example.com",
                "password": "password123",
            },
        )
        assert ok.status_code == 200
        assert "set-cookie" not in ok.headers
        token = ok.json()["access_token"]
        assert token

        headers = {"Authorization": f"Bearer {token}"}
        inbox_res = client.post(
            "/api/v1/chat",
            headers=headers,
            json={"thread_id": "auth-t", "message": "Check my inbox"},
        )
        assert inbox_res.status_code == 200
        assert "jane@example.com" in inbox_res.json()["reply"]

        out = client.post(
            "/api/v1/auth/logout",
            headers=headers,
            json={"thread_id": "auth-t"},
        )
        assert out.status_code == 200
        assert "Clear-Site-Data" in out.headers
        assert "set-cookie" not in out.headers

        locked_res = client.post(
            "/api/v1/chat",
            json={"thread_id": "auth-t", "message": "Check my inbox"},
        )
        assert locked_res.json()["authenticated"] is False


def test_cookie_free_google_oauth_gis_signup_and_user_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify cookie-free Google OAuth (#auth_token), GIS JWT, sign-up, and 403 isolation."""
    cfg = Settings(
        model="mock",
        fallback_model="",
        google_client_id="12345-test.apps.googleusercontent.com",
        google_client_secret="GOCSPX-test-secret",
        session_secret="unit-test-hmac-secret",
    )
    provider = MockEmailProvider()
    app = create_app(settings=cfg, model="mock", provider=provider, checkpoint_db=":memory:")

    async def _fake_exchange(**kwargs: object) -> tuple[UserSession, None, str]:
        assert kwargs["code"] == "valid-google-code"
        return (
            UserSession(
                email="alice@gmail.com",
                name="Alice Chen",
                picture="https://example.com/alice.png",
                auth_provider="google",
            ),
            None,
            "openid email profile",
        )

    def _fake_gis_verify(credential: str, client_id: str) -> UserSession:
        assert credential == "valid.gis.jwt.token"
        assert client_id == cfg.google_client_id
        return UserSession(email="bob@gmail.com", name="Bob Patel", auth_provider="google")

    monkeypatch.setattr("email_agent.api.exchange_google_code_for_user", _fake_exchange)
    monkeypatch.setattr("email_agent.api.verify_google_gis_credential", _fake_gis_verify)

    with TestClient(app) as client:
        # 1. Alice signs in via cookie-free Google OAuth 2.0 + PKCE
        start_res = client.get(
            "/api/v1/auth/google/login?thread_id=alice-thread",
            follow_redirects=False,
        )
        assert start_res.status_code == 302
        assert "set-cookie" not in start_res.headers
        loc_parsed = urlparse(start_res.headers["location"])
        oauth_state = parse_qs(loc_parsed.query)["state"][0]

        cb_res = client.get(
            f"/api/v1/auth/google/callback?code=valid-google-code&state={oauth_state}",
            follow_redirects=False,
        )
        assert cb_res.status_code == 302
        assert "set-cookie" not in cb_res.headers
        frag_params = parse_qs(urlparse(cb_res.headers["location"]).fragment)
        alice_token = frag_params["auth_token"][0]
        alice_hdr = {"Authorization": f"Bearer {alice_token}"}

        me_alice = client.get("/api/v1/auth/me", headers=alice_hdr).json()
        assert me_alice["authenticated"] is True
        assert me_alice["authenticated_email"] == "alice@gmail.com"

        c_alice = client.post(
            "/api/v1/chat",
            headers=alice_hdr,
            json={"thread_id": "alice-new", "message": "Check my inbox"},
        )
        assert "Hi Alice" in c_alice.json()["reply"]

        client.post(
            "/api/v1/chat",
            headers=alice_hdr,
            json={
                "thread_id": "alice-new",
                "message": "Reply to jane@example.com subject: Hi body: Alice here!",
            },
        )
        client.post(
            "/api/v1/chat/resume",
            headers=alice_hdr,
            json={"thread_id": "alice-new", "decisions": [{"type": "approve"}]},
        )
        assert len(client.get("/api/v1/mailbox", headers=alice_hdr).json()["sent"]) == 1

        # 2. Bob signs in via GIS JWT -> isolated mailbox & 403 on Alice's thread
        gis_res = client.post(
            "/api/v1/auth/google/credential",
            json={"credential": "valid.gis.jwt.token", "thread_id": "bob-thread"},
        )
        assert gis_res.status_code == 200
        assert "set-cookie" not in gis_res.headers
        bob_hdr = {"Authorization": f"Bearer {gis_res.json()['access_token']}"}

        mb_bob = client.get("/api/v1/mailbox", headers=bob_hdr).json()
        assert mb_bob["active_email"] == "bob@gmail.com"
        assert len(mb_bob["sent"]) == 0
        assert client.get("/api/v1/threads/alice-new", headers=bob_hdr).status_code == 403

        # 3. Carol registers an account (no cookies set)
        reg = client.post(
            "/api/v1/auth/register",
            json={"email": "carol@company.org", "password": "securePassword99", "name": "Carol"},
        )
        assert reg.status_code == 200
        assert "set-cookie" not in reg.headers
        assert len(client.cookies) == 0


def test_google_gis_credential_allows_windows_clock_skew(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure GIS JWT verification passes clock_skew_in_seconds=60 for minor local clock drift."""
    from email_agent.services.auth_service import verify_google_gis_credential

    captured: dict[str, object] = {}

    def _mock_verify(
        id_token: str,
        request: object,
        audience: str | None = None,
        clock_skew_in_seconds: int = 0,
    ) -> dict[str, object]:
        captured["clock_skew_in_seconds"] = clock_skew_in_seconds
        captured["audience"] = audience
        return {
            "iss": "https://accounts.google.com",
            "email": "deven@gmail.com",
            "email_verified": True,
            "name": "Deven",
        }

    monkeypatch.setattr(
        "email_agent.services.auth_service.google_id_token.verify_oauth2_token",
        _mock_verify,
    )
    session = verify_google_gis_credential("jwt-token", "97777-test.apps.googleusercontent.com")
    assert captured["clock_skew_in_seconds"] == 60
    assert session.email == "deven@gmail.com"
    assert session.auth_provider == "google"


def test_gmail_oauth_token_sync_makes_all_live_emails_visible(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify 1-click Gmail OAuth token sync surfaces real Gmail Inbox & Sent emails in UI & AI."""
    from email_agent.services.email_provider import EmailMessageRecord

    cfg = Settings(
        model="mock",
        fallback_model="",
        google_client_id="97777-test.apps.googleusercontent.com",
        session_secret="unit-test-secret",
    )
    provider = MockEmailProvider()
    app = create_app(settings=cfg, model="mock", provider=provider, checkpoint_db=":memory:")

    async def _fake_verify_oauth_token(
        access_token: str,
        client_id: str,
    ) -> tuple[UserSession, str]:
        assert access_token == "ya29.live-gmail-access-token"
        assert client_id == cfg.google_client_id
        return (
            UserSession(email="deven@gmail.com", name="Deven", auth_provider="google"),
            "openid email profile https://www.googleapis.com/auth/gmail.readonly",
        )

    def _fake_fetch_gmail_records(
        access_token: str,
        *,
        default_email: str = "",
        label_id: str = "INBOX",
        limit: int = 25,
        query: str = "",
    ) -> list[EmailMessageRecord]:
        if label_id == "SENT":
            return [
                EmailMessageRecord(
                    sender="deven@gmail.com",
                    recipient="team@company.com",
                    subject="Project update",
                    body="Sent from real Gmail!",
                )
            ]
        return [
            EmailMessageRecord(
                sender="Boss <boss@company.com>",
                recipient="deven@gmail.com",
                subject=f"Real Gmail Email #{i}",
                body=f"Real message content #{i}",
            )
            for i in range(1, 13)
        ]

    monkeypatch.setattr(
        "email_agent.api.verify_google_oauth_access_token",
        _fake_verify_oauth_token,
    )
    monkeypatch.setattr(
        "email_agent.api.probe_gmail_api_access",
        lambda token: (True, ""),
    )
    monkeypatch.setattr(
        "email_agent.services.email_provider._fetch_gmail_records",
        _fake_fetch_gmail_records,
    )

    with TestClient(app) as client:
        sync_res = client.post(
            "/api/v1/auth/google/token",
            json={"access_token": "ya29.live-gmail-access-token", "thread_id": "gmail-t1"},
        )
        assert sync_res.status_code == 200
        assert "set-cookie" not in sync_res.headers
        sync_data = sync_res.json()
        assert sync_data["mail_connected"] is True
        assert sync_data["mail_protocol"] == "GMAIL_OAUTH"
        hdrs = {"Authorization": f"Bearer {sync_data['access_token']}"}

        # GET /api/v1/mailbox now returns all 12 real Gmail emails + real Sent email
        mb = client.get("/api/v1/mailbox", headers=hdrs).json()
        assert mb["active_protocol"] == "GMAIL_OAUTH"
        assert len(mb["inbox"]) == 12
        assert mb["inbox"][0]["subject"] == "Real Gmail Email #1"
        assert len(mb["sent"]) == 1
        assert mb["sent"][0]["subject"] == "Project update"

        # AI chat check_inbox also sees all 12 real Gmail emails (no longer capped at 5)
        chat_res = client.post(
            "/api/v1/chat",
            headers=hdrs,
            json={"thread_id": "gmail-t1", "message": "Check my inbox"},
        )
        assert chat_res.status_code == 200
        assert "Real Gmail Email #12" in chat_res.json()["reply"]
