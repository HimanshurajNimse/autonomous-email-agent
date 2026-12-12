"""Tests for legal pages, security headers, mail protocols (IMAP/POP3/SMTP/JMAP), and purge."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from email_agent.api import create_app
from email_agent.services.email_provider import MockEmailProvider
from email_agent.services.mail_protocols import MailConnection, validate_mail_host


def test_legal_compliance_pages_and_security_headers() -> None:
    """Verify /privacy, /cookies, /terms, /api/v1/legal/meta, security headers, and zero cookies."""
    app = create_app(model="mock", checkpoint_db=":memory:")
    with TestClient(app) as client:
        priv = client.get("/privacy")
        assert priv.status_code == 200
        assert "set-cookie" not in priv.headers
        assert priv.headers["X-Frame-Options"] == "DENY"
        assert priv.headers["X-Content-Type-Options"] == "nosniff"
        assert priv.headers["Referrer-Policy"] in {
            "strict-origin-when-cross-origin",
            "no-referrer-when-downgrade",
        }
        assert "frame-ancestors 'none'" in priv.headers["Content-Security-Policy"]

        # Verify essential legal & cyber-law disclosures are present
        text = priv.text
        assert "Zero-Cookie" in text
        assert "Google API Services User Data Policy" in text
        assert "GDPR" in text
        assert "CCPA" in text
        assert "Digital Personal Data Protection Act, 2023" in text
        assert "Information Technology Act, 2000" in text
        assert "CAN-SPAM" in text

        cookies_redir = client.get("/cookies", follow_redirects=False)
        assert cookies_redir.status_code == 302
        assert cookies_redir.headers["location"] == "/privacy#cookie-policy"

        terms_redir = client.get("/terms", follow_redirects=False)
        assert terms_redir.status_code == 302
        assert terms_redir.headers["location"] == "/privacy#terms-of-use"

        meta = client.get("/api/v1/legal/meta")
        assert meta.status_code == 200
        assert meta.headers["Cache-Control"] == "no-store"
        m_json = meta.json()
        assert m_json["zero_cookies"] is True
        assert m_json["ephemeral_ram_mode"] is True
        assert len(m_json["supported_protocols"]) >= 4


def test_ssrf_mail_host_protection() -> None:
    """Cloud metadata and link-local addresses must be rejected before connecting."""
    assert validate_mail_host("imap.gmail.com") == "imap.gmail.com"
    assert validate_mail_host("https://api.fastmail.com/jmap/session").startswith("https://")

    for blocked in [
        "169.254.169.254",
        "http://169.254.169.254/latest/meta-data",
        "metadata.google.internal",
        "0.0.0.0",
        "fe80::1",
    ]:
        with pytest.raises(ValueError):
            validate_mail_host(blocked)


def test_multi_protocol_mail_connect_and_right_to_erasure_purge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Connect custom mail protocol (IMAP/POP3/JMAP) in RAM, execute tools, and purge all data."""
    provider = MockEmailProvider()
    app = create_app(model="mock", provider=provider, checkpoint_db=":memory:")

    monkeypatch.setattr("email_agent.api.verify_connection", lambda conn: None)
    monkeypatch.setattr(
        "email_agent.services.email_provider.fetch_via_connection",
        lambda conn, limit=5: (
            f"[1] Live {conn.incoming_protocol.upper()} inbox for {conn.username}"
        ),
    )
    monkeypatch.setattr(
        "email_agent.services.email_provider.send_via_connection",
        lambda conn, sender, to, subject, body: (
            f"Email sent to {to} via {conn.incoming_protocol.upper()} ({subject})"
        ),
    )

    with TestClient(app) as client:
        login = client.post(
            "/api/v1/auth/login",
            json={"email": "julie@example.com", "password": "password123"},
        )
        token = login.json()["access_token"]
        hdrs = {"Authorization": f"Bearer {token}"}

        # Connect JMAP protocol in volatile RAM
        conn_res = client.post(
            "/api/v1/mail/connect",
            headers=hdrs,
            json={
                "username": "julie@fastmail.com",
                "password": "fmu1-secret-token",
                "incoming_protocol": "jmap",
                "jmap_url": "https://api.fastmail.com/jmap/session",
            },
        )
        assert conn_res.status_code == 200
        assert conn_res.json()["protocol"] == "JMAP"
        # Ensure password is NEVER leaked in summary
        assert "password" not in conn_res.json()["summary"]

        # Agent check_inbox now routes through connected JMAP protocol
        chat_in = client.post(
            "/api/v1/chat",
            headers=hdrs,
            json={"thread_id": "proto-t1", "message": "Check my inbox"},
        )
        assert "Live JMAP inbox for julie@fastmail.com" in chat_in.json()["reply"]

        # Switch to POP3 + SMTP
        pop_res = client.post(
            "/api/v1/mail/connect",
            headers=hdrs,
            json={
                "username": "julie@outlook.com",
                "password": "app-password",
                "incoming_protocol": "pop3",
                "incoming_host": "outlook.office365.com",
                "incoming_port": 995,
                "incoming_security": "ssl",
                "smtp_host": "smtp.office365.com",
                "smtp_port": 587,
                "smtp_security": "starttls",
            },
        )
        assert pop_res.status_code == 200
        assert pop_res.json()["protocol"] == "POP3"
        active_conn: MailConnection | None = provider.get_user_connection("julie@example.com")
        assert active_conn is not None and active_conn.incoming_protocol == "pop3"

        # Exercise 1-click Right-to-Erasure Purge
        purge = client.request(
            "DELETE",
            "/api/v1/session/purge",
            headers=hdrs,
            json={"thread_ids": ["proto-t1"], "delete_account": False},
        )
        assert purge.status_code == 200
        assert "Clear-Site-Data" in purge.headers
        assert provider.get_user_connection("julie@example.com") is None
        assert client.get("/api/v1/threads/proto-t1").status_code == 404
        assert len(client.cookies) == 0


def test_zero_config_auto_discovery_on_login(monkeypatch: pytest.MonkeyPatch) -> None:
    """Logging in with a real domain auto-discovers mail protocols invisibly without user setup."""
    provider = MockEmailProvider()
    app = create_app(model="mock", provider=provider, checkpoint_db=":memory:")

    def _fake_verify(conn: MailConnection) -> None:
        if conn.incoming_protocol == "jmap" and "fastmail.com" in conn.jmap_url:
            return
        raise ValueError("Not reachable")

    monkeypatch.setattr("email_agent.services.mail_protocols.verify_connection", _fake_verify)

    with TestClient(app) as client:
        res = client.post(
            "/api/v1/auth/login",
            json={"email": "maya@fastmail.com", "password": "fmu1-live-token"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["authenticated"] is True
        assert data["mail_connected"] is True
        assert data["mail_protocol"] == "JMAP"
