"""Pluggable email providers: per-user private sandboxes, live IMAP/POP3/SMTP/JMAP, and Gmail API.

Privacy design:
- User mail server connections and tokens live exclusively in volatile RAM (`_user_connections`
  and `_gmail_tokens`) and can be purged at any moment by the user (`purge_user`).
"""

from __future__ import annotations

import base64
import html
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.message import EmailMessage
from typing import Any, Protocol

import httpx

from email_agent.config import Settings, get_settings
from email_agent.services.mail_protocols import (
    MailConnection,
    fetch_records_via_connection,
    fetch_via_connection,
    send_via_connection,
    verify_connection,
)


@dataclass
class EmailMessageRecord:
    """Structured representation of an email message."""

    sender: str
    recipient: str
    subject: str
    body: str
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


class EmailProvider(Protocol):
    """Interface for inbox reading, credential verification, and sending email."""

    def verify_credentials(
        self,
        email_addr: str,
        password: str,
        expected_email: str,
        expected_password: str,
    ) -> bool:
        """Verify user credentials."""
        ...

    def check_inbox(
        self,
        email_addr: str,
        password: str,
        limit: int = 20,
        query: str = "",
    ) -> str:
        """Fetch recent inbox emails formatted for the LLM."""
        ...

    def send_email(
        self,
        sender_email: str,
        sender_password: str,
        to: str,
        subject: str,
        body: str,
    ) -> str:
        """Send an email and return a confirmation summary."""
        ...


def _seed_inbox_for_user(user_email: str) -> list[EmailMessageRecord]:
    raw_local = user_email.split("@")[0].replace(".", " ").replace("_", " ").strip()
    first_name = (raw_local.split()[0] if raw_local else "Julie").capitalize()
    return [
        EmailMessageRecord(
            sender="Jane <jane@example.com>",
            recipient=user_email,
            subject="Coffee next week?",
            body=(
                f"Hi {first_name},\n"
                "I'm going to be in town next week and was wondering "
                "if we could grab a coffee?\n"
                "- best, Jane (jane@example.com)"
            ),
        ),
    ]


class MockEmailProvider:
    """Per-user isolated email provider for sandboxes, live IMAP/POP3/SMTP/JMAP, and Gmail API."""

    def __init__(self, initial_inbox: list[EmailMessageRecord] | None = None) -> None:
        self._custom_initial = list(initial_inbox) if initial_inbox is not None else None
        self._mailboxes: dict[str, tuple[list[EmailMessageRecord], list[EmailMessageRecord]]] = {}
        self._gmail_tokens: dict[str, str] = {}
        self._user_connections: dict[str, MailConnection] = {}

    def set_gmail_token(self, email_addr: str, access_token: str | None) -> None:
        """Store or clear a Google user's Gmail OAuth access token in volatile RAM."""
        key = email_addr.strip().lower()
        if access_token:
            self._gmail_tokens[key] = access_token
        else:
            self._gmail_tokens.pop(key, None)

    def has_gmail_token(self, email_addr: str) -> bool:
        return email_addr.strip().lower() in self._gmail_tokens

    def set_user_connection(self, email_addr: str, conn: MailConnection | None) -> None:
        """Bind or clear a user's live IMAP/POP3/SMTP/JMAP connection in volatile RAM."""
        key = email_addr.strip().lower()
        if conn is not None:
            self._user_connections[key] = conn
        else:
            self._user_connections.pop(key, None)

    def get_user_connection(self, email_addr: str) -> MailConnection | None:
        return self._user_connections.get(email_addr.strip().lower())

    def purge_user(self, email_addr: str) -> None:
        """Immediately erase all volatile mailbox data, tokens, and connections for a user."""
        key = email_addr.strip().lower()
        self._mailboxes.pop(key, None)
        self._gmail_tokens.pop(key, None)
        self._user_connections.pop(key, None)

    def get_user_mailbox(
        self, email_addr: str | None = None
    ) -> tuple[list[EmailMessageRecord], list[EmailMessageRecord]]:
        """Return isolated (inbox, sent) lists for a specific user email."""
        key = (email_addr or "julie@example.com").strip().lower()
        if key not in self._mailboxes:
            seed = (
                list(self._custom_initial)
                if self._custom_initial is not None
                else _seed_inbox_for_user(key)
            )
            self._mailboxes[key] = (seed, [])
        return self._mailboxes[key]

    @property
    def inbox(self) -> list[EmailMessageRecord]:
        return self.get_user_mailbox("julie@example.com")[0]

    @property
    def sent(self) -> list[EmailMessageRecord]:
        return self.get_user_mailbox("julie@example.com")[1]

    def verify_credentials(
        self,
        email_addr: str,
        password: str,
        expected_email: str,
        expected_password: str,
    ) -> bool:
        return email_addr.strip().lower() == expected_email.strip().lower() and (
            password == expected_password
        )

    def list_mailbox_records(
        self,
        email_addr: str | None = None,
        limit: int = 25,
    ) -> tuple[list[EmailMessageRecord], list[EmailMessageRecord]]:
        """Return live (inbox, sent) records from connected protocol/Gmail, or sandbox fallback."""
        key = (email_addr or "julie@example.com").strip().lower()
        clamped = max(1, min(int(limit), 50))

        # 1. Live IMAP4 / POP3 / JMAP connection
        live_conn = self._user_connections.get(key)
        if live_conn is not None:
            try:
                raw_inbox = fetch_records_via_connection(live_conn, limit=clamped)
                inbox_recs = [
                    EmailMessageRecord(
                        sender=r["sender"],
                        recipient=r["recipient"],
                        subject=r["subject"],
                        body=r["body"],
                        timestamp=r.get("timestamp") or datetime.now(UTC).isoformat(),
                    )
                    for r in raw_inbox
                ]
                _, local_sent = self.get_user_mailbox(key)
                return inbox_recs, list(local_sent)
            except Exception:
                pass

        # 2. Live Gmail OAuth REST API (fetches both INBOX and SENT)
        gmail_token = self._gmail_tokens.get(key)
        if gmail_token:
            gmail_inbox = _fetch_gmail_records(
                gmail_token, default_email=key, label_id="INBOX", limit=clamped
            )
            gmail_sent = _fetch_gmail_records(
                gmail_token, default_email=key, label_id="SENT", limit=min(clamped, 15)
            )
            if gmail_inbox is not None:
                # Reverse gmail_sent so get_mailbox's reversed() renders newest first,
                # or return chronological order matching local user_sent
                ordered_sent = list(reversed(gmail_sent)) if gmail_sent else []
                return gmail_inbox, ordered_sent

        # 3. Private per-user sandbox mailbox
        user_inbox, user_sent = self.get_user_mailbox(key)
        return list(user_inbox[-clamped:]), list(user_sent)

    def check_inbox(
        self,
        email_addr: str,
        password: str,
        limit: int = 20,
        query: str = "",
    ) -> str:
        key = (email_addr or "julie@example.com").strip().lower()
        q_lower = query.strip().lower()

        # 1. User-connected live protocol (IMAP4 / POP3 / JMAP)
        live_conn = self._user_connections.get(key)
        if live_conn is not None:
            return fetch_via_connection(live_conn, limit=limit)

        # 2. User-authorized Gmail OAuth REST API
        gmail_token = self._gmail_tokens.get(key)
        if gmail_token:
            live_result = _fetch_gmail_inbox(gmail_token, limit=limit, query=query.strip())
            if live_result is not None:
                return live_result

        # 3. Private per-user sandbox mailbox
        user_inbox, _ = self.get_user_mailbox(key)
        if not user_inbox:
            return "Inbox is empty."
        messages = user_inbox
        if q_lower:
            messages = [
                m
                for m in messages
                if q_lower in m.sender.lower()
                or q_lower in m.subject.lower()
                or q_lower in m.body.lower()
            ]
            if not messages:
                return f"No emails matched query '{query.strip()}'."
        messages = messages[-limit:]
        formatted = []
        for idx, msg in enumerate(messages, start=1):
            formatted.append(
                f"[{idx}] From: {msg.sender}\n"
                f"    Subject: {msg.subject}\n"
                f"    Body:\n{msg.body}"
            )
        return "\n\n".join(formatted)

    def send_email(
        self,
        sender_email: str,
        sender_password: str,
        to: str,
        subject: str,
        body: str,
    ) -> str:
        key = (sender_email or "julie@example.com").strip().lower()

        # 1. User-connected live protocol (SMTP SSL/STARTTLS or JMAP submission)
        live_conn = self._user_connections.get(key)
        if live_conn is not None:
            result = send_via_connection(
                live_conn, sender=live_conn.username, to=to, subject=subject, body=body
            )
            _, user_sent = self.get_user_mailbox(key)
            user_sent.append(
                EmailMessageRecord(
                    sender=live_conn.username, recipient=to, subject=subject, body=body
                )
            )
            return result

        # 2. User-authorized Gmail OAuth REST API
        gmail_token = self._gmail_tokens.get(key)
        if gmail_token:
            sent_via_gmail = _send_via_gmail_api(
                gmail_token, sender_email=key, to=to, subject=subject, body=body
            )
            if sent_via_gmail:
                _, user_sent = self.get_user_mailbox(key)
                user_sent.append(
                    EmailMessageRecord(sender=key, recipient=to, subject=subject, body=body)
                )
                return f"Email sent via Gmail to {to} with subject '{subject}' and body: {body}"

        # 3. Private per-user sandbox mailbox
        _, user_sent = self.get_user_mailbox(key)
        record = EmailMessageRecord(
            sender=key,
            recipient=to,
            subject=subject,
            body=body,
        )
        user_sent.append(record)
        return f"Email sent to {to} with subject '{subject}' and body: {body}"


class ImapSmtpEmailProvider:
    """Operator-configured server-wide IMAP/POP3 + SMTP provider."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def _build_conn(self, email_addr: str, password: str) -> MailConnection:
        s = self._settings
        if s.incoming_protocol == "pop3":
            return MailConnection(
                username=email_addr,
                password=password,
                incoming_protocol="pop3",
                incoming_host=s.pop3_host,
                incoming_port=s.pop3_port,
                incoming_security=s.pop3_security,
                smtp_host=s.smtp_host,
                smtp_port=s.smtp_port,
                smtp_security=s.smtp_security,
            )
        return MailConnection(
            username=email_addr,
            password=password,
            incoming_protocol="imap",
            incoming_host=s.imap_host,
            incoming_port=s.imap_port,
            incoming_security=s.imap_security,
            smtp_host=s.smtp_host,
            smtp_port=s.smtp_port,
            smtp_security=s.smtp_security,
        )

    def verify_credentials(
        self,
        email_addr: str,
        password: str,
        expected_email: str,
        expected_password: str,
    ) -> bool:
        try:
            verify_connection(self._build_conn(email_addr, password))
            return True
        except ValueError:
            return False

    def check_inbox(
        self,
        email_addr: str,
        password: str,
        limit: int = 20,
        query: str = "",
    ) -> str:
        return fetch_via_connection(self._build_conn(email_addr, password), limit=limit)

    def send_email(
        self,
        sender_email: str,
        sender_password: str,
        to: str,
        subject: str,
        body: str,
    ) -> str:
        return send_via_connection(
            self._build_conn(sender_email, sender_password),
            sender=sender_email,
            to=to,
            subject=subject,
            body=body,
        )


def _decode_gmail_plain_body(payload_node: dict[str, Any]) -> str:
    """Recursively extract decoded text/plain body from a Gmail API message payload."""
    mime = str(payload_node.get("mimeType") or "")
    body_data = (payload_node.get("body") or {}).get("data")
    if mime == "text/plain" and isinstance(body_data, str) and body_data:
        try:
            padded = body_data + "=" * (-len(body_data) % 4)
            return base64.urlsafe_b64decode(padded).decode("utf-8", errors="replace").strip()
        except Exception:
            pass
    for part in payload_node.get("parts") or []:
        if isinstance(part, dict):
            extracted = _decode_gmail_plain_body(part)
            if extracted:
                return extracted
    return ""


def probe_gmail_api_access(access_token: str) -> tuple[bool, str]:
    """Verify that the Gmail REST API is enabled and reachable with this access token."""
    headers = {"Authorization": f"Bearer {access_token}"}
    try:
        with httpx.Client(timeout=12.0) as client:
            res = client.get(
                "https://gmail.googleapis.com/gmail/v1/users/me/messages",
                params={"maxResults": 1},
                headers=headers,
            )
        if res.status_code == 200:
            return True, ""
        err_msg = ""
        try:
            err_msg = str((res.json().get("error") or {}).get("message") or "")
        except Exception:
            err_msg = res.text[:240]
        lower = err_msg.lower()
        if res.status_code == 403 and (
            "has not been used" in lower or "disabled" in lower or "gmail api" in lower
        ):
            return (
                False,
                "Gmail API is not enabled yet in your Google Cloud project. "
                "Open https://console.cloud.google.com/apis/library/gmail.googleapis.com, "
                "click Enable, wait ~30 seconds, and click Sync Gmail again.",
            )
        if res.status_code in {401, 403}:
            return (
                False,
                f"Google denied Gmail access ({err_msg or f'HTTP {res.status_code}'}). "
                "Please ensure you ticked the Gmail permission checkboxes in Google's popup.",
            )
        return False, f"Gmail API returned HTTP {res.status_code}."
    except Exception as exc:
        return False, f"Could not reach Gmail API: {type(exc).__name__}"


def _fetch_gmail_records(
    access_token: str,
    *,
    default_email: str = "",
    label_id: str = "INBOX",
    limit: int = 25,
    query: str = "",
) -> list[EmailMessageRecord] | None:
    headers = {"Authorization": f"Bearer {access_token}"}
    params: dict[str, Any] = {"maxResults": max(1, min(limit, 50)), "labelIds": label_id}
    if query:
        params["q"] = query
    try:
        with httpx.Client(timeout=15.0) as client:
            list_res = client.get(
                "https://gmail.googleapis.com/gmail/v1/users/me/messages",
                params=params,
                headers=headers,
            )
            if list_res.status_code != 200:
                return None
            msg_refs = list_res.json().get("messages") or []
            if not msg_refs:
                return []

            records: list[EmailMessageRecord] = []
            for ref in msg_refs:
                detail = client.get(
                    f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{ref['id']}",
                    params={"format": "full"},
                    headers=headers,
                )
                if detail.status_code != 200:
                    continue
                payload = detail.json()
                p_node = payload.get("payload") or {}
                hdrs = {
                    str(h.get("name") or "").lower(): str(h.get("value") or "")
                    for h in (p_node.get("headers") or [])
                }
                body_text = _decode_gmail_plain_body(p_node)
                if not body_text:
                    body_text = html.unescape(str(payload.get("snippet") or "")).strip()
                records.append(
                    EmailMessageRecord(
                        sender=hdrs.get("from") or default_email or "Unknown",
                        recipient=hdrs.get("to") or default_email or "Unknown",
                        subject=hdrs.get("subject") or "(No subject)",
                        body=body_text[:2000],
                        timestamp=hdrs.get("date") or datetime.now(UTC).isoformat(),
                    )
                )
            return records
    except Exception:
        return None


def _fetch_gmail_inbox(access_token: str, limit: int = 20, query: str = "") -> str | None:
    records = _fetch_gmail_records(
        access_token, label_id="INBOX", limit=limit, query=query
    )
    if records is None:
        return None
    if not records:
        return f"No emails matched query '{query}'." if query else "Inbox is empty."
    return "\n\n".join(
        f"[{idx}] From: {msg.sender}\n"
        f"    Subject: {msg.subject}\n"
        f"    Date: {msg.timestamp}\n"
        f"    Body:\n{msg.body[:1200]}"
        for idx, msg in enumerate(records, start=1)
    )


def _send_via_gmail_api(
    access_token: str,
    *,
    sender_email: str,
    to: str,
    subject: str,
    body: str,
) -> bool:
    msg = EmailMessage()
    msg["From"] = sender_email
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    raw_b64 = base64.urlsafe_b64encode(msg.as_bytes()).rstrip(b"=").decode("ascii")
    try:
        with httpx.Client(timeout=12.0) as client:
            res = client.post(
                "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
                headers={"Authorization": f"Bearer {access_token}"},
                json={"raw": raw_b64},
            )
            return res.status_code in {200, 202}
    except Exception:
        return False


_default_mock_provider = MockEmailProvider()


def get_email_provider(settings: Settings | None = None) -> EmailProvider:
    """Return the configured email provider instance."""
    cfg = settings or get_settings()
    if cfg.backend == "imap_smtp":
        return ImapSmtpEmailProvider(cfg)
    return _default_mock_provider
