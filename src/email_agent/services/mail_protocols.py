"""Standards-based mail protocols: IMAP4, POP3, SMTP (SSL/STARTTLS), and JMAP (RFC 8620/8621).

Credentials passed to these helpers are used strictly for live TLS connections in volatile RAM
and are never logged or written to disk.
"""

from __future__ import annotations

import email
import imaplib
import ipaddress
import poplib
import smtplib
import ssl
from dataclasses import dataclass
from email.header import decode_header
from email.message import EmailMessage, Message
from email.utils import formataddr, formatdate, make_msgid
from typing import Any, Literal
from urllib.parse import urlparse

import httpx

Security = Literal["ssl", "starttls"]
Incoming = Literal["imap", "pop3", "jmap"]

_TIMEOUT = 20


def validate_mail_host(host: str, *, allow_loopback: bool = True) -> str:
    """Validate a mail hostname/URL against SSRF link-local/metadata IP ranges."""
    cleaned = host.strip()
    if not cleaned:
        raise ValueError("Mail server host is required.")

    # Extract hostname if a full HTTPS URL was given (for JMAP)
    parsed_host = urlparse(cleaned).hostname if "://" in cleaned else cleaned
    if not parsed_host:
        raise ValueError("Invalid mail server host.")

    try:
        ip = ipaddress.ip_address(parsed_host)
    except ValueError:
        # Domain name — disallow internal metadata hostnames
        lowered = parsed_host.lower()
        if lowered in {"metadata.google.internal", "metadata", "instance-data"}:
            raise ValueError("Disallowed mail server host.") from None
        return cleaned

    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise ValueError("Disallowed mail server IP address.")
    if ip.is_loopback and not allow_loopback:
        raise ValueError("Loopback mail hosts are disabled on this server.")
    return cleaned


@dataclass
class MailConnection:
    """Connection details for a user's own mailbox (held in volatile server RAM only)."""

    username: str
    password: str
    incoming_protocol: Incoming = "imap"
    incoming_host: str = ""
    incoming_port: int = 993
    incoming_security: Security = "ssl"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_security: Security = "starttls"
    jmap_url: str = ""

    def public_summary(self) -> dict[str, object]:
        """Return non-secret connection details safe to display in the UI."""
        return {
            "username": self.username,
            "incoming_protocol": self.incoming_protocol,
            "incoming_host": self.incoming_host,
            "incoming_port": self.incoming_port,
            "incoming_security": self.incoming_security,
            "smtp_host": self.smtp_host,
            "smtp_port": self.smtp_port,
            "smtp_security": self.smtp_security,
            "jmap_url": self.jmap_url,
        }


# Well-known provider presets across IMAP, POP3, SMTP, and JMAP.
MAIL_PRESETS: dict[str, dict[str, object]] = {
    "gmail": {
        "label": "Gmail / Google Workspace (App Password)",
        "imap": ("imap.gmail.com", 993, "ssl"),
        "pop3": ("pop.gmail.com", 995, "ssl"),
        "smtp": ("smtp.gmail.com", 587, "starttls"),
        "jmap_url": "",
    },
    "outlook": {
        "label": "Outlook / Microsoft 365",
        "imap": ("outlook.office365.com", 993, "ssl"),
        "pop3": ("outlook.office365.com", 995, "ssl"),
        "smtp": ("smtp.office365.com", 587, "starttls"),
        "jmap_url": "",
    },
    "yahoo": {
        "label": "Yahoo Mail",
        "imap": ("imap.mail.yahoo.com", 993, "ssl"),
        "pop3": ("pop.mail.yahoo.com", 995, "ssl"),
        "smtp": ("smtp.mail.yahoo.com", 465, "ssl"),
        "jmap_url": "",
    },
    "icloud": {
        "label": "iCloud Mail",
        "imap": ("imap.mail.me.com", 993, "ssl"),
        "pop3": None,
        "smtp": ("smtp.mail.me.com", 587, "starttls"),
        "jmap_url": "",
    },
    "zoho": {
        "label": "Zoho Mail",
        "imap": ("imap.zoho.com", 993, "ssl"),
        "pop3": ("pop.zoho.com", 995, "ssl"),
        "smtp": ("smtp.zoho.com", 465, "ssl"),
        "jmap_url": "",
    },
    "fastmail": {
        "label": "Fastmail (IMAP/SMTP or JMAP)",
        "imap": ("imap.fastmail.com", 993, "ssl"),
        "pop3": ("pop.fastmail.com", 995, "ssl"),
        "smtp": ("smtp.fastmail.com", 465, "ssl"),
        "jmap_url": "https://api.fastmail.com/jmap/session",
    },
    "proton": {
        "label": "Proton Mail (via Local Proton Bridge)",
        "imap": ("127.0.0.1", 1143, "starttls"),
        "pop3": None,
        "smtp": ("127.0.0.1", 1025, "starttls"),
        "jmap_url": "",
    },
}

_DOMAIN_TO_PRESET: dict[str, str] = {
    "gmail.com": "gmail",
    "googlemail.com": "gmail",
    "outlook.com": "outlook",
    "hotmail.com": "outlook",
    "live.com": "outlook",
    "msn.com": "outlook",
    "yahoo.com": "yahoo",
    "ymail.com": "yahoo",
    "icloud.com": "icloud",
    "me.com": "icloud",
    "mac.com": "icloud",
    "zoho.com": "zoho",
    "zohomail.com": "zoho",
    "fastmail.com": "fastmail",
    "fastmail.fm": "fastmail",
    "proton.me": "proton",
    "protonmail.com": "proton",
}


def auto_discover_connection(email_addr: str, password: str) -> MailConnection | None:
    """Automatically detect and verify mail protocols from an email address without user setup.

    Tries known provider settings (JMAP/IMAP/POP3 + SMTP) or standard domain conventions
    (`imap.<domain>`, `pop.<domain>`, `mail.<domain>`) silently in the background.
    Returns a verified `MailConnection` if reachable, or `None` when offline/sandbox.
    """
    clean_email = email_addr.strip()
    if "@" not in clean_email:
        return None
    domain = clean_email.rsplit("@", 1)[1].lower()
    if domain in {"example.com", "example.org", "example.net", "localhost", "test.local"}:
        return None

    candidates: list[MailConnection] = []
    preset_key = _DOMAIN_TO_PRESET.get(domain)
    effective_pwd = (
        password.replace(" ", "")
        if preset_key == "gmail" and len(password.replace(" ", "")) == 16
        else password
    )
    if preset_key:
        preset = MAIL_PRESETS[preset_key]
        jmap_url = str(preset.get("jmap_url") or "")
        smtp_cfg = preset.get("smtp")
        imap_cfg = preset.get("imap")
        pop_cfg = preset.get("pop3")

        if jmap_url:
            candidates.append(
                MailConnection(
                    username=clean_email,
                    password=effective_pwd,
                    incoming_protocol="jmap",
                    jmap_url=jmap_url,
                )
            )
        if isinstance(imap_cfg, tuple) and isinstance(smtp_cfg, tuple):
            candidates.append(
                MailConnection(
                    username=clean_email,
                    password=effective_pwd,
                    incoming_protocol="imap",
                    incoming_host=str(imap_cfg[0]),
                    incoming_port=int(imap_cfg[1]),
                    incoming_security=imap_cfg[2],
                    smtp_host=str(smtp_cfg[0]),
                    smtp_port=int(smtp_cfg[1]),
                    smtp_security=smtp_cfg[2],
                )
            )
        if isinstance(pop_cfg, tuple) and isinstance(smtp_cfg, tuple):
            candidates.append(
                MailConnection(
                    username=clean_email,
                    password=effective_pwd,
                    incoming_protocol="pop3",
                    incoming_host=str(pop_cfg[0]),
                    incoming_port=int(pop_cfg[1]),
                    incoming_security=pop_cfg[2],
                    smtp_host=str(smtp_cfg[0]),
                    smtp_port=int(smtp_cfg[1]),
                    smtp_security=smtp_cfg[2],
                )
            )
    else:
        for in_proto, in_host, in_port in [
            ("imap", f"imap.{domain}", 993),
            ("imap", f"mail.{domain}", 993),
            ("pop3", f"pop.{domain}", 995),
        ]:
            candidates.append(
                MailConnection(
                    username=clean_email,
                    password=password,
                    incoming_protocol=in_proto,  # type: ignore[arg-type]
                    incoming_host=in_host,
                    incoming_port=in_port,
                    incoming_security="ssl",
                    smtp_host=f"smtp.{domain}",
                    smtp_port=587,
                    smtp_security="starttls",
                )
            )

    for candidate in candidates:
        try:
            verify_connection(candidate)
            return candidate
        except ValueError:
            continue
    return None


def _tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _decode_header_value(raw_value: str | None) -> str:
    if not raw_value:
        return ""
    parts: list[str] = []
    for part, charset in decode_header(raw_value):
        if isinstance(part, bytes):
            parts.append(part.decode(charset or "utf-8", errors="replace"))
        else:
            parts.append(part)
    return "".join(parts)


def _plain_body(msg: Message) -> str:
    if msg.is_multipart():
        for part in msg.walk():
            disposition = str(part.get("Content-Disposition") or "")
            if part.get_content_type() == "text/plain" and "attachment" not in disposition:
                payload = part.get_payload(decode=True)
                if isinstance(payload, bytes):
                    return payload.decode(
                        part.get_content_charset() or "utf-8", errors="replace"
                    ).strip()
        return "(No plain-text body)"
    payload = msg.get_payload(decode=True)
    if isinstance(payload, bytes):
        return payload.decode(msg.get_content_charset() or "utf-8", errors="replace").strip()
    return str(payload or "").strip()


def _messages_to_dicts(parsed: list[Message], default_recipient: str) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    for msg in parsed:
        records.append(
            {
                "sender": _decode_header_value(msg.get("From")) or "Unknown",
                "recipient": _decode_header_value(msg.get("To")) or default_recipient,
                "subject": _decode_header_value(msg.get("Subject")) or "(No subject)",
                "body": _plain_body(msg)[:2000],
                "timestamp": _decode_header_value(msg.get("Date")) or "",
            }
        )
    return records


def _format_messages(parsed: list[Message]) -> str:
    if not parsed:
        return "Inbox is empty."
    lines: list[str] = []
    for idx, msg in enumerate(parsed, start=1):
        lines.append(
            f"[{idx}] From: {_decode_header_value(msg.get('From'))}\n"
            f"    Subject: {_decode_header_value(msg.get('Subject'))}\n"
            f"    Body:\n{_plain_body(msg)[:1200]}"
        )
    return "\n\n".join(lines)


# ---------------------------------------------------------------------------
# IMAP4 (SSL 993 / STARTTLS 143)
# ---------------------------------------------------------------------------


def _imap_connect(host: str, port: int, security: Security) -> imaplib.IMAP4:
    validate_mail_host(host)
    if security == "ssl":
        return imaplib.IMAP4_SSL(host, port, ssl_context=_tls_context(), timeout=_TIMEOUT)
    client = imaplib.IMAP4(host, port, timeout=_TIMEOUT)
    client.starttls(ssl_context=_tls_context())
    return client


def _imap_fetch_messages(conn: MailConnection, limit: int = 20) -> list[Message]:
    client = _imap_connect(conn.incoming_host, conn.incoming_port, conn.incoming_security)
    try:
        client.login(conn.username, conn.password)
        client.select("INBOX", readonly=True)
        status, data = client.search(None, "ALL")
        if status != "OK" or not data or not data[0]:
            return []
        parsed: list[Message] = []
        for msg_id in reversed(data[0].split()[-limit:]):
            f_status, msg_data = client.fetch(msg_id, "(BODY.PEEK[])")
            if f_status != "OK" or not msg_data:
                continue
            raw = next(
                (i[1] for i in msg_data if isinstance(i, tuple) and isinstance(i[1], bytes)),
                None,
            )
            if raw is not None:
                parsed.append(email.message_from_bytes(raw))
        return parsed
    finally:
        try:
            client.logout()
        except Exception:
            pass


def imap_fetch(conn: MailConnection, limit: int = 20) -> str:
    """Read newest messages via IMAP4 in read-only mode (BODY.PEEK preserves unread flags)."""
    return _format_messages(_imap_fetch_messages(conn, limit=limit))


# ---------------------------------------------------------------------------
# POP3 (SSL 995 / STLS 110)
# ---------------------------------------------------------------------------


def _pop3_connect(host: str, port: int, security: Security) -> poplib.POP3:
    validate_mail_host(host)
    if security == "ssl":
        return poplib.POP3_SSL(host, port, context=_tls_context(), timeout=_TIMEOUT)
    client = poplib.POP3(host, port, timeout=_TIMEOUT)
    client.stls(context=_tls_context())
    return client


def _pop3_fetch_messages(conn: MailConnection, limit: int = 20) -> list[Message]:
    client = _pop3_connect(conn.incoming_host, conn.incoming_port, conn.incoming_security)
    try:
        client.user(conn.username)
        client.pass_(conn.password)
        count, _ = client.stat()
        if count == 0:
            return []
        parsed: list[Message] = []
        for num in range(count, max(0, count - limit), -1):
            _, lines, _ = client.retr(num)
            parsed.append(email.message_from_bytes(b"\r\n".join(lines)))
        return parsed
    finally:
        try:
            client.rset()
            client.quit()
        except Exception:
            pass


def pop3_fetch(conn: MailConnection, limit: int = 20) -> str:
    """Read newest messages via POP3 without deleting any messages on the server."""
    return _format_messages(_pop3_fetch_messages(conn, limit=limit))


# ---------------------------------------------------------------------------
# SMTP (STARTTLS 587 / Implicit SSL 465)
# ---------------------------------------------------------------------------


def _smtp_connect(host: str, port: int, security: Security) -> smtplib.SMTP:
    validate_mail_host(host)
    if security == "ssl":
        return smtplib.SMTP_SSL(host, port, context=_tls_context(), timeout=_TIMEOUT)
    client = smtplib.SMTP(host, port, timeout=_TIMEOUT)
    client.ehlo()
    client.starttls(context=_tls_context())
    client.ehlo()
    return client


def smtp_send(conn: MailConnection, *, sender: str, to: str, subject: str, body: str) -> str:
    """Send an RFC 5322 compliant email over TLS-encrypted SMTP."""
    msg = EmailMessage()
    msg["From"] = formataddr(("", sender)) if "<" not in sender else sender
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid()
    msg.set_content(body)

    client = _smtp_connect(conn.smtp_host, conn.smtp_port, conn.smtp_security)
    try:
        client.login(conn.username, conn.password)
        client.send_message(msg)
    finally:
        try:
            client.quit()
        except Exception:
            pass
    return f"Email sent to {to} with subject '{subject}' and body: {body}"


# ---------------------------------------------------------------------------
# JMAP (RFC 8620 / RFC 8621 over HTTPS)
# ---------------------------------------------------------------------------


def _jmap_headers_and_auth(conn: MailConnection) -> tuple[dict[str, str], httpx.Auth | None]:
    # Support both API Bearer tokens (e.g. Fastmail fmu1-...) and HTTP Basic auth
    pwd = conn.password.strip()
    if pwd.startswith("fmu1-") or pwd.lower().startswith("bearer "):
        token = pwd[7:].strip() if pwd.lower().startswith("bearer ") else pwd
        return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}, None
    return {"Content-Type": "application/json"}, httpx.BasicAuth(conn.username, conn.password)


def _jmap_resolve_session(client: httpx.Client, session_url: str) -> tuple[str, str]:
    validate_mail_host(session_url)
    if not session_url.lower().startswith("https://"):
        raise ValueError("JMAP session URL must use https://.")
    res = client.get(session_url)
    if res.status_code != 200:
        raise ValueError(f"JMAP session discovery failed (HTTP {res.status_code}).")
    data = res.json()
    api_url = str(data.get("apiUrl") or "")
    primary_accounts = data.get("primaryAccounts") or {}
    account_id = str(
        primary_accounts.get("urn:ietf:params:jmap:mail")
        or next(iter((data.get("accounts") or {}).keys()), "")
    )
    if not api_url or not account_id:
        raise ValueError("JMAP server did not advertise urn:ietf:params:jmap:mail support.")
    validate_mail_host(api_url)
    return api_url, account_id


def _jmap_fetch_records(conn: MailConnection, limit: int = 20) -> list[dict[str, str]]:
    headers, auth = _jmap_headers_and_auth(conn)
    with httpx.Client(
        timeout=_TIMEOUT, headers=headers, auth=auth, follow_redirects=True
    ) as client:
        api_url, account_id = _jmap_resolve_session(client, conn.jmap_url)

        # Find Inbox mailbox id, then query newest emails
        mb_res = client.post(
            api_url,
            json={
                "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                "methodCalls": [
                    [
                        "Mailbox/query",
                        {"accountId": account_id, "filter": {"role": "inbox"}},
                        "m0",
                    ]
                ],
            },
        )
        mb_ids = (
            mb_res.json().get("methodResponses", [[None, {}]])[0][1].get("ids") or []
            if mb_res.status_code == 200
            else []
        )
        email_filter: dict[str, Any] = {"inMailbox": mb_ids[0]} if mb_ids else {}

        q_res = client.post(
            api_url,
            json={
                "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                "methodCalls": [
                    [
                        "Email/query",
                        {
                            "accountId": account_id,
                            "filter": email_filter,
                            "sort": [{"property": "receivedAt", "isAscending": False}],
                            "limit": limit,
                        },
                        "q0",
                    ],
                    [
                        "Email/get",
                        {
                            "accountId": account_id,
                            "#ids": {"resultOf": "q0", "name": "Email/query", "path": "/ids"},
                            "properties": [
                                "from",
                                "to",
                                "subject",
                                "receivedAt",
                                "preview",
                                "textBody",
                                "bodyValues",
                            ],
                            "fetchTextBodyValues": True,
                        },
                        "g0",
                    ],
                ],
            },
        )
        if q_res.status_code != 200:
            raise ValueError(f"JMAP Email/get failed (HTTP {q_res.status_code}).")

        responses = q_res.json().get("methodResponses") or []
        email_list = next((r[1].get("list") for r in responses if r[0] == "Email/get"), None) or []
        records: list[dict[str, str]] = []
        for item in email_list:
            senders = item.get("from") or []
            sender_str = (
                f"{senders[0].get('name') or ''} <{senders[0].get('email', '')}>".strip()
                if senders
                else "Unknown"
            )
            recipients = item.get("to") or []
            recip_str = (
                str(recipients[0].get("email") or conn.username) if recipients else conn.username
            )
            subj = item.get("subject") or "(No subject)"
            body_vals = item.get("bodyValues") or {}
            text_parts = item.get("textBody") or []
            body_text = ""
            if text_parts:
                part_id = text_parts[0].get("partId")
                body_text = str((body_vals.get(part_id) or {}).get("value") or "")
            if not body_text:
                body_text = str(item.get("preview") or "")
            records.append(
                {
                    "sender": sender_str,
                    "recipient": recip_str,
                    "subject": subj,
                    "body": body_text.strip()[:2000],
                    "timestamp": str(item.get("receivedAt") or ""),
                }
            )
        return records


def jmap_fetch(conn: MailConnection, limit: int = 20) -> str:
    """Fetch recent inbox emails via JMAP (RFC 8620 / RFC 8621)."""
    records = _jmap_fetch_records(conn, limit=limit)
    if not records:
        return "Inbox is empty."
    return "\n\n".join(
        f"[{idx}] From: {r['sender']}\n    Subject: {r['subject']}\n    Body:\n{r['body'][:1200]}"
        for idx, r in enumerate(records, start=1)
    )


def jmap_send(conn: MailConnection, *, sender: str, to: str, subject: str, body: str) -> str:
    """Send an email via JMAP EmailSubmission/set (RFC 8621), or fall back to SMTP if configured."""
    if conn.smtp_host:
        return smtp_send(conn, sender=sender, to=to, subject=subject, body=body)

    headers, auth = _jmap_headers_and_auth(conn)
    with httpx.Client(
        timeout=_TIMEOUT, headers=headers, auth=auth, follow_redirects=True
    ) as client:
        api_url, account_id = _jmap_resolve_session(client, conn.jmap_url)
        id_res = client.post(
            api_url,
            json={
                "using": [
                    "urn:ietf:params:jmap:core",
                    "urn:ietf:params:jmap:mail",
                    "urn:ietf:params:jmap:submission",
                ],
                "methodCalls": [
                    ["Identity/get", {"accountId": account_id}, "id0"],
                    [
                        "Mailbox/query",
                        {"accountId": account_id, "filter": {"role": "drafts"}},
                        "mb0",
                    ],
                ],
            },
        )
        if id_res.status_code != 200:
            raise ValueError("JMAP Identity discovery failed.")
        m_resps = id_res.json().get("methodResponses") or []
        identities = next((r[1].get("list") for r in m_resps if r[0] == "Identity/get"), []) or []
        draft_ids = next((r[1].get("ids") for r in m_resps if r[0] == "Mailbox/query"), []) or []
        if not identities or not draft_ids:
            raise ValueError("JMAP account lacks a sending Identity or Drafts mailbox.")

        identity_id = identities[0]["id"]
        draft_mb = draft_ids[0]

        sub_res = client.post(
            api_url,
            json={
                "using": [
                    "urn:ietf:params:jmap:core",
                    "urn:ietf:params:jmap:mail",
                    "urn:ietf:params:jmap:submission",
                ],
                "methodCalls": [
                    [
                        "Email/set",
                        {
                            "accountId": account_id,
                            "create": {
                                "msg1": {
                                    "mailboxIds": {draft_mb: True},
                                    "from": [{"email": sender}],
                                    "to": [{"email": to}],
                                    "subject": subject,
                                    "bodyValues": {"b1": {"value": body}},
                                    "textBody": [{"partId": "b1", "type": "text/plain"}],
                                }
                            },
                        },
                        "e0",
                    ],
                    [
                        "EmailSubmission/set",
                        {
                            "accountId": account_id,
                            "create": {
                                "sub1": {"identityId": identity_id, "emailId": "#msg1"}
                            },
                        },
                        "s0",
                    ],
                ],
            },
        )
        if sub_res.status_code != 200:
            raise ValueError(f"JMAP submission failed (HTTP {sub_res.status_code}).")
    return f"Email sent via JMAP to {to} with subject '{subject}' and body: {body}"


# ---------------------------------------------------------------------------
# Unified Protocol Dispatcher & Handshake Verifier
# ---------------------------------------------------------------------------


def fetch_via_connection(conn: MailConnection, limit: int = 20) -> str:
    """Fetch recent messages using whichever incoming protocol the user configured."""
    if conn.incoming_protocol == "jmap":
        return jmap_fetch(conn, limit=limit)
    if conn.incoming_protocol == "pop3":
        return pop3_fetch(conn, limit=limit)
    return imap_fetch(conn, limit=limit)


def fetch_records_via_connection(conn: MailConnection, limit: int = 25) -> list[dict[str, str]]:
    """Fetch structured recent inbox records across JMAP, POP3, or IMAP4 for UI rendering."""
    if conn.incoming_protocol == "jmap":
        return _jmap_fetch_records(conn, limit=limit)
    if conn.incoming_protocol == "pop3":
        return _messages_to_dicts(_pop3_fetch_messages(conn, limit=limit), conn.username)
    return _messages_to_dicts(_imap_fetch_messages(conn, limit=limit), conn.username)


def send_via_connection(
    conn: MailConnection, *, sender: str, to: str, subject: str, body: str
) -> str:
    """Send an outbound email using JMAP or SMTP according to the active connection."""
    if conn.incoming_protocol == "jmap" and not conn.smtp_host:
        return jmap_send(conn, sender=sender, to=to, subject=subject, body=body)
    return smtp_send(conn, sender=sender, to=to, subject=subject, body=body)


def verify_connection(conn: MailConnection) -> None:
    """Authenticate against configured mail server(s); raise ValueError on failure."""
    if conn.incoming_protocol == "jmap":
        headers, auth = _jmap_headers_and_auth(conn)
        try:
            with httpx.Client(
                timeout=_TIMEOUT, headers=headers, auth=auth, follow_redirects=True
            ) as client:
                _jmap_resolve_session(client, conn.jmap_url)
        except Exception as exc:
            raise ValueError(f"JMAP verification failed: {exc}") from None
        if conn.smtp_host:
            try:
                smtp = _smtp_connect(conn.smtp_host, conn.smtp_port, conn.smtp_security)
                try:
                    smtp.login(conn.username, conn.password)
                finally:
                    try:
                        smtp.quit()
                    except Exception:
                        pass
            except Exception as exc:
                raise ValueError(f"SMTP login failed: {type(exc).__name__}") from None
        return

    try:
        if conn.incoming_protocol == "pop3":
            pop = _pop3_connect(conn.incoming_host, conn.incoming_port, conn.incoming_security)
            try:
                pop.user(conn.username)
                pop.pass_(conn.password)
            finally:
                try:
                    pop.quit()
                except Exception:
                    pass
        else:
            imap = _imap_connect(conn.incoming_host, conn.incoming_port, conn.incoming_security)
            try:
                imap.login(conn.username, conn.password)
            finally:
                try:
                    imap.logout()
                except Exception:
                    pass
    except Exception as exc:
        raise ValueError(
            f"{conn.incoming_protocol.upper()} login failed: {type(exc).__name__}"
        ) from None

    try:
        smtp = _smtp_connect(conn.smtp_host, conn.smtp_port, conn.smtp_security)
        try:
            smtp.login(conn.username, conn.password)
        finally:
            try:
                smtp.quit()
            except Exception:
                pass
    except Exception as exc:
        raise ValueError(f"SMTP login failed: {type(exc).__name__}") from None
