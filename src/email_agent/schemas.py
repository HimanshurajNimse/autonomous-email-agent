"""State, context, and HTTP API schemas for Email Agent."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, NotRequired

from langchain.agents import AgentState
from pydantic import BaseModel, Field

from email_agent.config import get_settings

ProviderMode = Literal["auto", "primary", "fallback", "mock"]


@dataclass
class EmailContext:
    """Runtime context holding expected user credentials (not persisted in checkpoints)."""

    email_address: str = "julie@example.com"
    password: str = "password123"

    @classmethod
    def from_settings(
        cls,
        email_address: str | None = None,
        password: str | None = None,
    ) -> EmailContext:
        settings = get_settings()
        return cls(
            email_address=email_address or settings.email_address,
            password=password or settings.password,
        )


class AuthenticatedState(AgentState):
    """LangGraph agent state tracking authentication status across turns."""

    authenticated: NotRequired[bool]
    authenticated_email: NotRequired[str]


# ---------------------------------------------------------------------------
# Cookie-Free Authentication & Session Models
# ---------------------------------------------------------------------------


class AuthLoginRequest(BaseModel):
    """Credentials submitted to sign in and unlock a session."""

    email: str = Field(..., min_length=1, description="User email address.")
    password: str = Field(..., min_length=1, description="User password.")
    thread_id: str | None = Field(
        default=None,
        description="Conversation thread ID to authenticate.",
    )


class AuthRegisterRequest(BaseModel):
    """Payload to register a new user account."""

    email: str = Field(..., min_length=3, description="New user email address.")
    password: str = Field(..., min_length=6, description="Password (at least 6 characters).")
    name: str | None = Field(default=None, description="Display name.")
    thread_id: str | None = Field(default=None)


class GoogleGisCredentialRequest(BaseModel):
    """Google Identity Services ID token credential submitted from the browser."""

    credential: str = Field(..., min_length=10, description="Signed Google JWT credential.")
    thread_id: str | None = Field(default=None)


class GoogleOAuthTokenRequest(BaseModel):
    """Google Identity Services OAuth 2.0 access token for live Gmail read/send sync."""

    access_token: str = Field(..., min_length=10, description="Google OAuth 2.0 access token.")
    thread_id: str | None = Field(default=None)


class GoogleOAuthSetupRequest(BaseModel):
    """Localhost-only setup payload to save GOOGLE_CLIENT_ID / SECRET into .env."""

    client_id: str = Field(..., min_length=10)
    client_secret: str = Field(default="")
    enable_gmail_scopes: bool = Field(default=False)


class AuthLogoutRequest(BaseModel):
    """Request payload to sign out and lock an optional conversation thread."""

    thread_id: str | None = Field(default=None)


class SessionPurgeRequest(BaseModel):
    """Right-to-erasure payload wiping volatile threads, mailbox state, and optional account."""

    thread_ids: list[str] = Field(default_factory=list)
    delete_account: bool = Field(
        default=False,
        description="Also delete any registered password account for this user.",
    )


class AuthSessionResponse(BaseModel):
    """Current user session (authenticated via stateless Bearer token; zero cookies)."""

    authenticated: bool
    authenticated_email: str | None = None
    name: str | None = None
    picture: str | None = None
    auth_provider: Literal["google", "password"] | None = None
    access_token: str | None = Field(
        default=None,
        description="Ephemeral signed Bearer token (held only in client tab memory; no cookies).",
    )
    thread_id: str | None = None
    message: str = ""
    google_client_id: str = ""
    google_oauth_redirect_enabled: bool = False
    mail_connected: bool = False
    mail_protocol: str = "sandbox"


# ---------------------------------------------------------------------------
# Live Email Protocol Connection Models (IMAP4 / POP3 / SMTP / JMAP)
# ---------------------------------------------------------------------------


class MailConnectRequest(BaseModel):
    """User-supplied mail server parameters kept strictly in volatile RAM."""

    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)
    incoming_protocol: Literal["imap", "pop3", "jmap"] = "imap"
    incoming_host: str = ""
    incoming_port: int = Field(default=993, ge=1, le=65535)
    incoming_security: Literal["ssl", "starttls"] = "ssl"
    smtp_host: str = ""
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_security: Literal["ssl", "starttls"] = "starttls"
    jmap_url: str = ""


class MailConnectionStatusResponse(BaseModel):
    """Status of the user's active mail protocol connection (passwords omitted)."""

    connected: bool
    protocol: str
    summary: dict[str, Any] = Field(default_factory=dict)
    presets: dict[str, Any] = Field(default_factory=dict)
    message: str = ""


# ---------------------------------------------------------------------------
# Agent, Mailbox & Legal Compliance Models
# ---------------------------------------------------------------------------


class PendingAction(BaseModel):
    """Details of a tool call paused by HumanInTheLoopMiddleware."""

    name: str
    args: dict[str, Any]
    description: str | None = None
    allowed_decisions: list[str] = Field(
        default_factory=lambda: ["approve", "edit", "reject"]
    )


class MessageOut(BaseModel):
    """Serialized conversation message."""

    role: str
    content: str


class ChatRequest(BaseModel):
    """Request payload for sending a user message to the agent."""

    message: str = Field(..., min_length=1, description="User message to the assistant.")
    thread_id: str | None = Field(
        default=None,
        description="Conversation thread ID. A new UUID is generated when omitted.",
    )
    email_address: str | None = Field(
        default=None,
        description="Optional override for expected context email address.",
    )
    password: str | None = Field(
        default=None,
        description="Optional override for expected context password.",
    )
    provider_mode: ProviderMode = Field(
        default="auto",
        description=(
            "LLM selection mode: 'auto' (Gemini primary -> Groq fallback), "
            "'primary' (Gemini only), 'fallback' (Groq only), or 'mock' (offline demo)."
        ),
    )
    use_mock_model: bool = Field(
        default=False,
        description="Shortcut alias for provider_mode='mock'.",
    )


class DecisionInput(BaseModel):
    """Human decision for an interrupted tool call."""

    type: Literal["approve", "edit", "reject"]
    args: dict[str, Any] | None = Field(
        default=None,
        description=(
            "Updated tool arguments when type == 'edit' "
            "(e.g. {'to': ..., 'subject': ..., 'body': ...})."
        ),
    )
    action_name: str = Field(
        default="send_email",
        description="Tool name when type == 'edit'.",
    )
    message: str | None = Field(
        default=None,
        description="Optional rejection reason returned to the model when type == 'reject'.",
    )


class ResumeRequest(BaseModel):
    """Request payload for resuming an interrupted thread after human review."""

    thread_id: str = Field(..., min_length=1)
    decisions: list[DecisionInput] = Field(..., min_length=1)
    email_address: str | None = None
    password: str | None = None
    provider_mode: ProviderMode = Field(default="auto")
    use_mock_model: bool = Field(
        default=False,
        description="Shortcut alias for provider_mode='mock'.",
    )


class ChatResponse(BaseModel):
    """Response returned from /api/v1/chat and /api/v1/chat/resume."""

    thread_id: str
    status: Literal["completed", "interrupted"]
    reply: str
    authenticated: bool
    authenticated_email: str | None = None
    pending_actions: list[PendingAction] = Field(default_factory=list)
    messages: list[MessageOut] = Field(default_factory=list)


class ThreadStateResponse(BaseModel):
    """Current snapshot of a conversation thread."""

    thread_id: str
    exists: bool
    status: Literal["idle", "interrupted", "not_found"]
    authenticated: bool
    authenticated_email: str | None = None
    pending_actions: list[PendingAction] = Field(default_factory=list)
    messages: list[MessageOut] = Field(default_factory=list)


class HealthResponse(BaseModel):
    """Service readiness and privacy/provider flags."""

    status: Literal["ok"] = "ok"
    version: str
    model: str
    fallback_model: str = ""
    backend: str
    default_email: str = "julie@example.com"
    primary_key_configured: bool = False
    fallback_key_configured: bool = False
    api_key_configured: bool
    google_oauth_configured: bool = False
    zero_cookies: bool = True
    ephemeral_ram_mode: bool = True


class MailboxItemOut(BaseModel):
    """Serialized inbox or sent email item for UI inspection."""

    sender: str
    recipient: str
    subject: str
    body: str
    timestamp: str


class MailboxResponse(BaseModel):
    """Current mailbox snapshot for the active user."""

    backend: str
    default_email: str
    active_email: str = "julie@example.com"
    active_protocol: str = "sandbox"
    inbox: list[MailboxItemOut] = Field(default_factory=list)
    sent: list[MailboxItemOut] = Field(default_factory=list)


class LegalMetadataResponse(BaseModel):
    """Operator & technical privacy posture rendered on /privacy, /cookies, and /terms."""

    operator_name: str
    operator_address: str
    contact_email: str
    grievance_officer: str
    grievance_email: str
    jurisdiction: str
    effective_date: str
    min_user_age: int
    zero_cookies: bool = True
    ephemeral_ram_mode: bool = True
    supported_protocols: list[str] = Field(
        default_factory=lambda: [
            "IMAP4 over Implicit TLS (Port 993) & STARTTLS (Port 143)",
            "POP3 over Implicit TLS (Port 995) & STLS (Port 110)",
            "SMTP Submission with STARTTLS (Port 587) & Implicit TLS (Port 465)",
            "JMAP over HTTPS (RFC 8620 / RFC 8621)",
            "Google OAuth 2.0 / Gmail REST API",
        ]
    )
