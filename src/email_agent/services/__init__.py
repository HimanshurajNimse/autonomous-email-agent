"""Service layer for email protocols, providers, and cookie-free multi-user auth."""

from email_agent.services.auth_service import (
    EphemeralOAuthStateStore,
    UserAccountStore,
    UserSession,
    build_google_authorize_url,
    decode_bearer_token,
    encode_bearer_token,
    exchange_google_code_for_user,
    generate_pkce_pair,
    verify_google_gis_credential,
)
from email_agent.services.email_provider import (
    EmailMessageRecord,
    EmailProvider,
    ImapSmtpEmailProvider,
    MockEmailProvider,
    get_email_provider,
)
from email_agent.services.mail_protocols import (
    MAIL_PRESETS,
    MailConnection,
    fetch_via_connection,
    send_via_connection,
    validate_mail_host,
    verify_connection,
)

__all__ = [
    "EmailMessageRecord",
    "EmailProvider",
    "EphemeralOAuthStateStore",
    "ImapSmtpEmailProvider",
    "MAIL_PRESETS",
    "MailConnection",
    "MockEmailProvider",
    "UserAccountStore",
    "UserSession",
    "build_google_authorize_url",
    "decode_bearer_token",
    "encode_bearer_token",
    "exchange_google_code_for_user",
    "fetch_via_connection",
    "generate_pkce_pair",
    "get_email_provider",
    "send_via_connection",
    "validate_mail_host",
    "verify_connection",
    "verify_google_gis_credential",
]
