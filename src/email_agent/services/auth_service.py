"""Zero-cookie multi-user authentication: signed Bearer tokens, Google OAuth 2.0/GIS, and accounts.

Privacy design:
- ZERO HTTP cookies are created, read, or stored (`Set-Cookie` is never used).
- Sessions use short-lived HMAC-SHA256 signed Bearer tokens held only in browser tab memory.
- Pending OAuth PKCE states are kept in a bounded auto-expiring in-memory map (zero cookies).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlencode

import httpx
from google.auth.transport import requests as google_auth_requests
from google.oauth2 import id_token as google_id_token

SESSION_TTL_SECONDS = 12 * 3600  # 12-hour ephemeral bearer token
OAUTH_STATE_TTL_SECONDS = 600  # 10-minute PKCE handshake window

GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
GOOGLE_TOKENINFO_ENDPOINT = "https://oauth2.googleapis.com/tokeninfo"
GOOGLE_USERINFO_ENDPOINT = "https://openidconnect.googleapis.com/v1/userinfo"


@dataclass
class UserSession:
    """Authenticated user identity encoded into a signed stateless Bearer token."""

    email: str
    name: str
    picture: str | None = None
    auth_provider: Literal["google", "password"] = "google"
    exp: int = 0

    def __post_init__(self) -> None:
        if not self.exp:
            self.exp = int(time.time()) + SESSION_TTL_SECONDS


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    pad = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + pad)


def encode_signed_payload(payload: dict[str, Any], secret: str) -> str:
    """Serialize and HMAC-SHA256 sign a JSON dictionary."""
    body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    body_b64 = _b64url_encode(body_bytes)
    sig = hmac.new(secret.encode("utf-8"), body_b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{body_b64}.{sig}"


def decode_signed_payload(token: str | None, secret: str) -> dict[str, Any] | None:
    """Verify HMAC-SHA256 signature and return decoded payload, or None if invalid/expired."""
    if not token or "." not in token:
        return None
    body_b64, given_sig = token.rsplit(".", 1)
    expected_sig = hmac.new(
        secret.encode("utf-8"), body_b64.encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(given_sig, expected_sig):
        return None
    try:
        data = json.loads(_b64url_decode(body_b64).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    exp = data.get("exp")
    if isinstance(exp, int | float) and exp < time.time():
        return None
    return data


def encode_bearer_token(session: UserSession, secret: str) -> str:
    """Encode a UserSession into a signed stateless Bearer token."""
    return encode_signed_payload(
        {
            "email": session.email,
            "name": session.name,
            "picture": session.picture,
            "auth_provider": session.auth_provider,
            "exp": session.exp,
        },
        secret,
    )


def decode_bearer_token(token: str | None, secret: str) -> UserSession | None:
    """Decode and validate a signed Bearer token into a UserSession."""
    data = decode_signed_payload(token, secret)
    if not data or not data.get("email"):
        return None
    provider = data.get("auth_provider")
    return UserSession(
        email=str(data["email"]),
        name=str(data.get("name") or data["email"].split("@")[0]),
        picture=str(data["picture"]) if data.get("picture") else None,
        auth_provider="google" if provider == "google" else "password",
        exp=int(data.get("exp") or 0),
    )


class EphemeralOAuthStateStore:
    """Cookie-free bounded in-memory PKCE state store with automatic TTL eviction."""

    def __init__(self, max_entries: int = 256) -> None:
        self._max = max_entries
        self._entries: dict[str, tuple[str, str, float]] = {}

    def _evict_expired(self) -> None:
        now = time.time()
        expired = [k for k, (_, _, exp) in self._entries.items() if exp < now]
        for k in expired:
            self._entries.pop(k, None)
        while len(self._entries) >= self._max:
            oldest = next(iter(self._entries))
            self._entries.pop(oldest, None)

    def issue(self, *, verifier: str, thread_id: str = "") -> str:
        self._evict_expired()
        state = secrets.token_urlsafe(24)
        self._entries[state] = (verifier, thread_id, time.time() + OAUTH_STATE_TTL_SECONDS)
        return state

    def consume(self, state: str | None) -> tuple[str, str] | None:
        """Atomically validate and pop a one-time OAuth state parameter."""
        if not state:
            return None
        self._evict_expired()
        entry = self._entries.pop(state, None)
        if entry is None:
            return None
        verifier, thread_id, exp = entry
        if exp < time.time():
            return None
        return verifier, thread_id


# ---------------------------------------------------------------------------
# Google OAuth 2.0 (PKCE Redirect) & Google Identity Services (ID Token)
# ---------------------------------------------------------------------------


def generate_pkce_pair() -> tuple[str, str]:
    """Return (code_verifier, S256 code_challenge)."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = _b64url_encode(digest)
    return verifier, challenge


def build_google_authorize_url(
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    include_gmail_scopes: bool = False,
) -> str:
    """Construct the Google OAuth 2.0 authorization URL with PKCE."""
    scopes = ["openid", "email", "profile"]
    if include_gmail_scopes:
        scopes.extend(
            [
                "https://www.googleapis.com/auth/gmail.readonly",
                "https://www.googleapis.com/auth/gmail.send",
            ]
        )
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(scopes),
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "access_type": "online",
        "prompt": "select_account",
    }
    return f"{GOOGLE_AUTH_ENDPOINT}?{urlencode(params)}"


async def exchange_google_code_for_user(
    *,
    code: str,
    client_id: str,
    client_secret: str,
    redirect_uri: str,
    code_verifier: str,
) -> tuple[UserSession, str | None, str]:
    """Exchange an authorization code for a verified UserSession and optional access token."""
    async with httpx.AsyncClient(timeout=15.0) as client:
        token_res = await client.post(
            GOOGLE_TOKEN_ENDPOINT,
            data={
                "code": code,
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
                "grant_type": "authorization_code",
            },
        )
        if token_res.status_code != 200:
            raise ValueError(f"Google token exchange failed ({token_res.status_code}).")
        token_json = token_res.json()
        access_token = str(token_json.get("access_token") or "")
        granted_scope = str(token_json.get("scope") or "")
        if not access_token:
            raise ValueError("Google token response did not include an access_token.")

        userinfo_res = await client.get(
            GOOGLE_USERINFO_ENDPOINT,
            headers={"Authorization": f"Bearer {access_token}"},
        )
        if userinfo_res.status_code != 200:
            raise ValueError("Failed to fetch Google user profile.")
        profile = userinfo_res.json()

    email_addr = str(profile.get("email") or "").strip().lower()
    if not email_addr or not profile.get("email_verified", False):
        raise ValueError("Google account email is missing or not verified.")

    display_name = str(profile.get("name") or email_addr.split("@")[0]).strip()
    picture = str(profile["picture"]) if profile.get("picture") else None
    session = UserSession(
        email=email_addr,
        name=display_name,
        picture=picture,
        auth_provider="google",
    )
    gmail_token = access_token if "gmail" in granted_scope else None
    return session, gmail_token, granted_scope


def verify_google_gis_credential(
    credential: str,
    client_id: str,
    *,
    clock_skew_in_seconds: int = 60,
) -> UserSession:
    """Verify a Google Identity Services JWT credential string against GOOGLE_CLIENT_ID.

    Uses a 60-second clock-skew tolerance by default so minor Windows/NTP drift
    (e.g. 1-5s between local clock and Google's token `iat`) never rejects valid sign-ins.
    """
    claims = google_id_token.verify_oauth2_token(
        credential,
        google_auth_requests.Request(),
        audience=client_id,
        clock_skew_in_seconds=clock_skew_in_seconds,
    )
    issuer = claims.get("iss")
    if issuer not in {"accounts.google.com", "https://accounts.google.com"}:
        raise ValueError("Invalid Google token issuer.")
    email_addr = str(claims.get("email") or "").strip().lower()
    if not email_addr or not claims.get("email_verified", False):
        raise ValueError("Google account email is not verified.")

    display_name = str(claims.get("name") or email_addr.split("@")[0]).strip()
    picture = str(claims["picture"]) if claims.get("picture") else None
    return UserSession(
        email=email_addr,
        name=display_name,
        picture=picture,
        auth_provider="google",
    )


async def verify_google_oauth_access_token(
    access_token: str,
    client_id: str,
) -> tuple[UserSession, str]:
    """Verify a GIS OAuth 2.0 access_token and return (UserSession, granted_scope)."""
    async with httpx.AsyncClient(timeout=15.0) as client:
        info_res = await client.post(
            GOOGLE_TOKENINFO_ENDPOINT,
            data={"access_token": access_token},
        )
        if info_res.status_code != 200:
            raise ValueError("Invalid or expired Google OAuth access token.")
        info = info_res.json()

        aud = str(info.get("aud") or "")
        azp = str(info.get("azp") or "")
        if client_id not in {aud, azp}:
            raise ValueError("Google OAuth token audience does not match GOOGLE_CLIENT_ID.")

        granted_scope = str(info.get("scope") or "")
        userinfo_res = await client.get(
            GOOGLE_USERINFO_ENDPOINT,
            headers={"Authorization": f"Bearer {access_token}"},
        )
        profile: dict[str, Any] = userinfo_res.json() if userinfo_res.status_code == 200 else {}

    email_addr = str(profile.get("email") or info.get("email") or "").strip().lower()
    verified_flag = profile.get("email_verified", info.get("email_verified", False))
    is_verified = verified_flag is True or str(verified_flag).lower() == "true"
    if not email_addr or not is_verified:
        raise ValueError("Google account email is missing or not verified.")

    display_name = str(profile.get("name") or email_addr.split("@")[0]).strip()
    picture = str(profile["picture"]) if profile.get("picture") else None
    session = UserSession(
        email=email_addr,
        name=display_name,
        picture=picture,
        auth_provider="google",
    )
    return session, granted_scope


# ---------------------------------------------------------------------------
# Multi-User Account Store (In-Memory RAM by default; salted PBKDF2-SHA256)
# ---------------------------------------------------------------------------


def _hash_password(password: str, salt: bytes) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return dk.hex()


class UserAccountStore:
    """Ephemeral-by-default user account store (in-memory when db_target == ':memory:')."""

    def __init__(self, db_target: str = ":memory:") -> None:
        if db_target == ":memory:":
            self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        else:
            user_db_path = Path(db_target).expanduser().resolve().with_name("users.sqlite")
            user_db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(user_db_path), check_same_thread=False)

        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                email TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                salt_hex TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def delete_user(self, email: str) -> None:
        norm_email = email.strip().lower()
        self._conn.execute("DELETE FROM users WHERE email = ?", (norm_email,))
        self._conn.commit()

    def register_user(self, email: str, password: str, name: str | None = None) -> UserSession:
        norm_email = email.strip().lower()
        if "@" not in norm_email:
            raise ValueError("Please provide a valid email address.")
        if len(password) < 6:
            raise ValueError("Password must be at least 6 characters.")

        cur = self._conn.execute("SELECT email FROM users WHERE email = ?", (norm_email,))
        if cur.fetchone() is not None:
            raise ValueError("An account with this email already exists. Please sign in instead.")

        salt = secrets.token_bytes(16)
        pwd_hash = _hash_password(password, salt)
        clean_name = (name or norm_email.split("@")[0]).strip()
        self._conn.execute(
            "INSERT INTO users (email, name, salt_hex, password_hash, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (norm_email, clean_name, salt.hex(), pwd_hash, int(time.time())),
        )
        self._conn.commit()
        return UserSession(email=norm_email, name=clean_name, auth_provider="password")

    def authenticate(self, email: str, password: str) -> UserSession | None:
        norm_email = email.strip().lower()
        cur = self._conn.execute(
            "SELECT name, salt_hex, password_hash FROM users WHERE email = ?",
            (norm_email,),
        )
        row = cur.fetchone()
        if row is None:
            return None
        name, salt_hex, expected_hash = row
        candidate_hash = _hash_password(password, bytes.fromhex(salt_hex))
        if not hmac.compare_digest(candidate_hash, expected_hash):
            return None
        return UserSession(email=norm_email, name=name, auth_provider="password")
