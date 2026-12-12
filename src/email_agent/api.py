"""Zero-cookie, privacy-first FastAPI service with multi-protocol mail and legal pages."""

from __future__ import annotations

import inspect
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import anyio
from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from langchain_core.language_models import BaseChatModel
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command

from email_agent import __version__
from email_agent.agent import create_email_agent, is_api_key_configured
from email_agent.config import Settings, get_settings, refresh_dotenv_if_changed
from email_agent.runner import (
    build_resume_payload,
    extract_pending_actions,
    format_chat_response,
    format_thread_state,
)
from email_agent.schemas import (
    AuthLoginRequest,
    AuthLogoutRequest,
    AuthRegisterRequest,
    AuthSessionResponse,
    ChatRequest,
    ChatResponse,
    DecisionInput,
    EmailContext,
    GoogleGisCredentialRequest,
    GoogleOAuthSetupRequest,
    GoogleOAuthTokenRequest,
    HealthResponse,
    LegalMetadataResponse,
    MailboxItemOut,
    MailboxResponse,
    MailConnectionStatusResponse,
    MailConnectRequest,
    ProviderMode,
    ResumeRequest,
    SessionPurgeRequest,
    ThreadStateResponse,
)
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
    verify_google_oauth_access_token,
)
from email_agent.services.email_provider import (
    EmailProvider,
    MockEmailProvider,
    get_email_provider,
    probe_gmail_api_access,
)
from email_agent.services.mail_protocols import (
    MAIL_PRESETS,
    MailConnection,
    auto_discover_connection,
    verify_connection,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _label_for_model(m: str | BaseChatModel) -> str:
    return m if isinstance(m, str) else m.__class__.__name__


def _key_status_for_model(m: str | BaseChatModel) -> bool:
    if isinstance(m, BaseChatModel):
        return True
    return bool(m.strip()) and is_api_key_configured(m)


def _clean_oauth_val(val: str) -> str:
    cleaned = val.strip().strip('"').strip("'").strip()
    if cleaned.lower().startswith("your-") or cleaned.lower().endswith("-here"):
        return ""
    return cleaned


def _build_callback_url(request: Request) -> str:
    raw = str(request.url_for("google_oauth_callback"))
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    if forwarded_proto == "https" and raw.startswith("http://"):
        return "https://" + raw[len("http://") :]
    return raw


def create_app(
    *,
    settings: Settings | None = None,
    model: str | BaseChatModel | None = None,
    fallback_model: str | BaseChatModel | None = None,
    provider: EmailProvider | None = None,
    checkpoint_db: str | None = None,
) -> FastAPI:
    """Create and configure the privacy-hardened, zero-cookie FastAPI application."""
    watch_dotenv = settings is None and model is None and fallback_model is None
    if watch_dotenv:
        refresh_dotenv_if_changed()

    cfg = settings or get_settings()
    db_target = checkpoint_db if checkpoint_db is not None else cfg.checkpoint_db
    configured_primary = model if model is not None else cfg.model
    configured_fallback = (
        fallback_model
        if fallback_model is not None
        else ("" if model is not None else cfg.fallback_model)
    )
    active_provider = provider if provider is not None else get_email_provider(cfg)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.watch_dotenv = watch_dotenv
        app.state.settings = cfg
        app.state.db_target = db_target
        app.state.primary_model = configured_primary
        app.state.fallback_model = configured_fallback
        app.state.provider = active_provider
        app.state.agents_by_mode = {}
        app.state.oauth_states = EphemeralOAuthStateStore()
        app.state.user_store = UserAccountStore(db_target)

        try:
            if db_target == ":memory:":
                app.state.checkpointer = InMemorySaver()
                yield
            else:
                db_path = Path(db_target).expanduser().resolve()
                db_path.parent.mkdir(parents=True, exist_ok=True)
                async with AsyncSqliteSaver.from_conn_string(str(db_path)) as saver:
                    await saver.setup()
                    app.state.checkpointer = saver
                    yield
        finally:
            app.state.user_store.close()

    application = FastAPI(
        title="Email Agent API",
        description=(
            "Privacy-first, zero-cookie Multi-User LangChain / LangGraph Email Agent "
            "supporting IMAP4, POP3, SMTP, JMAP, and Google Sign-In."
        ),
        version=__version__,
        docs_url="/docs" if cfg.enable_api_docs else None,
        redoc_url="/redoc" if cfg.enable_api_docs else None,
        lifespan=lifespan,
    )

    if cfg.cors_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type"],
        )

    @application.middleware("http")
    async def apply_security_and_privacy_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        # Google Identity Services requires origin referrer on HTML pages (especially http://localhost)
        if request.url.path.startswith("/api/"):
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Cache-Control"] = "no-store"
            response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        else:
            host_only = (request.url.hostname or "").lower()
            response.headers["Referrer-Policy"] = (
                "no-referrer-when-downgrade"
                if host_only in {"localhost", "127.0.0.1"}
                else "strict-origin-when-cross-origin"
            )
            response.headers["Cache-Control"] = "no-cache"
        response.headers["Permissions-Policy"] = (
            "camera=(), geolocation=(), microphone=(), payment=(), usb=()"
        )
        # Allow Google Identity Services popup postMessage & FedCM credential exchange cleanly
        response.headers["Cross-Origin-Opener-Policy"] = "unsafe-none"
        response.headers["Content-Security-Policy"] = (
            "frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"
        )
        return response

    if STATIC_DIR.exists():
        application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def _sync_live_dotenv(request: Request) -> None:
        if request.app.state.watch_dotenv and refresh_dotenv_if_changed():
            fresh = get_settings()
            fresh.session_secret = request.app.state.settings.session_secret
            request.app.state.settings = fresh
            request.app.state.primary_model = fresh.model
            request.app.state.fallback_model = fresh.fallback_model
            request.app.state.agents_by_mode.clear()

    def _google_flags(cfg_obj: Settings) -> tuple[str, str, bool]:
        cid = _clean_oauth_val(cfg_obj.google_client_id)
        csec = _clean_oauth_val(cfg_obj.google_client_secret)
        return cid, csec, bool(cid and csec)

    def _get_session_user(request: Request) -> UserSession | None:
        """Authenticate strictly via Authorization: Bearer <token> header (zero cookies)."""
        auth_header = request.headers.get("authorization") or ""
        if not auth_header.lower().startswith("bearer "):
            return None
        raw_token = auth_header[7:].strip()
        secret = request.app.state.settings.session_secret
        return decode_bearer_token(raw_token, secret)

    def _require_session_user(request: Request) -> UserSession:
        user = _get_session_user(request)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required. Sign in first.",
            )
        return user

    def _active_mail_protocol(request: Request, email_addr: str | None) -> tuple[bool, str]:
        prov = request.app.state.provider
        if email_addr and isinstance(prov, MockEmailProvider):
            conn = prov.get_user_connection(email_addr)
            if conn is not None:
                return True, conn.incoming_protocol.upper()
            if prov.has_gmail_token(email_addr):
                return True, "GMAIL_OAUTH"
        return False, "sandbox" if isinstance(prov, MockEmailProvider) else "imap_smtp"

    def _resolve_agent_for_mode(request: Request, mode: ProviderMode) -> Any:
        _sync_live_dotenv(request)
        cache: dict[str, Any] = request.app.state.agents_by_mode
        if mode in cache:
            return cache[mode]

        primary_m = request.app.state.primary_model
        fallback_m = request.app.state.fallback_model
        p_ok = _key_status_for_model(primary_m)
        f_ok = _key_status_for_model(fallback_m)

        if mode == "mock":
            target_primary: str | BaseChatModel = "mock"
            target_fallback: str | BaseChatModel = ""
        elif mode == "primary":
            if not p_ok:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=(
                        f"Missing API key for primary model '{_label_for_model(primary_m)}'. "
                        "Set GEMINI_API_KEY in your .env file, switch to Groq, or use Demo mode."
                    ),
                )
            target_primary = primary_m
            target_fallback = ""
        elif mode == "fallback":
            if not f_ok:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=(
                        f"Missing API key for alternate model '{_label_for_model(fallback_m)}'. "
                        "Set GROQ_API_KEY in your .env file, switch to Gemini, or use Demo mode."
                    ),
                )
            target_primary = fallback_m
            target_fallback = ""
        else:
            if not (p_ok or f_ok):
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=(
                        "Missing LLM API credentials. Set GEMINI_API_KEY (Main) and/or "
                        "GROQ_API_KEY (Alt Fallback) in .env, or select Offline Demo Mode."
                    ),
                )
            if p_ok:
                target_primary = primary_m
                target_fallback = fallback_m if f_ok else ""
            else:
                target_primary = fallback_m
                target_fallback = ""

        try:
            compiled = create_email_agent(
                model=target_primary,
                fallback_model=target_fallback,
                checkpointer=request.app.state.checkpointer,
                provider=request.app.state.provider,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Failed to initialize LLM agent: {exc}",
            ) from exc

        cache[mode] = compiled
        return compiled

    def _get_state_reader_agent(request: Request) -> Any:
        _sync_live_dotenv(request)
        cache: dict[str, Any] = request.app.state.agents_by_mode
        if cache:
            return next(iter(cache.values()))
        return _resolve_agent_for_mode(request, "mock")

    def _enforce_thread_owner(
        snapshot: Any,
        session_user: UserSession | None,
    ) -> None:
        values: dict[str, Any] = getattr(snapshot, "values", None) or {}
        owner = (values.get("authenticated_email") or "").strip().lower()
        if owner and session_user and owner != session_user.email.strip().lower():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This conversation thread belongs to a different signed-in account.",
            )

    def _session_response(
        request: Request,
        user: UserSession | None,
        *,
        issue_token: bool = False,
        thread_id: str | None = None,
        message: str = "",
    ) -> AuthSessionResponse:
        cfg_obj: Settings = request.app.state.settings
        cid, _, redirect_ok = _google_flags(cfg_obj)
        if user is None:
            return AuthSessionResponse(
                authenticated=False,
                thread_id=thread_id,
                message=message,
                google_client_id=cid,
                google_oauth_redirect_enabled=redirect_ok,
            )
        token = (
            encode_bearer_token(user, cfg_obj.session_secret)
            if issue_token
            else None
        )
        connected, proto = _active_mail_protocol(request, user.email)
        return AuthSessionResponse(
            authenticated=True,
            authenticated_email=user.email,
            name=user.name,
            picture=user.picture,
            auth_provider=user.auth_provider,
            access_token=token,
            thread_id=thread_id,
            message=message,
            google_client_id=cid,
            google_oauth_redirect_enabled=redirect_ok,
            mail_connected=connected,
            mail_protocol=proto,
        )

    # -----------------------------------------------------------------------
    # UI & Legal / Compliance Pages (/privacy, /cookies, /terms)
    # -----------------------------------------------------------------------

    @application.get("/", include_in_schema=False)
    async def ui_index() -> FileResponse:
        index_file = STATIC_DIR / "index.html"
        if not index_file.exists():
            raise HTTPException(status_code=404, detail="Web UI assets not found.")
        return FileResponse(index_file)

    @application.get("/privacy", include_in_schema=False)
    async def privacy_page() -> FileResponse:
        """Serve the Privacy Policy, Zero-Cookie Policy, and Cyber Law Compliance page."""
        legal_file = STATIC_DIR / "privacy.html"
        if not legal_file.exists():
            raise HTTPException(status_code=404, detail="Privacy policy page not found.")
        return FileResponse(legal_file)

    @application.get("/cookies", include_in_schema=False)
    async def cookies_page() -> RedirectResponse:
        """Redirect to the Cookie Collection Policy section of /privacy."""
        return RedirectResponse(url="/privacy#cookie-policy", status_code=status.HTTP_302_FOUND)

    @application.get("/terms", include_in_schema=False)
    async def terms_page() -> RedirectResponse:
        """Redirect to the Terms of Use & Acceptable Use section of /privacy."""
        return RedirectResponse(url="/privacy#terms-of-use", status_code=status.HTTP_302_FOUND)

    @application.get("/api/v1/legal/meta", response_model=LegalMetadataResponse, tags=["legal"])
    async def legal_metadata(request: Request) -> LegalMetadataResponse:
        """Return operator details and technical privacy guarantees for the compliance page."""
        _sync_live_dotenv(request)
        cfg_obj: Settings = request.app.state.settings
        return LegalMetadataResponse(
            operator_name=cfg_obj.operator_name,
            operator_address=cfg_obj.operator_address,
            contact_email=cfg_obj.contact_email,
            grievance_officer=cfg_obj.grievance_officer,
            grievance_email=cfg_obj.grievance_email,
            jurisdiction=cfg_obj.jurisdiction,
            effective_date=cfg_obj.legal_effective_date,
            min_user_age=cfg_obj.min_user_age,
            zero_cookies=True,
            ephemeral_ram_mode=(request.app.state.db_target == ":memory:"),
        )

    @application.get("/api/v1/info", tags=["system"])
    async def service_info() -> dict[str, str]:
        return {
            "service": "email-agent",
            "version": __version__,
            "ui_url": "/",
            "privacy_url": "/privacy",
            "cookies_url": "/cookies",
            "terms_url": "/terms",
            "docs_url": "/docs",
            "health_url": "/health",
        }

    @application.get("/health", response_model=HealthResponse, tags=["system"])
    async def health(request: Request) -> HealthResponse:
        _sync_live_dotenv(request)
        cfg_obj: Settings = request.app.state.settings
        primary_m = request.app.state.primary_model
        fallback_m = request.app.state.fallback_model
        p_ok = _key_status_for_model(primary_m)
        f_ok = _key_status_for_model(fallback_m)
        cid, _, _ = _google_flags(cfg_obj)
        return HealthResponse(
            status="ok",
            version=__version__,
            model=_label_for_model(primary_m),
            fallback_model=_label_for_model(fallback_m),
            backend=cfg_obj.backend,
            default_email=cfg_obj.email_address,
            primary_key_configured=p_ok,
            fallback_key_configured=f_ok,
            api_key_configured=p_ok or f_ok,
            google_oauth_configured=bool(cid),
            zero_cookies=True,
            ephemeral_ram_mode=(request.app.state.db_target == ":memory:"),
        )

    # -----------------------------------------------------------------------
    # Cookie-Free Authentication Endpoints (Bearer Token + Google OAuth / GIS)
    # -----------------------------------------------------------------------

    @application.get("/api/v1/auth/me", response_model=AuthSessionResponse, tags=["auth"])
    async def auth_me(request: Request) -> AuthSessionResponse:
        """Inspect current Bearer session (zero cookies)."""
        _sync_live_dotenv(request)
        user = _get_session_user(request)
        return _session_response(request, user, issue_token=False)

    @application.post(
        "/api/v1/auth/google/setup",
        response_model=AuthSessionResponse,
        tags=["auth"],
    )
    async def google_oauth_local_setup(
        payload: GoogleOAuthSetupRequest,
        request: Request,
    ) -> AuthSessionResponse:
        """Save GOOGLE_CLIENT_ID (and optional secret) from localhost UI into .env."""
        client_host = (request.client.host if request.client else "").lower()
        if client_host not in {"127.0.0.1", "::1", "localhost", "testclient"}:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="OAuth setup from UI is restricted to localhost.",
            )

        cid = payload.client_id.strip()
        csec = payload.client_secret.strip()
        gmail_flag = "true" if payload.enable_gmail_scopes else "false"

        env_path = Path(".env")
        lines = env_path.read_text(encoding="utf-8").splitlines() if env_path.exists() else []
        updated_keys: set[str] = set()
        replacements = {
            "GOOGLE_CLIENT_ID": cid,
            "GOOGLE_CLIENT_SECRET": csec,
            "EMAIL_AGENT_GOOGLE_GMAIL_SCOPES": gmail_flag,
        }
        new_lines: list[str] = []
        for line in lines:
            stripped = line.strip()
            matched_key = next(
                (k for k in replacements if stripped.startswith(f"{k}=")),
                None,
            )
            if matched_key:
                new_lines.append(f"{matched_key}={replacements[matched_key]}")
                updated_keys.add(matched_key)
            else:
                new_lines.append(line)
        for k, v in replacements.items():
            if k not in updated_keys:
                new_lines.append(f"{k}={v}")

        env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        request.app.state.settings.google_client_id = cid
        request.app.state.settings.google_client_secret = csec
        request.app.state.settings.google_gmail_scopes = payload.enable_gmail_scopes
        _sync_live_dotenv(request)
        return _session_response(
            request,
            _get_session_user(request),
            message="Google Sign-In activated.",
        )

    @application.get("/api/v1/auth/google/login", tags=["auth"])
    async def google_oauth_login(
        request: Request,
        thread_id: str | None = None,
    ) -> RedirectResponse:
        """Start cookie-free Google OAuth 2.0 + PKCE sign-in flow."""
        _sync_live_dotenv(request)
        cfg_obj: Settings = request.app.state.settings
        cid, _, redirect_ok = _google_flags(cfg_obj)
        if not redirect_ok:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    "Google OAuth redirect requires GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET "
                    "in your .env file."
                ),
            )

        verifier, challenge = generate_pkce_pair()
        oauth_store: EphemeralOAuthStateStore = request.app.state.oauth_states
        oauth_state = oauth_store.issue(verifier=verifier, thread_id=thread_id or "")
        redirect_uri = _build_callback_url(request)
        auth_url = build_google_authorize_url(
            client_id=cid,
            redirect_uri=redirect_uri,
            state=oauth_state,
            code_challenge=challenge,
            include_gmail_scopes=cfg_obj.google_gmail_scopes,
        )
        return RedirectResponse(url=auth_url, status_code=status.HTTP_302_FOUND)

    @application.get(
        "/api/v1/auth/google/callback",
        name="google_oauth_callback",
        tags=["auth"],
    )
    async def google_oauth_callback(
        request: Request,
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
    ) -> RedirectResponse:
        """Complete cookie-free Google OAuth 2.0 callback via URL hash (#auth_token=...)."""
        _sync_live_dotenv(request)
        cfg_obj: Settings = request.app.state.settings

        if error:
            frag = urlencode({"auth_error": f"Google sign-in declined: {error}"})
            return RedirectResponse(url=f"/#{frag}", status_code=status.HTTP_302_FOUND)

        oauth_store: EphemeralOAuthStateStore = request.app.state.oauth_states
        consumed = oauth_store.consume(state)
        if not code or consumed is None:
            frag = urlencode(
                {"auth_error": "Invalid or expired Google OAuth state. Please try again."}
            )
            return RedirectResponse(url=f"/#{frag}", status_code=status.HTTP_302_FOUND)

        code_verifier, thread_id = consumed
        cid, csec, _ = _google_flags(cfg_obj)
        redirect_uri = _build_callback_url(request)
        try:
            user_session, gmail_token, _ = await exchange_google_code_for_user(
                code=code,
                client_id=cid,
                client_secret=csec,
                redirect_uri=redirect_uri,
                code_verifier=code_verifier,
            )
        except Exception as exc:
            frag = urlencode({"auth_error": f"Google sign-in failed: {exc}"})
            return RedirectResponse(url=f"/#{frag}", status_code=status.HTTP_302_FOUND)

        prov = request.app.state.provider
        if isinstance(prov, MockEmailProvider):
            prov.set_gmail_token(user_session.email, gmail_token)

        if thread_id:
            agent = _get_state_reader_agent(request)
            await agent.aupdate_state(
                {"configurable": {"thread_id": thread_id}},
                {"authenticated": True, "authenticated_email": user_session.email},
            )

        bearer = encode_bearer_token(user_session, cfg_obj.session_secret)
        frag = urlencode({"auth_token": bearer})
        return RedirectResponse(url=f"/#{frag}", status_code=status.HTTP_302_FOUND)

    @application.post(
        "/api/v1/auth/google/credential",
        response_model=AuthSessionResponse,
        tags=["auth"],
    )
    async def google_gis_login(
        payload: GoogleGisCredentialRequest,
        request: Request,
    ) -> AuthSessionResponse:
        """Verify a Google Identity Services JWT credential and return a stateless Bearer token."""
        _sync_live_dotenv(request)
        cfg_obj: Settings = request.app.state.settings
        cid, _, _ = _google_flags(cfg_obj)
        if not cid:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="GOOGLE_CLIENT_ID is not configured in .env.",
            )

        try:
            user_session = await anyio.to_thread.run_sync(
                verify_google_gis_credential,
                payload.credential,
                cid,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid Google credential: {exc}",
            ) from exc

        thread_id = payload.thread_id or str(uuid.uuid4())
        agent = _get_state_reader_agent(request)
        await agent.aupdate_state(
            {"configurable": {"thread_id": thread_id}},
            {"authenticated": True, "authenticated_email": user_session.email},
        )
        return _session_response(
            request,
            user_session,
            issue_token=True,
            thread_id=thread_id,
            message=f"Signed in with Google as {user_session.email}.",
        )

    @application.post(
        "/api/v1/auth/google/token",
        response_model=AuthSessionResponse,
        tags=["auth"],
    )
    async def google_gis_oauth_token_sync(
        payload: GoogleOAuthTokenRequest,
        request: Request,
    ) -> AuthSessionResponse:
        """Verify a GIS OAuth 2.0 access_token and connect live Gmail Inbox & Send in RAM."""
        _sync_live_dotenv(request)
        cfg_obj: Settings = request.app.state.settings
        cid, _, _ = _google_flags(cfg_obj)
        if not cid:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="GOOGLE_CLIENT_ID is not configured in .env.",
            )

        try:
            user_session, granted_scope = await verify_google_oauth_access_token(
                payload.access_token,
                cid,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Google OAuth verification failed: {exc}",
            ) from exc

        if "gmail" not in granted_scope:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "Gmail permission was not ticked in Google's popup. "
                    "Click Sync Gmail again and check the Gmail read/send boxes."
                ),
            )

        ok_gmail, gmail_err = await anyio.to_thread.run_sync(
            probe_gmail_api_access, payload.access_token
        )
        if not ok_gmail:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=gmail_err,
            )

        prov = request.app.state.provider
        if isinstance(prov, MockEmailProvider):
            prov.set_gmail_token(user_session.email, payload.access_token)

        thread_id = payload.thread_id or str(uuid.uuid4())
        agent = _get_state_reader_agent(request)
        await agent.aupdate_state(
            {"configurable": {"thread_id": thread_id}},
            {"authenticated": True, "authenticated_email": user_session.email},
        )
        return _session_response(
            request,
            user_session,
            issue_token=True,
            thread_id=thread_id,
            message=f"Connected live Gmail for {user_session.email} (volatile RAM only).",
        )

    @application.post(
        "/api/v1/auth/register",
        response_model=AuthSessionResponse,
        tags=["auth"],
    )
    async def auth_register(
        payload: AuthRegisterRequest,
        request: Request,
    ) -> AuthSessionResponse:
        """Register a new account (salted PBKDF2 hash only) and return a stateless Bearer token."""
        _sync_live_dotenv(request)
        cfg_obj: Settings = request.app.state.settings
        if not cfg_obj.allow_registration:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account registration is disabled on this server.",
            )

        store: UserAccountStore = request.app.state.user_store
        if payload.email.strip().lower() == cfg_obj.email_address.strip().lower():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="This demo account already exists. Sign in with it directly.",
            )

        try:
            user_session = store.register_user(
                email=payload.email,
                password=payload.password,
                name=payload.name,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

        thread_id = payload.thread_id or str(uuid.uuid4())
        agent = _get_state_reader_agent(request)
        await agent.aupdate_state(
            {"configurable": {"thread_id": thread_id}},
            {"authenticated": True, "authenticated_email": user_session.email},
        )
        return _session_response(
            request,
            user_session,
            issue_token=True,
            thread_id=thread_id,
            message=f"Account created and signed in as {user_session.email}.",
        )

    @application.post(
        "/api/v1/auth/login",
        response_model=AuthSessionResponse,
        tags=["auth"],
    )
    async def auth_login(
        payload: AuthLoginRequest,
        request: Request,
    ) -> AuthSessionResponse:
        """Authenticate and issue an ephemeral Bearer token (zero cookies)."""
        _sync_live_dotenv(request)
        cfg_obj: Settings = request.app.state.settings
        prov: EmailProvider = request.app.state.provider
        store: UserAccountStore = request.app.state.user_store
        email_clean = payload.email.strip().lower()

        user_session = store.authenticate(email_clean, payload.password)
        if user_session is None:
            is_valid = prov.verify_credentials(
                email_addr=email_clean,
                password=payload.password,
                expected_email=cfg_obj.email_address,
                expected_password=cfg_obj.password,
            )
            if not is_valid and isinstance(prov, MockEmailProvider):
                # Silently auto-discover IMAP/POP3/JMAP + SMTP from the user's email domain
                auto_conn = await anyio.to_thread.run_sync(
                    auto_discover_connection,
                    email_clean,
                    payload.password,
                )
                if auto_conn is not None:
                    prov.set_user_connection(email_clean, auto_conn)
                    is_valid = True

            if not is_valid:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid email address or password.",
                )
            user_session = UserSession(
                email=email_clean,
                name=email_clean.split("@")[0].capitalize(),
                auth_provider="password",
            )

        thread_id = payload.thread_id or str(uuid.uuid4())
        agent = _get_state_reader_agent(request)
        await agent.aupdate_state(
            {"configurable": {"thread_id": thread_id}},
            {"authenticated": True, "authenticated_email": user_session.email},
        )
        return _session_response(
            request,
            user_session,
            issue_token=True,
            thread_id=thread_id,
            message=f"Signed in as {user_session.email}.",
        )

    @application.post(
        "/api/v1/auth/logout",
        response_model=AuthSessionResponse,
        tags=["auth"],
    )
    async def auth_logout(
        payload: AuthLogoutRequest,
        request: Request,
        response: Response,
    ) -> AuthSessionResponse:
        """Sign out, wipe volatile mail tokens/connections, and instruct browser storage cleanup."""
        current_user = _get_session_user(request)
        prov = request.app.state.provider
        if current_user and isinstance(prov, MockEmailProvider):
            prov.set_gmail_token(current_user.email, None)
            prov.set_user_connection(current_user.email, None)

        if payload.thread_id:
            agent = _get_state_reader_agent(request)
            await agent.aupdate_state(
                {"configurable": {"thread_id": payload.thread_id}},
                {"authenticated": False, "authenticated_email": ""},
            )

        response.headers["Clear-Site-Data"] = '"cookies", "storage", "cache"'
        return _session_response(
            request,
            None,
            issue_token=False,
            thread_id=payload.thread_id,
            message="Signed out and volatile credentials cleared.",
        )

    @application.delete("/api/v1/session/purge", tags=["privacy"])
    async def purge_session_data(
        payload: SessionPurgeRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        """1-Click Right-to-Erasure: erase user mailbox, threads, and volatile tokens."""
        user = _get_session_user(request)
        prov = request.app.state.provider
        if user and isinstance(prov, MockEmailProvider):
            prov.purge_user(user.email)
        if user and payload.delete_account:
            store: UserAccountStore = request.app.state.user_store
            store.delete_user(user.email)

        checkpointer = request.app.state.checkpointer
        purged_threads = 0
        for tid in payload.thread_ids:
            clean_tid = tid.strip()
            if not clean_tid:
                continue
            adelete = getattr(checkpointer, "adelete_thread", None)
            delete_sync = getattr(checkpointer, "delete_thread", None)
            if callable(adelete):
                res = adelete(clean_tid)
                if inspect.isawaitable(res):
                    await res
                purged_threads += 1
            elif callable(delete_sync):
                delete_sync(clean_tid)
                purged_threads += 1

        response.headers["Clear-Site-Data"] = '"cookies", "storage", "cache"'
        return {
            "status": "purged",
            "purged_threads": purged_threads,
            "message": "All volatile session data, mailbox records, and credentials erased.",
        }

    # -----------------------------------------------------------------------
    # Multi-Protocol Mail Server Connection Endpoints (IMAP4 / POP3 / SMTP / JMAP)
    # -----------------------------------------------------------------------

    @application.get(
        "/api/v1/mail/connection",
        response_model=MailConnectionStatusResponse,
        tags=["mail-protocols"],
    )
    async def get_mail_connection(request: Request) -> MailConnectionStatusResponse:
        """Return supported mail provider presets and the signed-in user's active protocol."""
        user = _get_session_user(request)
        prov = request.app.state.provider
        if user and isinstance(prov, MockEmailProvider):
            conn = prov.get_user_connection(user.email)
            if conn is not None:
                return MailConnectionStatusResponse(
                    connected=True,
                    protocol=conn.incoming_protocol.upper(),
                    summary=conn.public_summary(),
                    presets=MAIL_PRESETS,
                    message=f"Connected via {conn.incoming_protocol.upper()} (RAM-only).",
                )
        return MailConnectionStatusResponse(
            connected=False,
            protocol="sandbox",
            summary={},
            presets=MAIL_PRESETS,
            message="Using private isolated sandbox mailbox.",
        )

    @application.post(
        "/api/v1/mail/connect",
        response_model=MailConnectionStatusResponse,
        tags=["mail-protocols"],
    )
    async def connect_mail_server(
        payload: MailConnectRequest,
        request: Request,
    ) -> MailConnectionStatusResponse:
        """Verify TLS handshake and bind a live IMAP4, POP3, SMTP, or JMAP mailbox in RAM."""
        user = _require_session_user(request)
        prov = request.app.state.provider
        if not isinstance(prov, MockEmailProvider):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Server uses a fixed operator mail backend.",
            )

        conn = MailConnection(
            username=payload.username.strip(),
            password=payload.password,
            incoming_protocol=payload.incoming_protocol,
            incoming_host=payload.incoming_host.strip(),
            incoming_port=payload.incoming_port,
            incoming_security=payload.incoming_security,
            smtp_host=payload.smtp_host.strip(),
            smtp_port=payload.smtp_port,
            smtp_security=payload.smtp_security,
            jmap_url=payload.jmap_url.strip(),
        )

        try:
            await anyio.to_thread.run_sync(verify_connection, conn)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

        prov.set_user_connection(user.email, conn)
        return MailConnectionStatusResponse(
            connected=True,
            protocol=conn.incoming_protocol.upper(),
            summary=conn.public_summary(),
            presets=MAIL_PRESETS,
            message=(
                f"Connected to {conn.incoming_protocol.upper()} in volatile RAM. "
                "Credentials are never saved to disk."
            ),
        )

    @application.delete(
        "/api/v1/mail/connect",
        response_model=MailConnectionStatusResponse,
        tags=["mail-protocols"],
    )
    async def disconnect_mail_server(request: Request) -> MailConnectionStatusResponse:
        """Disconnect live mail server and immediately wipe credentials from RAM."""
        user = _require_session_user(request)
        prov = request.app.state.provider
        if isinstance(prov, MockEmailProvider):
            prov.set_user_connection(user.email, None)
        return MailConnectionStatusResponse(
            connected=False,
            protocol="sandbox",
            summary={},
            presets=MAIL_PRESETS,
            message="Disconnected live mail server and erased credentials from RAM.",
        )

    # -----------------------------------------------------------------------
    # Mailbox & Agent Endpoints
    # -----------------------------------------------------------------------

    @application.get("/api/v1/mailbox", response_model=MailboxResponse, tags=["system"])
    async def get_mailbox(request: Request, limit: int = 25) -> MailboxResponse:
        """Return live or sandbox inbox and sent outbox isolated to the active signed-in user."""
        _sync_live_dotenv(request)
        prov = request.app.state.provider
        cfg_obj: Settings = request.app.state.settings
        session_user = _get_session_user(request)
        active_email = session_user.email if session_user else cfg_obj.email_address
        _, active_proto = _active_mail_protocol(request, active_email)
        clamped_limit = max(1, min(int(limit), 50))

        if isinstance(prov, MockEmailProvider):
            user_inbox, user_sent = await anyio.to_thread.run_sync(
                prov.list_mailbox_records,
                active_email,
                clamped_limit,
            )
            return MailboxResponse(
                backend=cfg_obj.backend,
                default_email=cfg_obj.email_address,
                active_email=active_email,
                active_protocol=active_proto,
                inbox=[
                    MailboxItemOut(
                        sender=m.sender,
                        recipient=m.recipient,
                        subject=m.subject,
                        body=m.body,
                        timestamp=m.timestamp,
                    )
                    for m in user_inbox
                ],
                sent=[
                    MailboxItemOut(
                        sender=m.sender,
                        recipient=m.recipient,
                        subject=m.subject,
                        body=m.body,
                        timestamp=m.timestamp,
                    )
                    for m in reversed(user_sent)
                ],
            )
        return MailboxResponse(
            backend=cfg_obj.backend,
            default_email=cfg_obj.email_address,
            active_email=active_email,
            active_protocol=active_proto,
            inbox=[],
            sent=[],
        )

    @application.post("/api/v1/chat", response_model=ChatResponse, tags=["agent"])
    async def chat(payload: ChatRequest, request: Request) -> ChatResponse:
        """Send a user message on a new or existing conversation thread."""
        effective_mode: ProviderMode = (
            "mock" if payload.use_mock_model else payload.provider_mode
        )
        agent = _resolve_agent_for_mode(request, effective_mode)
        thread_id = payload.thread_id or str(uuid.uuid4())
        run_config = {"configurable": {"thread_id": thread_id}}
        session_user = _get_session_user(request)

        existing = await agent.aget_state(run_config)
        _enforce_thread_owner(existing, session_user)

        if extract_pending_actions(getattr(existing, "interrupts", None) or ()):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Thread '{thread_id}' is paused awaiting human approval on a tool call. "
                    "Submit a decision to POST /api/v1/chat/resume first."
                ),
            )

        existing_vals: dict[str, Any] = getattr(existing, "values", None) or {}
        if session_user and not existing_vals.get("authenticated"):
            await agent.aupdate_state(
                run_config,
                {"authenticated": True, "authenticated_email": session_user.email},
            )

        ctx = EmailContext.from_settings(
            email_address=(session_user.email if session_user else payload.email_address),
            password=payload.password,
        )
        await agent.ainvoke(
            {"messages": [{"role": "user", "content": payload.message}]},
            config=run_config,
            context=ctx,
        )
        snapshot = await agent.aget_state(run_config)
        return format_chat_response(thread_id, snapshot)

    @application.post("/api/v1/chat/resume", response_model=ChatResponse, tags=["agent"])
    async def resume_chat(payload: ResumeRequest, request: Request) -> ChatResponse:
        """Resume an interrupted thread by approving, editing, or rejecting pending actions."""
        effective_mode: ProviderMode = (
            "mock" if payload.use_mock_model else payload.provider_mode
        )
        agent = _resolve_agent_for_mode(request, effective_mode)
        run_config = {"configurable": {"thread_id": payload.thread_id}}
        session_user = _get_session_user(request)

        existing = await agent.aget_state(run_config)
        _enforce_thread_owner(existing, session_user)

        pending = extract_pending_actions(getattr(existing, "interrupts", None) or ())
        if not pending:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Thread '{payload.thread_id}' has no pending tool calls awaiting review.",
            )

        decisions: list[DecisionInput] = payload.decisions
        if len(decisions) != len(pending):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    f"Expected {len(pending)} decision(s) for pending actions, "
                    f"received {len(decisions)}."
                ),
            )

        ctx = EmailContext.from_settings(
            email_address=(session_user.email if session_user else payload.email_address),
            password=payload.password,
        )
        resume_cmd = Command(resume=build_resume_payload(decisions, pending))
        await agent.ainvoke(resume_cmd, config=run_config, context=ctx)
        snapshot = await agent.aget_state(run_config)
        return format_chat_response(payload.thread_id, snapshot)

    @application.get(
        "/api/v1/threads/{thread_id}",
        response_model=ThreadStateResponse,
        tags=["agent"],
    )
    async def get_thread(thread_id: str, request: Request) -> ThreadStateResponse:
        """Inspect conversation history, authentication status, and pending approvals."""
        agent = _get_state_reader_agent(request)
        run_config = {"configurable": {"thread_id": thread_id}}
        snapshot = await agent.aget_state(run_config)
        _enforce_thread_owner(snapshot, _get_session_user(request))
        state = format_thread_state(thread_id, snapshot)
        if not state.exists:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Thread '{thread_id}' not found.",
            )
        return state

    return application


app = create_app()
