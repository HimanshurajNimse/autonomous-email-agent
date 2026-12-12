"""LangChain tools for user authentication, inbox inspection, and sending email."""

from typing import Any

from langchain.messages import ToolMessage
from langchain.tools import ToolRuntime, tool
from langgraph.types import Command

from email_agent.schemas import AuthenticatedState, EmailContext
from email_agent.services.email_provider import EmailProvider, get_email_provider


def _resolve_context(runtime: ToolRuntime[EmailContext, AuthenticatedState] | None) -> EmailContext:
    """Resolve EmailContext safely from runtime or fall back to environment settings."""
    raw_ctx: Any = getattr(runtime, "context", None) if runtime is not None else None
    if isinstance(raw_ctx, EmailContext):
        return raw_ctx
    if isinstance(raw_ctx, dict):
        return EmailContext.from_settings(
            email_address=raw_ctx.get("email_address"),
            password=raw_ctx.get("password"),
        )
    return EmailContext.from_settings()


def make_tools(provider: EmailProvider | None = None) -> tuple[Any, Any, Any]:
    """Create bound (authenticate, check_inbox, send_email) tools for a provider."""

    def _provider() -> EmailProvider:
        return provider if provider is not None else get_email_provider()

    @tool
    def authenticate(
        email: str,
        password: str,
        runtime: ToolRuntime[EmailContext, AuthenticatedState],
    ) -> Command:
        """Authenticate the user with the given email address and password."""
        ctx = _resolve_context(runtime)
        is_valid = _provider().verify_credentials(
            email_addr=email,
            password=password,
            expected_email=ctx.email_address,
            expected_password=ctx.password,
        )
        if is_valid:
            return Command(
                update={
                    "authenticated": True,
                    "authenticated_email": email.strip(),
                    "messages": [
                        ToolMessage(
                            "Successfully authenticated.",
                            tool_call_id=runtime.tool_call_id,
                        )
                    ],
                }
            )
        return Command(
            update={
                "authenticated": False,
                "messages": [
                    ToolMessage(
                        "Authentication failed: invalid email or password.",
                        tool_call_id=runtime.tool_call_id,
                    )
                ],
            }
        )

    @tool
    def check_inbox(
        runtime: ToolRuntime[EmailContext, AuthenticatedState],
        limit: int = 20,
        query: str = "",
    ) -> str:
        """Check the authenticated user's inbox for recent emails.

        Args:
            limit: Maximum number of emails to retrieve (1 to 50, defaults to 20).
            query: Optional search filter (e.g. sender, subject keyword, or 'is:unread').
        """
        state = getattr(runtime, "state", None) or {}
        if not state.get("authenticated"):
            return "Error: User is not authenticated. Please authenticate first."

        clamped_limit = max(1, min(int(limit), 50))
        ctx = _resolve_context(runtime)
        email_addr = state.get("authenticated_email") or ctx.email_address
        return _provider().check_inbox(
            email_addr=email_addr,
            password=ctx.password,
            limit=clamped_limit,
            query=query.strip(),
        )

    @tool
    def send_email(
        to: str,
        subject: str,
        body: str,
        runtime: ToolRuntime[EmailContext, AuthenticatedState],
    ) -> str:
        """Send an email to a recipient with the specified subject and body."""
        state = getattr(runtime, "state", None) or {}
        if not state.get("authenticated"):
            return "Error: User is not authenticated. Please authenticate first."

        ctx = _resolve_context(runtime)
        sender_email = state.get("authenticated_email") or ctx.email_address
        return _provider().send_email(
            sender_email=sender_email,
            sender_password=ctx.password,
            to=to,
            subject=subject,
            body=body,
        )

    return authenticate, check_inbox, send_email


# Default module-level tool instances for direct import and backward compatibility
authenticate, check_inbox, send_email = make_tools()
