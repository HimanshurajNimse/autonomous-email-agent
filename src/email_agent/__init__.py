"""Email Agent package.

Re-exports core symbols for convenient top-level imports (`from email_agent import ...`)
while constructing the default LLM graph lazily so importing the package never fails
before environment variables are configured.
"""

from __future__ import annotations

from typing import Any

from email_agent.agent import (
    create_email_agent,
    is_any_llm_configured,
    is_api_key_configured,
    make_graph,
    resolve_chat_model,
    resolve_primary_and_fallback_models,
)
from email_agent.config import Settings, get_settings
from email_agent.middleware import (
    AUTHENTICATED_PROMPT,
    UNAUTHENTICATED_PROMPT,
    AuthToolGateMiddleware,
    ModelFallbackMiddleware,
    build_hitl_middleware,
    dynamic_prompt_func,
    dynamic_tool_call,
)
from email_agent.schemas import AuthenticatedState, EmailContext
from email_agent.tools import authenticate, check_inbox, make_tools, send_email

__version__ = "0.1.0"

__all__ = [
    "AUTHENTICATED_PROMPT",
    "UNAUTHENTICATED_PROMPT",
    "AuthToolGateMiddleware",
    "AuthenticatedState",
    "EmailContext",
    "ModelFallbackMiddleware",
    "Settings",
    "__version__",
    "agent",
    "authenticate",
    "build_hitl_middleware",
    "check_inbox",
    "create_email_agent",
    "dynamic_prompt_func",
    "dynamic_tool_call",
    "get_settings",
    "is_any_llm_configured",
    "is_api_key_configured",
    "make_graph",
    "make_tools",
    "resolve_chat_model",
    "resolve_primary_and_fallback_models",
    "send_email",
]


def __getattr__(name: str) -> Any:
    if name == "agent":
        return make_graph()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
