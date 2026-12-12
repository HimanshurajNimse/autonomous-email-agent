"""Agent factory with Gemini primary + Groq fallback model resolution."""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Any

from langchain.agents import create_agent
from langchain.chat_models import init_chat_model
from langchain_core.language_models import BaseChatModel
from langgraph.types import Checkpointer

from email_agent.config import get_settings
from email_agent.demo_model import DemoEmailChatModel
from email_agent.middleware import (
    AuthToolGateMiddleware,
    ModelFallbackMiddleware,
    build_hitl_middleware,
    dynamic_prompt_func,
)
from email_agent.schemas import AuthenticatedState, EmailContext
from email_agent.services.email_provider import EmailProvider
from email_agent.tools import make_tools


def _has_real_key(env_var: str) -> bool:
    """Return True only when an env var holds a non-empty, non-placeholder key."""
    raw = (os.getenv(env_var) or "").strip()
    if not raw:
        return False
    lower = raw.lower()
    if lower.startswith("your-") or lower.endswith("-here") or lower in {"changeme", "todo"}:
        return False
    return True


def is_api_key_configured(model_name: str | None = None) -> bool:
    """Check whether required credentials exist for a specific LLM model string."""
    target = (model_name or get_settings().model).strip().lower()
    if not target:
        return False
    if target in {"mock", "demo"}:
        return True
    if target.startswith("google_genai:") or target.startswith("gemini"):
        return _has_real_key("GEMINI_API_KEY") or _has_real_key("GOOGLE_API_KEY")
    if target.startswith("groq:") or "llama" in target or "mixtral" in target:
        return _has_real_key("GROQ_API_KEY")
    if target.startswith("anthropic:") or target.startswith("claude"):
        return _has_real_key("ANTHROPIC_API_KEY")
    return _has_real_key("OPENAI_API_KEY") or _has_real_key("OPENAI_ADMIN_KEY")


def is_any_llm_configured(
    primary_model: str | BaseChatModel | None = None,
    fallback_model: str | BaseChatModel | None = None,
) -> bool:
    """Return True if either the primary (Gemini) or fallback (Groq) model has credentials."""
    settings = get_settings()
    p = primary_model if primary_model is not None else settings.model
    f = fallback_model if fallback_model is not None else settings.fallback_model

    p_ok = True if isinstance(p, BaseChatModel) else is_api_key_configured(p)
    f_ok = (
        True
        if isinstance(f, BaseChatModel)
        else (bool(f.strip()) and is_api_key_configured(f))
    )
    return p_ok or f_ok


def resolve_chat_model(model: str | BaseChatModel | None = None) -> BaseChatModel:
    """Resolve a single model string or instance into a LangChain BaseChatModel."""
    if isinstance(model, BaseChatModel):
        return model
    model_spec = (model or get_settings().model).strip()
    if model_spec.lower() in {"mock", "demo"}:
        return DemoEmailChatModel()
    return init_chat_model(model_spec)


def resolve_primary_and_fallback_models(
    model: str | BaseChatModel | None = None,
    fallback_model: str | BaseChatModel | None = None,
) -> tuple[BaseChatModel, BaseChatModel | None]:
    """Resolve primary (Gemini) and optional fallback (Groq) models based on available keys.

    - If both primary and fallback credentials exist, returns `(primary, fallback)`.
    - If only primary credentials exist, returns `(primary, None)`.
    - If primary wasn't explicitly forced and only fallback (Groq) credentials exist,
      automatically promotes `fallback` to primary: `(fallback, None)`.
    """
    settings = get_settings()
    explicit_primary = model is not None
    primary_spec = model if model is not None else settings.model
    fallback_spec = (
        fallback_model
        if fallback_model is not None
        else ("" if explicit_primary and fallback_model is None else settings.fallback_model)
    )

    primary_ready = (
        True
        if isinstance(primary_spec, BaseChatModel)
        else is_api_key_configured(primary_spec)
    )
    fallback_ready = (
        True
        if isinstance(fallback_spec, BaseChatModel)
        else (bool(str(fallback_spec).strip()) and is_api_key_configured(str(fallback_spec)))
    )

    if primary_ready:
        primary_inst = resolve_chat_model(primary_spec)
        fallback_inst: BaseChatModel | None = None
        if fallback_ready and fallback_spec != primary_spec:
            # Skip attaching mock fallback onto a mock primary
            if not isinstance(primary_inst, DemoEmailChatModel):
                fallback_inst = resolve_chat_model(fallback_spec)
        return primary_inst, fallback_inst

    if fallback_ready and not explicit_primary:
        return resolve_chat_model(fallback_spec), None

    # Raise the standard provider initialization error on primary_spec
    return resolve_chat_model(primary_spec), None


def create_email_agent(
    *,
    model: str | BaseChatModel | None = None,
    fallback_model: str | BaseChatModel | None = None,
    checkpointer: Checkpointer | None = None,
    provider: EmailProvider | None = None,
    enable_hitl: bool = True,
) -> Any:
    """Build and compile the stateful Email Agent graph.

    Args:
        model: Primary model identifier (default: 'google_genai:gemini-3.5-flash-lite') or model.
        fallback_model: Alternate model identifier (default: 'groq:openai/gpt-oss-120b')
            used automatically via ModelFallbackMiddleware if the primary model errors/rate-limits.
        checkpointer: LangGraph checkpointer (required for standalone HITL pause/resume;
            omit when running under LangGraph Server / `langgraph dev`).
        provider: Optional EmailProvider override (defaults to configured mock or IMAP/SMTP).
        enable_hitl: Pause `send_email` calls via HumanInTheLoopMiddleware for human review.
    """
    auth_tool, inbox_tool, send_tool = make_tools(provider)
    auth_gate = AuthToolGateMiddleware(
        authenticated_tools=[inbox_tool, send_tool],
        unauthenticated_tools=[auth_tool],
    )

    primary_llm, fallback_llm = resolve_primary_and_fallback_models(
        model=model,
        fallback_model=fallback_model,
    )

    middleware: list[Any] = [auth_gate, dynamic_prompt_func]
    if fallback_llm is not None:
        middleware.append(ModelFallbackMiddleware(fallback_llm))
    if enable_hitl:
        middleware.append(build_hitl_middleware())

    return create_agent(
        primary_llm,
        tools=[auth_tool, inbox_tool, send_tool],
        state_schema=AuthenticatedState,
        context_schema=EmailContext,
        middleware=middleware,
        checkpointer=checkpointer,
        name="email_agent",
    )


@lru_cache(maxsize=1)
def make_graph() -> Any:
    """Zero-argument graph factory for LangGraph CLI / LangGraph Cloud (`langgraph.json`)."""
    if not is_any_llm_configured():
        return create_email_agent(model="mock", fallback_model="", checkpointer=None)
    return create_email_agent(checkpointer=None)
