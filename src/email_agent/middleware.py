"""Agent middleware for dynamic auth gating, model failover, system prompts, and HITL."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from langchain.agents.middleware import (
    AgentMiddleware,
    HumanInTheLoopMiddleware,
    ModelRequest,
    ModelResponse,
    dynamic_prompt,
)
from langchain_core.language_models import BaseChatModel
from langchain_core.tools import BaseTool

from email_agent.schemas import AuthenticatedState
from email_agent.tools import authenticate, check_inbox, send_email

logger = logging.getLogger(__name__)

AUTHENTICATED_PROMPT = (
    "You are a smart, concise autonomous email assistant with human-in-the-loop safety. "
    "The user is signed in. Use 'check_inbox' (passing 'limit' up to 50 or 'query' such as "
    "'is:unread' or a sender/subject filter when needed) to read, search, and summarize emails. "
    "Whenever the user wants to send, reply to, follow up on, or automate emails, call "
    "'send_email' directly with a clear, well-written subject and body—every 'send_email' call "
    "automatically pauses to show the user an editable draft card for human-in-the-loop approval, "
    "so do not paste a draft in chat and ask permission before calling 'send_email'. "
    "If the user rejects a draft with revision feedback, immediately call 'send_email' again "
    "with the updated draft."
)

UNAUTHENTICATED_PROMPT = (
    "You are a helpful email automation assistant. The user is not signed in yet. "
    "Politely ask them to click 'Sign in' in the top right (or share their email and password "
    "to sign in via 'authenticate') before checking their inbox or drafting outbound emails."
)


class AuthToolGateMiddleware(AgentMiddleware):
    """Expose inbox/send tools only after authentication; works in both sync and async runs."""

    state_schema = AuthenticatedState

    def __init__(
        self,
        authenticated_tools: Sequence[BaseTool | Any] | None = None,
        unauthenticated_tools: Sequence[BaseTool | Any] | None = None,
    ) -> None:
        super().__init__()
        self._authenticated_tools = list(
            authenticated_tools if authenticated_tools is not None else [check_inbox, send_email]
        )
        self._unauthenticated_tools = list(
            unauthenticated_tools if unauthenticated_tools is not None else [authenticate]
        )

    def _apply_tool_gate(self, request: ModelRequest) -> ModelRequest:
        is_authenticated = bool(request.state.get("authenticated"))
        allowed_tools = (
            self._authenticated_tools if is_authenticated else self._unauthenticated_tools
        )
        return request.override(tools=allowed_tools)

    def wrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], ModelResponse],
    ) -> ModelResponse:
        return handler(self._apply_tool_gate(request))

    async def awrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], Awaitable[ModelResponse]],
    ) -> ModelResponse:
        return await handler(self._apply_tool_gate(request))


class ModelFallbackMiddleware(AgentMiddleware):
    """Automatically fail over from the primary LLM (Gemini) to the alternate LLM (Groq)."""

    def __init__(self, fallback_model: BaseChatModel) -> None:
        super().__init__()
        self._fallback_model = fallback_model

    def wrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], ModelResponse],
    ) -> ModelResponse:
        try:
            return handler(request)
        except Exception as exc:
            logger.warning(
                "Primary model failed (%s: %s); retrying turn with fallback model %s.",
                type(exc).__name__,
                exc,
                type(self._fallback_model).__name__,
            )
            return handler(request.override(model=self._fallback_model))

    async def awrap_model_call(
        self,
        request: ModelRequest,
        handler: Callable[[ModelRequest], Awaitable[ModelResponse]],
    ) -> ModelResponse:
        try:
            return await handler(request)
        except Exception as exc:
            logger.warning(
                "Primary model failed (%s: %s); retrying turn with fallback model %s.",
                type(exc).__name__,
                exc,
                type(self._fallback_model).__name__,
            )
            return await handler(request.override(model=self._fallback_model))


@dynamic_prompt
def dynamic_prompt_func(request: ModelRequest) -> str:
    """Select system prompt dynamically based on authentication status."""
    if request.state.get("authenticated"):
        return AUTHENTICATED_PROMPT
    return UNAUTHENTICATED_PROMPT


def build_hitl_middleware() -> HumanInTheLoopMiddleware:
    """Pause execution for human review before sending any outbound email."""
    return HumanInTheLoopMiddleware(
        interrupt_on={
            "authenticate": False,
            "check_inbox": False,
            "send_email": True,
        }
    )


# Backward-compatible middleware instance matching original email_agent.py symbol
dynamic_tool_call = AuthToolGateMiddleware()
