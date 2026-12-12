"""Unit and integration tests for Email Agent graph, middleware, tools, and HITL flows."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest
from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatResult
from langchain_core.runnables import Runnable
from langchain_core.tools import BaseTool
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from email_agent import EmailContext, create_email_agent
from email_agent.demo_model import DemoEmailChatModel
from email_agent.runner import build_resume_payload, extract_pending_actions
from email_agent.schemas import DecisionInput
from email_agent.services.email_provider import MockEmailProvider


class RateLimitedPrimaryModel(BaseChatModel):
    """Simulates a free-tier primary model throwing a 429 rate-limit exception."""

    @property
    def _llm_type(self) -> str:
        return "rate-limited-primary"

    def bind_tools(
        self,
        tools: Sequence[dict[str, Any] | type | Any | BaseTool],
        *,
        tool_choice: str | None = None,
        **kwargs: Any,
    ) -> Runnable[Any, AIMessage]:
        return self

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        raise RuntimeError("429 ResourceExhausted: Gemini free-tier quota exceeded")


def test_unauthenticated_user_cannot_access_inbox_sync() -> None:
    """Sync invoke must enforce AuthToolGateMiddleware and block inbox access before login."""
    provider = MockEmailProvider()
    agent = create_email_agent(
        model="mock",
        checkpointer=InMemorySaver(),
        provider=provider,
    )
    cfg = {"configurable": {"thread_id": "sync-unauth"}}
    result = agent.invoke(
        {"messages": [{"role": "user", "content": "Check my inbox"}]},
        config=cfg,
        context=EmailContext(),
    )
    assert not result.get("authenticated")
    assert "not authenticated" in result["messages"][-1].content.lower()


def test_failed_authentication_keeps_state_unauthenticated() -> None:
    """Wrong credentials must return authentication failure and keep tools gated."""
    provider = MockEmailProvider()
    agent = create_email_agent(
        model="mock",
        checkpointer=InMemorySaver(),
        provider=provider,
    )
    cfg = {"configurable": {"thread_id": "bad-login"}}
    result = agent.invoke(
        {
            "messages": [
                {
                    "role": "user",
                    "content": "Login as julie@example.com with password wrongpass",
                }
            ]
        },
        config=cfg,
        context=EmailContext(email_address="julie@example.com", password="password123"),
    )
    assert result.get("authenticated") is False
    assert "authentication failed" in result["messages"][-1].content.lower()


@pytest.mark.asyncio
async def test_async_auth_inbox_and_hitl_approve() -> None:
    """Async execution must authenticate, read inbox, pause on send_email, and send on approve."""
    provider = MockEmailProvider()
    agent = create_email_agent(
        model="mock",
        checkpointer=InMemorySaver(),
        provider=provider,
    )
    cfg = {"configurable": {"thread_id": "async-approve"}}
    ctx = EmailContext(email_address="julie@example.com", password="password123")

    # 1. Authenticate
    r_login = await agent.ainvoke(
        {
            "messages": [
                {
                    "role": "user",
                    "content": "Login as julie@example.com with password password123",
                }
            ]
        },
        config=cfg,
        context=ctx,
    )
    assert r_login.get("authenticated") is True
    assert r_login.get("authenticated_email") == "julie@example.com"

    # 2. Check inbox
    r_inbox = await agent.ainvoke(
        {"messages": [{"role": "user", "content": "Check my inbox"}]},
        config=cfg,
        context=ctx,
    )
    assert "jane@example.com" in r_inbox["messages"][-1].content

    # 3. Trigger send_email -> must interrupt before sending
    await agent.ainvoke(
        {
            "messages": [
                {
                    "role": "user",
                    "content": (
                        "Reply to jane@example.com subject: Coffee Tuesday "
                        "body: Tuesday at 10am works great!"
                    ),
                }
            ]
        },
        config=cfg,
        context=ctx,
    )
    assert len(provider.sent) == 0

    snapshot = await agent.aget_state(cfg)
    pending = extract_pending_actions(snapshot.interrupts)
    assert len(pending) == 1
    assert pending[0].name == "send_email"
    assert pending[0].args["to"] == "jane@example.com"
    assert pending[0].args["subject"] == "Coffee Tuesday"

    # 4. Approve via Command(resume=...)
    resume_payload = build_resume_payload([DecisionInput(type="approve")], pending)
    r_done = await agent.ainvoke(Command(resume=resume_payload), config=cfg, context=ctx)
    assert len(provider.sent) == 1
    assert provider.sent[0].recipient == "jane@example.com"
    assert provider.sent[0].subject == "Coffee Tuesday"
    assert "Email sent to jane@example.com" in r_done["messages"][-1].content


def test_hitl_edit_and_reject_decisions() -> None:
    """Human reviewer can edit email arguments or reject sending altogether."""
    provider = MockEmailProvider()
    agent = create_email_agent(
        model="mock",
        checkpointer=InMemorySaver(),
        provider=provider,
    )
    cfg = {"configurable": {"thread_id": "edit-reject"}}
    ctx = EmailContext()

    agent.invoke(
        {"messages": [{"role": "user", "content": "julie@example.com password123"}]},
        config=cfg,
        context=ctx,
    )

    # Trigger first send -> Edit subject and body
    agent.invoke(
        {
            "messages": [
                {
                    "role": "user",
                    "content": "Send email to bob@example.com subject: Draft body: Initial body",
                }
            ]
        },
        config=cfg,
        context=ctx,
    )
    pending = extract_pending_actions(agent.get_state(cfg).interrupts)
    assert len(pending) == 1

    edit_payload = build_resume_payload(
        [
            DecisionInput(
                type="edit",
                args={"subject": "Final Subject", "body": "Approved updated body"},
            )
        ],
        pending,
    )
    agent.invoke(Command(resume=edit_payload), config=cfg, context=ctx)
    assert len(provider.sent) == 1
    assert provider.sent[0].recipient == "bob@example.com"
    assert provider.sent[0].subject == "Final Subject"
    assert provider.sent[0].body == "Approved updated body"

    # Trigger second send -> Reject
    agent.invoke(
        {
            "messages": [
                {
                    "role": "user",
                    "content": "Send email to spam@example.com subject: Test body: Do not send",
                }
            ]
        },
        config=cfg,
        context=ctx,
    )
    pending_reject = extract_pending_actions(agent.get_state(cfg).interrupts)
    assert len(pending_reject) == 1

    reject_payload = build_resume_payload(
        [DecisionInput(type="reject", message="Cancel outbound email.")],
        pending_reject,
    )
    agent.invoke(Command(resume=reject_payload), config=cfg, context=ctx)
    # Still only the 1 approved/edited email from earlier
    assert len(provider.sent) == 1


@pytest.mark.asyncio
async def test_primary_failure_automatically_falls_back_to_alt_model() -> None:
    """When primary LLM (Gemini) fails, ModelFallbackMiddleware retries on Alt (Groq)."""
    provider = MockEmailProvider()
    agent = create_email_agent(
        model=RateLimitedPrimaryModel(),
        fallback_model=DemoEmailChatModel(),
        checkpointer=InMemorySaver(),
        provider=provider,
    )
    ctx = EmailContext()

    # Sync failover while unauthenticated (tool gate still blocks check_inbox)
    sync_cfg = {"configurable": {"thread_id": "failover-sync"}}
    r_sync = agent.invoke(
        {"messages": [{"role": "user", "content": "Check my inbox"}]},
        config=sync_cfg,
        context=ctx,
    )
    assert not r_sync.get("authenticated")
    assert "not authenticated" in r_sync["messages"][-1].content.lower()

    # Async failover performing authentication + inbox fetch
    async_cfg = {"configurable": {"thread_id": "failover-async"}}
    r_auth = await agent.ainvoke(
        {"messages": [{"role": "user", "content": "julie@example.com password123"}]},
        config=async_cfg,
        context=ctx,
    )
    assert r_auth.get("authenticated") is True

    r_inbox = await agent.ainvoke(
        {"messages": [{"role": "user", "content": "Check my inbox"}]},
        config=async_cfg,
        context=ctx,
    )
    assert "jane@example.com" in r_inbox["messages"][-1].content
