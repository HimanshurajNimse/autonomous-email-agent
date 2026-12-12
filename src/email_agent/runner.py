"""Shared execution and HITL state serialization helpers for API and CLI."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage

from email_agent.schemas import (
    ChatResponse,
    DecisionInput,
    MessageOut,
    PendingAction,
    ThreadStateResponse,
)


def extract_message_text(msg: BaseMessage) -> str:
    """Safely extract display text from string or content-block LangChain messages."""
    text_attr = getattr(msg, "text", None)
    if isinstance(text_attr, str) and text_attr:
        return text_attr
    content = msg.content
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
        return "\n".join(p for p in parts if p)
    return str(content or "")


def serialize_messages(messages: Sequence[BaseMessage]) -> list[MessageOut]:
    """Convert LangChain BaseMessages into clean user/assistant/tool records."""
    out: list[MessageOut] = []
    for msg in messages:
        text = extract_message_text(msg).strip()
        if isinstance(msg, HumanMessage):
            out.append(MessageOut(role="user", content=text))
        elif isinstance(msg, AIMessage):
            if text:
                out.append(MessageOut(role="assistant", content=text))
        elif isinstance(msg, ToolMessage):
            out.append(MessageOut(role="tool", content=text))
    return out


def extract_pending_actions(interrupts: Sequence[Any]) -> list[PendingAction]:
    """Extract PendingAction objects from LangGraph state snapshot interrupts."""
    actions: list[PendingAction] = []
    for intr in interrupts:
        val = getattr(intr, "value", intr)
        if not isinstance(val, dict):
            continue

        if "action_requests" in val:
            action_reqs = val.get("action_requests") or []
            review_cfgs = val.get("review_configs") or []
            for idx, req in enumerate(action_reqs):
                cfg = review_cfgs[idx] if idx < len(review_cfgs) else {}
                raw_allowed = cfg.get("allowed_decisions") or ["approve", "edit", "reject"]
                allowed = [d for d in raw_allowed if d in {"approve", "edit", "reject"}]
                actions.append(
                    PendingAction(
                        name=str(req.get("name", "send_email")),
                        args=dict(req.get("args") or {}),
                        description=req.get("description"),
                        allowed_decisions=allowed or ["approve", "edit", "reject"],
                    )
                )
        elif val.get("type") == "tool_approval":
            actions.append(
                PendingAction(
                    name=str(val.get("name", "send_email")),
                    args=dict(val.get("args") or {}),
                    description=val.get("description"),
                )
            )
    return actions


def build_resume_payload(
    decisions: Sequence[DecisionInput],
    pending_actions: Sequence[PendingAction] | None = None,
) -> dict[str, Any]:
    """Convert API/CLI DecisionInput items into LangChain HITLResponse payload."""
    formatted: list[dict[str, Any]] = []
    pending_list = list(pending_actions or [])

    for idx, dec in enumerate(decisions):
        if dec.type == "approve":
            formatted.append({"type": "approve"})
        elif dec.type == "edit":
            orig = pending_list[idx] if idx < len(pending_list) else None
            action_name = orig.name if orig is not None else dec.action_name
            merged_args = dict(orig.args) if orig is not None else {}
            if dec.args:
                merged_args.update(dec.args)
            formatted.append(
                {
                    "type": "edit",
                    "edited_action": {
                        "name": action_name,
                        "args": merged_args,
                    },
                }
            )
        elif dec.type == "reject":
            entry: dict[str, Any] = {"type": "reject"}
            entry["message"] = dec.message or "User rejected executing this tool action."
            formatted.append(entry)

    return {"decisions": formatted}


def format_chat_response(thread_id: str, snapshot: Any) -> ChatResponse:
    """Build a ChatResponse from a LangGraph StateSnapshot."""
    values: dict[str, Any] = getattr(snapshot, "values", None) or {}
    raw_messages: list[BaseMessage] = list(values.get("messages") or [])
    authenticated = bool(values.get("authenticated"))
    auth_email = values.get("authenticated_email") or None
    interrupts = getattr(snapshot, "interrupts", None) or ()
    pending = extract_pending_actions(interrupts)
    serialized_msgs = serialize_messages(raw_messages)

    if pending:
        first = pending[0]
        to_addr = first.args.get("to", "<recipient>")
        subject = first.args.get("subject", "<subject>")
        reply = (
            f"Approval required before running `{first.name}` "
            f"(to: {to_addr}, subject: '{subject}'). "
            "Please approve, edit, or reject this action."
        )
        return ChatResponse(
            thread_id=thread_id,
            status="interrupted",
            reply=reply,
            authenticated=authenticated,
            authenticated_email=auth_email,
            pending_actions=pending,
            messages=serialized_msgs,
        )

    reply = ""
    for msg in reversed(raw_messages):
        if isinstance(msg, AIMessage):
            text = extract_message_text(msg).strip()
            if text:
                reply = text
                break

    return ChatResponse(
        thread_id=thread_id,
        status="completed",
        reply=reply,
        authenticated=authenticated,
        authenticated_email=auth_email,
        pending_actions=[],
        messages=serialized_msgs,
    )


def format_thread_state(thread_id: str, snapshot: Any) -> ThreadStateResponse:
    """Build a ThreadStateResponse from a LangGraph StateSnapshot."""
    values: dict[str, Any] = getattr(snapshot, "values", None) or {}
    raw_messages: list[BaseMessage] = list(values.get("messages") or [])
    metadata = getattr(snapshot, "metadata", None)
    authenticated = bool(values.get("authenticated"))
    auth_email = values.get("authenticated_email") or None

    if not raw_messages and metadata is None and not authenticated:
        return ThreadStateResponse(
            thread_id=thread_id,
            exists=False,
            status="not_found",
            authenticated=False,
            authenticated_email=None,
            pending_actions=[],
            messages=[],
        )

    pending = extract_pending_actions(getattr(snapshot, "interrupts", None) or ())
    return ThreadStateResponse(
        thread_id=thread_id,
        exists=True,
        status="interrupted" if pending else "idle",
        authenticated=authenticated,
        authenticated_email=auth_email,
        pending_actions=pending,
        messages=serialize_messages(raw_messages),
    )
