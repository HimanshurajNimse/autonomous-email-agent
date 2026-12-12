"""Built-in offline chat model ('EMAIL_AGENT_MODEL=mock') for zero-key local testing and demos."""

from __future__ import annotations

import re
import uuid
from collections.abc import Sequence
from typing import Any

from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.runnables import Runnable
from langchain_core.tools import BaseTool

_EMAIL_RE = re.compile(r"([\w.+-]+@[\w-]+\.[\w.-]+)")
_PASSWORD_PATTERNS = [
    re.compile(r"password(?:\s+is|\s*[:=])?\s+['\"]?([^\s,'\"]+)['\"]?", re.IGNORECASE),
    re.compile(r"pass(?:\s+is|\s*[:=])?\s+['\"]?([^\s,'\"]+)['\"]?", re.IGNORECASE),
]
_SUBJECT_RE = re.compile(
    r"subject\s*[:=]\s*['\"]?(.+?)['\"]?(?=\s+body\s*[:=]|[\n,]|$)",
    re.IGNORECASE,
)
_BODY_RE = re.compile(r"body\s*[:=]\s*['\"]?(.+?)['\"]?$", re.IGNORECASE | re.DOTALL)


class DemoEmailChatModel(BaseChatModel):
    """Deterministic tool-calling chat model exercising the real middleware and HITL graph."""

    bound_tool_names: list[str] = []

    @property
    def _llm_type(self) -> str:
        return "demo-email-chat-model"

    def bind_tools(
        self,
        tools: Sequence[dict[str, Any] | type | Any | BaseTool],
        *,
        tool_choice: str | None = None,
        **kwargs: Any,
    ) -> Runnable[Any, AIMessage]:
        names: list[str] = []
        for t in tools:
            if isinstance(t, BaseTool):
                names.append(t.name)
            elif isinstance(t, dict) and "name" in t:
                names.append(str(t["name"]))
            elif hasattr(t, "__name__"):
                names.append(str(t.__name__))
        return self.__class__(bound_tool_names=names)

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        last_msg = messages[-1] if messages else HumanMessage(content="")

        # After a tool finishes executing, summarize the result for the user
        if isinstance(last_msg, ToolMessage):
            text = str(last_msg.content)
            if "Successfully authenticated" in text:
                reply = (
                    "You are now authenticated! Would you like me to check your inbox "
                    "or send an email?"
                )
            elif "Authentication failed" in text:
                reply = (
                    "Authentication failed: invalid email or password. "
                    "Please check your credentials and try again."
                )
            elif text.startswith("Email sent to "):
                reply = f"Done! {text}"
            else:
                reply = f"Here is the result:\n\n{text}"
            return ChatResult(generations=[ChatGeneration(message=AIMessage(content=reply))])

        user_text = str(last_msg.content)
        lower_text = user_text.lower()
        available = set(self.bound_tool_names)

        # Unauthenticated state: only 'authenticate' is exposed by AuthToolGateMiddleware
        if "authenticate" in available and "check_inbox" not in available:
            email_match = _EMAIL_RE.search(user_text)
            pwd_val: str | None = None
            for pattern in _PASSWORD_PATTERNS:
                m = pattern.search(user_text)
                if m:
                    pwd_val = m.group(1)
                    break

            # Support shorthand like "julie@example.com / password123"
            if email_match and not pwd_val:
                remainder = user_text[email_match.end() :].strip(" /,;:-")
                tokens = remainder.split()
                if len(tokens) == 1:
                    pwd_val = tokens[0]

            if email_match and pwd_val:
                tc_id = f"call_{uuid.uuid4().hex[:12]}"
                ai_msg = AIMessage(
                    content="",
                    tool_calls=[
                        {
                            "id": tc_id,
                            "name": "authenticate",
                            "args": {"email": email_match.group(1), "password": pwd_val},
                        }
                    ],
                )
                return ChatResult(generations=[ChatGeneration(message=ai_msg)])

            return ChatResult(
                generations=[
                    ChatGeneration(
                        message=AIMessage(
                            content=(
                                "You are not authenticated yet. Please provide your email "
                                "address and password (for example: "
                                "`Login as julie@example.com with password password123`)."
                            )
                        )
                    )
                ]
            )

        # Authenticated state: 'check_inbox' and 'send_email' are available
        is_send_intent = any(w in lower_text for w in ("send", "reply", "write to", "respond"))
        if is_send_intent and "send_email" in available:
            email_match = _EMAIL_RE.search(user_text)
            recipient = email_match.group(1) if email_match else "jane@example.com"
            subj_match = _SUBJECT_RE.search(user_text)
            body_match = _BODY_RE.search(user_text)
            subject = subj_match.group(1).strip() if subj_match else "Re: Coffee next week?"
            body = (
                body_match.group(1).strip()
                if body_match
                else "Hi Jane, I would love to grab coffee next week! Let me know what day works."
            )
            tc_id = f"call_{uuid.uuid4().hex[:12]}"
            ai_msg = AIMessage(
                content="",
                tool_calls=[
                    {
                        "id": tc_id,
                        "name": "send_email",
                        "args": {"to": recipient, "subject": subject, "body": body},
                    }
                ],
            )
            return ChatResult(generations=[ChatGeneration(message=ai_msg)])

        is_inbox_intent = any(
            w in lower_text for w in ("inbox", "check", "read", "mail", "message", "recent")
        )
        if is_inbox_intent and "check_inbox" in available:
            tc_id = f"call_{uuid.uuid4().hex[:12]}"
            ai_msg = AIMessage(
                content="",
                tool_calls=[{"id": tc_id, "name": "check_inbox", "args": {}}],
            )
            return ChatResult(generations=[ChatGeneration(message=ai_msg)])

        return ChatResult(
            generations=[
                ChatGeneration(
                    message=AIMessage(
                        content=(
                            "You are signed in. Ask me to **check your inbox** or "
                            "**send an email** (e.g. `Reply to jane@example.com "
                            "saying coffee sounds great`)."
                        )
                    )
                )
            ]
        )
