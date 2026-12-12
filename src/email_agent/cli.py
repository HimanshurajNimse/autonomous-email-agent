"""Command-line interface for interactive chat, server launch, and health diagnostics."""

from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import uuid
from pathlib import Path
from typing import Any

import uvicorn
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command

from email_agent import __version__
from email_agent.agent import (
    create_email_agent,
    is_any_llm_configured,
    is_api_key_configured,
)
from email_agent.config import get_settings
from email_agent.runner import (
    build_resume_payload,
    format_chat_response,
)
from email_agent.schemas import DecisionInput, EmailContext, PendingAction


def _open_sync_checkpointer(db_target: str) -> tuple[Any, sqlite3.Connection | None]:
    if db_target == ":memory:":
        return InMemorySaver(), None
    db_path = Path(db_target).expanduser().resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    saver = SqliteSaver(conn)
    saver.setup()
    return saver, conn


def _prompt_hitl_decisions(pending_actions: list[PendingAction]) -> list[DecisionInput]:
    decisions: list[DecisionInput] = []
    for idx, action in enumerate(pending_actions, start=1):
        print("\n" + "=" * 64)
        print(f"  HUMAN APPROVAL REQUIRED [{idx}/{len(pending_actions)}]: {action.name}")
        print("-" * 64)
        for key, value in action.args.items():
            print(f"  {key}: {value}")
        print("=" * 64)

        while True:
            raw = input("Decision — [a]pprove / [e]dit / [r]eject: ").strip().lower()
            if raw in {"a", "approve"}:
                decisions.append(DecisionInput(type="approve"))
                break
            if raw in {"e", "edit"}:
                updated_args: dict[str, Any] = {}
                print("Enter new values (leave blank to keep current value):")
                for key, cur_val in action.args.items():
                    new_val = input(f"  {key} [{cur_val}]: ").strip()
                    updated_args[key] = new_val if new_val else cur_val
                decisions.append(
                    DecisionInput(
                        type="edit",
                        action_name=action.name,
                        args=updated_args,
                    )
                )
                break
            if raw in {"r", "reject"}:
                reason = input("Optional rejection feedback for assistant: ").strip()
                decisions.append(
                    DecisionInput(
                        type="reject",
                        message=reason or "User declined sending this email.",
                    )
                )
                break
            print("Please enter 'a' (approve), 'e' (edit), or 'r' (reject).")
    return decisions


def _resolve_cli_models(args: argparse.Namespace) -> tuple[str | None, str | None, str]:
    """Return (primary_override, fallback_override, human_label) for CLI arguments."""
    settings = get_settings()
    if getattr(args, "mock", False) or getattr(args, "provider", "auto") == "mock":
        return "mock", "", "mock (offline demo)"
    if getattr(args, "model", None):
        return args.model, "", args.model
    provider_choice = getattr(args, "provider", "auto")
    if provider_choice == "gemini":
        return settings.model, "", f"{settings.model} (Gemini only)"
    if provider_choice == "groq":
        return settings.fallback_model, "", f"{settings.fallback_model} (Groq only)"
    return None, None, f"{settings.model} -> fallback {settings.fallback_model}"


def run_chat(args: argparse.Namespace) -> int:
    settings = get_settings()
    primary_arg, fallback_arg, model_desc = _resolve_cli_models(args)
    db_target = args.db or settings.checkpoint_db
    thread_id = args.thread_id or str(uuid.uuid4())[:8]

    if primary_arg is not None:
        ready = is_api_key_configured(primary_arg)
    else:
        ready = is_any_llm_configured(settings.model, settings.fallback_model)

    if not ready:
        print(
            f"[Error] Missing API credentials for '{model_desc}'.\n"
            "Set GEMINI_API_KEY (Main) and/or GROQ_API_KEY (Alt Fallback) in your .env file,\n"
            "or run with `--mock` (`email-agent chat --mock`) to test offline.",
            file=sys.stderr,
        )
        return 1

    checkpointer, conn = _open_sync_checkpointer(db_target)
    try:
        agent = create_email_agent(
            model=primary_arg,
            fallback_model=fallback_arg,
            checkpointer=checkpointer,
        )
        ctx = EmailContext.from_settings()
        run_config = {"configurable": {"thread_id": thread_id}}

        print(f"Email Agent v{__version__} | {model_desc} | backend={settings.backend}")
        print(f"Thread ID: {thread_id} (type 'exit' or 'quit' to leave)\n")

        while True:
            snapshot = agent.get_state(run_config)
            current = format_chat_response(thread_id, snapshot)
            if current.status == "interrupted" and current.pending_actions:
                decisions = _prompt_hitl_decisions(current.pending_actions)
                resume_cmd = Command(
                    resume=build_resume_payload(decisions, current.pending_actions)
                )
                agent.invoke(resume_cmd, config=run_config, context=ctx)
                after = format_chat_response(thread_id, agent.get_state(run_config))
                if after.reply and after.status == "completed":
                    print(f"\nAssistant: {after.reply}\n")
                continue

            try:
                user_input = input("You: ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nGoodbye!")
                break

            if not user_input:
                continue
            if user_input.lower() in {"exit", "quit"}:
                print("Goodbye!")
                break

            agent.invoke(
                {"messages": [{"role": "user", "content": user_input}]},
                config=run_config,
                context=ctx,
            )
            resp = format_chat_response(thread_id, agent.get_state(run_config))
            if resp.status == "completed":
                print(f"\nAssistant: {resp.reply}\n")
    finally:
        if conn is not None:
            conn.close()
    return 0


def run_serve(args: argparse.Namespace) -> int:
    settings = get_settings()
    if args.mock:
        os.environ["EMAIL_AGENT_MODEL"] = "mock"
        os.environ["EMAIL_AGENT_FALLBACK_MODEL"] = ""
        get_settings.cache_clear()
    host = args.host or settings.host
    port = args.port or settings.port
    uvicorn.run(
        "email_agent.api:app",
        host=host,
        port=port,
        reload=args.reload,
        reload_includes=["*.py", ".env"] if args.reload else None,
    )
    return 0


def run_check(args: argparse.Namespace) -> int:
    settings = get_settings()
    if args.mock:
        primary_name, fallback_name = "mock", ""
    else:
        primary_name, fallback_name = settings.model, settings.fallback_model

    p_ok = is_api_key_configured(primary_name)
    f_ok = bool(fallback_name.strip()) and is_api_key_configured(fallback_name)

    print(f"Email Agent v{__version__} Diagnostics")
    print("-" * 48)
    print(f"Main Model       : {primary_name} ({'KEY OK' if p_ok else 'NO KEY'})")
    print(
        f"Alt Fallback     : {fallback_name or '(none)'} "
        f"({'KEY OK' if f_ok else 'NO KEY'})"
    )
    print(f"Email Backend    : {settings.backend}")
    print(f"Default Account  : {settings.email_address}")
    print(f"Checkpoint DB    : {settings.checkpoint_db}")

    test_agent = create_email_agent(model="mock", checkpointer=InMemorySaver())
    print(f"Graph Compilation: OK ({type(test_agent).__name__})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="email-agent",
        description="Stateful LangChain/LangGraph Email Agent (Gemini Main + Groq Alt)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    chat_p = subparsers.add_parser("chat", help="Start an interactive terminal session")
    chat_p.add_argument(
        "--provider",
        choices=["auto", "gemini", "groq", "mock"],
        default="auto",
        help="Provider selection: auto (Gemini -> Groq fallback), gemini, groq, or mock",
    )
    chat_p.add_argument("--model", help="Override specific LangChain model identifier")
    chat_p.add_argument("--mock", action="store_true", help="Use built-in offline demo LLM")
    chat_p.add_argument("--thread-id", help="Resume or specify a conversation thread ID")
    chat_p.add_argument("--db", help="Override SQLite checkpoint path (or ':memory:')")

    serve_p = subparsers.add_parser("serve", help="Run the FastAPI Web UI & HTTP server")
    serve_p.add_argument("--host", help="Bind host (default: 0.0.0.0)")
    serve_p.add_argument("--port", type=int, help="Bind port (default: 8000)")
    serve_p.add_argument(
        "--reload", action="store_true", help="Enable auto-reload for development"
    )
    serve_p.add_argument(
        "--mock",
        action="store_true",
        help="Serve using built-in offline demo LLM",
    )

    check_p = subparsers.add_parser("check", help="Validate configuration and graph compilation")
    check_p.add_argument("--mock", action="store_true", help="Check in offline demo mode")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command in {None, "chat"}:
        if args.command is None:
            args = parser.parse_args(["chat"])
        return run_chat(args)
    if args.command == "serve":
        return run_serve(args)
    if args.command == "check":
        return run_check(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
