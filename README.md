# Autonomous Email Agent

A privacy-first, stateful **LangChain v1 + LangGraph** autonomous email assistant with **Human-in-the-Loop (HITL)** outbound safety, **Gemini + Groq** automatic LLM failover, **1-click Google Sign-In & live Gmail sync**, automatic **IMAP4 / POP3 / SMTP / JMAP** discovery, and a minimalist **ChatGPT-style Web UI**.

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](pyproject.toml)
[![LangChain v1](https://img.shields.io/badge/LangChain-v1.0%2B-1C3C3C.svg)](https://python.langchain.com/)
[![LangGraph](https://img.shields.io/badge/LangGraph-Stateful%20HITL-FF6F00.svg)](https://langchain-ai.github.io/langgraph/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

![Autonomous Email Agent Web UI](docs/assets/ui-preview.png)

---

## Key Capabilities

- **Autonomous Email Triage & Drafting with Human-in-the-Loop Safety**:
  - Reads, searches, and summarizes up to 50 recent emails at a time (`check_inbox` with query filtering).
  - Drafts replies and follow-ups autonomously via `send_email`, pausing execution inside LangGraph's `HumanInTheLoopMiddleware` to render an inline draft review card where you can **Approve & send**, **Edit fields inline**, **Ask AI to revise**, or **Discard** in one click.
- **Dual-LLM Failover (Google Gemini Main + Groq Alt)**:
  - Uses **Google Gemini** (`google_genai:gemini-3.5-flash-lite`) as primary and **Groq** (`groq:openai/gpt-oss-120b`) as instant failover via `ModelFallbackMiddleware`—plus a built-in offline `mock` model so the entire app and test suite run even with zero API keys.
- **Frictionless Sign-In & Live Mailbox Sync (Zero Technical Menus)**:
  - **Google Sign-In + 1-Click `Sync Gmail`**: Works with only a `GOOGLE_CLIENT_ID` (via Google Identity Services & OAuth 2.0 Token Client) or full server-side OAuth 2.0 + PKCE redirect.
  - **Silent Multi-Protocol Auto-Discovery**: Signing in with an email + password / App Password automatically discovers and connects **JMAP** (RFC 8620/8621), **IMAP4** (`SSL 993` / `STARTTLS 143` read-only `BODY.PEEK`), **POP3** (`SSL 995` / `STLS 110` non-destructive `RSET`), and **SMTP** (`STARTTLS 587` / `SSL 465`) for Gmail, Outlook/Microsoft 365, Yahoo, iCloud, Zoho, Fastmail, Proton Bridge, and custom domains—users never pick ports or protocols.
- **Zero-Cookie, Zero-Retention Privacy & Built-in Legal Compliance**:
  - Sets **`0` HTTP cookies** (stateless HMAC-SHA256 Bearer tokens held strictly in tab-scoped `sessionStorage`).
  - Defaults to **volatile RAM-only mode** (`EMAIL_AGENT_CHECKPOINT_DB=:memory:`) with 1-click Right-to-Erasure (`DELETE /api/v1/session/purge` + `Clear-Site-Data`).
  - Ships dedicated legal pages (`/privacy`, `/cookies`, `/terms`) covering Privacy Policy, Zero-Cookie Policy, Google API Limited Use, GDPR/UK GDPR, CCPA/CPRA, India DPDP Act 2023, India IT Act 2000, and CAN-SPAM.

---

## Architecture

```mermaid
flowchart LR
    UI["ChatGPT-Style Web UI & CLI"] -->|Bearer Token, Zero Cookies| API["FastAPI Service (/api/v1/*)"]
    API --> Gate["AuthToolGateMiddleware + @dynamic_prompt"]
    Gate --> LLM["Gemini 3.5 Flash-Lite (Primary)"]
    LLM -.->|ModelFallbackMiddleware| Groq["Groq GPT-OSS-120B (Failover)"]
    LLM --> Tools{"LangChain Tools"}
    Tools -->|Read / Search| Inbox["check_inbox (limit<=50, query)"]
    Tools -->|Interrupt Before Send| HITL["HumanInTheLoopMiddleware"]
    HITL -->|Approve / Edit / AI Revise / Discard| Send["send_email"]
    Inbox --> Mail["Gmail REST API / IMAP4 / POP3 / JMAP / Sandbox"]
    Send --> Mail
```

---

## Repository Structure

```text
email_agent/
├── .github/workflows/ci.yml        # Automated Ruff lint, Pytest & wheel build CI
├── docs/assets/ui-preview.png      # Web UI hero preview screenshot
├── pyproject.toml                  # Package metadata, dependencies, CLI script, pytest & ruff config
├── uv.lock                         # Reproducible dependency lockfile
├── langgraph.json                  # LangGraph CLI / Studio / Cloud graph descriptor
├── Dockerfile                      # Multi-stage non-root production container image
├── docker-compose.yml              # One-command container deployment
├── .env.example                    # Safe environment variable template
├── LICENSE                         # MIT License
├── SECURITY.md                     # Security & zero-retention privacy architecture
├── src/email_agent/
│   ├── __init__.py                 # Public package exports & lazy `agent` accessor
│   ├── __main__.py                 # `python -m email_agent` entrypoint
│   ├── config.py                   # Typed Pydantic Settings + live `.env` hot-reload
│   ├── schemas.py                  # `AuthenticatedState`, `EmailContext`, and API models
│   ├── tools.py                    # LangChain `@tool` definitions (`authenticate`, `check_inbox`, `send_email`)
│   ├── middleware.py               # `AuthToolGateMiddleware`, `ModelFallbackMiddleware`, `@dynamic_prompt`, HITL
│   ├── agent.py                    # `create_email_agent()` factory & `make_graph()` entrypoint
│   ├── demo_model.py               # Offline deterministic tool-calling `BaseChatModel` (`mock`)
│   ├── runner.py                   # LangGraph state & HITL interrupt serialization
│   ├── api.py                      # Zero-cookie FastAPI Web UI, OAuth, mailbox & legal endpoints
│   ├── cli.py                      # Interactive terminal CLI (`chat`, `serve`, `check`)
│   ├── services/
│   │   ├── auth_service.py         # Stateless HMAC Bearer tokens, Google OAuth/GIS, PBKDF2 accounts
│   │   ├── email_provider.py       # Per-user isolated RAM mailboxes, live Gmail API & protocol routing
│   │   └── mail_protocols.py       # IMAP4, POP3, SMTP, JMAP & automatic domain discovery + SSRF guard
│   └── static/                     # Minimalist Web UI (`index.html`, `styles.css`, `app.js`, `privacy.html`)
└── tests/
    ├── test_agent.py               # Auth gating, async HITL approve/edit/reject & LLM failover tests
    ├── test_api.py                 # Bearer auth, Google OAuth/GIS, clock-skew, Gmail sync & isolation tests
    └── test_protocols_and_privacy.py # Legal compliance headers, SSRF guard, multi-protocol & purge tests
```

---

## Quickstart (60 Seconds)

### 1. Clone & Install

Using [`uv`](https://docs.astral.sh/uv/) (recommended):

```bash
git clone https://github.com/HimanshurajNimse/autonomous-email-agent.git
cd autonomous-email-agent
uv sync
```

Or using standard `pip`:

```bash
python -m venv .venv
.venv\Scripts\activate   # Linux / macOS: source .venv/bin/activate
pip install -e .
```

### 2. Configure `.env`

```bash
cp .env.example .env   # Windows PowerShell: Copy-Item .env.example .env
```

Add at least one free LLM key in `.env` (or skip keys completely to run in built-in offline demo mode):
- **Gemini API Key (Free)**: https://aistudio.google.com/apikey → `GEMINI_API_KEY=...`
- **Groq API Key (Free)**: https://console.groq.com/keys → `GROQ_API_KEY=...`

### 3. Launch the Web App

```bash
uv run email-agent serve --reload
```

Open **http://localhost:8000**:
- **Web Interface**: `http://localhost:8000/`
- **Privacy, Zero-Cookie & Terms**: `http://localhost:8000/privacy`
- **OpenAPI / Swagger Docs**: `http://localhost:8000/docs`
- **Health Diagnostics**: `http://localhost:8000/health`

*(Want to test completely offline with zero API keys? Run `uv run email-agent serve --mock` or click **Sign in → Try demo account**!)*

---

## Setting Up Google Sign-In & 1-Click Live Gmail Sync (Optional, Free)

1. Go to **[Google Cloud Console → Credentials](https://console.cloud.google.com/apis/credentials)** and create an **OAuth 2.0 Client ID** (Application type: **Web application**).
2. Under **Authorized JavaScript origins**, add **both**:
   - `http://localhost`
   - `http://localhost:8000`
3. Enable the free **[Gmail API](https://console.cloud.google.com/apis/library/gmail.googleapis.com)** in that Google Cloud project.
4. While your app is in **Testing** mode, open **[Google Cloud → Audience / Test Users](https://console.cloud.google.com/auth/audience)** and add your Gmail address under **Test users**.
5. Paste `GOOGLE_CLIENT_ID=...` into `.env`, sign in at `http://localhost:8000`, and click **Sync Gmail** in the top bar!

> **Alternative (Zero Google Cloud Setup):** Any Gmail, Outlook, Yahoo, iCloud, Zoho, or Fastmail user can also sign in directly in the **Email / Password** dialog using an [App Password](https://myaccount.google.com/apppasswords)—`auto_discover_connection` automatically connects live TLS IMAP/JMAP + SMTP in volatile RAM.

---

## CLI & LangGraph Studio Usage

### Interactive Terminal CLI

```bash
# Auto mode (Gemini primary -> Groq fallback)
uv run email-agent chat

# Offline demo mode (zero API keys required)
uv run email-agent chat --mock

# Diagnostics check
uv run email-agent check
```

### LangGraph Studio / LangGraph Server

`langgraph.json` exposes `./src/email_agent/agent.py:make_graph`:

```bash
uv run langgraph dev
```

---

## Docker Deployment

```bash
cp .env.example .env
docker compose up --build -d
```

Or build standalone:

```bash
docker build -t autonomous-email-agent:latest .
docker run -p 8000:8000 --env-file .env autonomous-email-agent:latest
```

---

## REST API Overview

| Method & Path | Purpose |
| :--- | :--- |
| `GET /health` | Service health, configured LLM status, zero-cookie & RAM-mode flags |
| `POST /api/v1/auth/login` | Email/password login + silent IMAP/POP3/JMAP/SMTP auto-discovery |
| `POST /api/v1/auth/register` | Create isolated account (salted `PBKDF2-HMAC-SHA256`) |
| `POST /api/v1/auth/google/credential` | Verify Google Identity Services ID token (60s clock-skew tolerance) |
| `POST /api/v1/auth/google/token` | Verify Google OAuth `access_token` & activate live Gmail sync in RAM |
| `GET /api/v1/mailbox` | Fetch isolated live or sandbox Inbox & Sent messages |
| `POST /api/v1/chat` | Send message to LangChain/LangGraph agent thread |
| `POST /api/v1/chat/resume` | Submit Human-in-the-Loop `approve`, `edit`, or `reject` decision |
| `DELETE /api/v1/session/purge` | 1-click Right-to-Erasure purge of volatile threads, tokens & connections |

---

## Testing & Linting

```bash
uv run ruff check src tests
uv run pytest -v
uv build
```

## License

Released under the [MIT License](LICENSE).
