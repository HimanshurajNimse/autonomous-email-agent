# Security & Privacy Policy

## Core Security Architecture

**Autonomous Email Agent** is engineered with strict **Privacy-by-Default**, **Zero-Cookie**, and **Human-in-the-Loop** safety controls:

1. **Mandatory Human-in-the-Loop Outbound Gate (`HumanInTheLoopMiddleware`)**:
   - The LangGraph execution graph interrupts **every** `send_email` tool call before any network transmission occurs.
   - No email can be sent without an explicit human `approve` or `edit` decision (`POST /api/v1/chat/resume`).
2. **Dynamic Authentication Tool Gate (`AuthToolGateMiddleware`)**:
   - Unauthenticated threads only receive the `authenticate` tool schema; `check_inbox` and `send_email` are withheld from the LLM until thread state is verified.
   - Cross-user thread access returns `HTTP 403 Forbidden`.
3. **Zero HTTP Cookies (`0` `Set-Cookie` Headers)**:
   - Authentication uses short-lived HMAC-SHA256 signed `Authorization: Bearer` tokens stored strictly in tab-scoped `sessionStorage` (`credentials: "omit"`).
   - Signing out or purging triggers `Clear-Site-Data: "cache", "cookies", "storage"`.
4. **Ephemeral RAM-Only Default (`EMAIL_AGENT_CHECKPOINT_DB=:memory:`)**:
   - Conversation checkpoints, Gmail OAuth tokens, and live mail protocol connections reside exclusively in volatile server RAM by default and are wiped on sign-out, 1-click purge (`DELETE /api/v1/session/purge`), or process exit.
   - Registered account passwords (when enabled) are hashed with `PBKDF2-HMAC-SHA256` (`200,000` iterations + 16-byte cryptographic salt).
5. **Transport & SSRF Hardening**:
   - All IMAP4, POP3, SMTP, and JMAP connections enforce TLS 1.2+ (`ssl.TLSVersion.TLSv1_2`).
   - `validate_mail_host()` blocks cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`), link-local, multicast, and unspecified IP ranges.
   - HTTP responses enforce `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Permissions-Policy`.

## Secret Management

- Never commit `.env` files, API keys (`GEMINI_API_KEY`, `GROQ_API_KEY`), or OAuth secrets (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`).
- `.gitignore` and `.dockerignore` automatically exclude `.env`, `.env.*`, `data/`, and `*.sqlite*`.

## Reporting a Vulnerability

If you discover a security vulnerability, please **do not** open a public GitHub issue containing exploit details. Instead, report it privately via GitHub's **Report a vulnerability** tab (Security Advisories) or email the repository maintainer directly with reproduction steps so a patch can be released promptly.
