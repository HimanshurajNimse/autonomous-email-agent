"""Allow running the package directly via `python -m email_agent`."""

from email_agent.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
