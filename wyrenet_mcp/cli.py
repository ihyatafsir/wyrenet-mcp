#!/usr/bin/env python3
"""Entry point for `wyrenet-mcp` (`uvx --from git+https://github.com/ihyatafsir/wyrenet-mcp wyrenet-mcp`)."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def main() -> None:
    # Default persistent key file to user home so running inside IDE/MCP host CWDs never hits read-only dirs
    if not os.environ.get("WYRE_AGENT_KEY_FILE"):
        os.environ["WYRE_AGENT_KEY_FILE"] = str(Path.home() / ".wyrenet-agent-evm.json")

    # Default to writable MCP stdio bridge when invoked with no CLI flags
    if len(sys.argv) <= 1:
        sys.argv.append("--mcp-stdio")

    from . import idle_agent

    idle_agent.main()


if __name__ == "__main__":
    main()
