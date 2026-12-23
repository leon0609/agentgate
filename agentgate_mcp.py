#!/usr/bin/env python3
"""Top-level executable stdio MCP server entrypoint for AgentGate Suite (zero external dependencies)."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from agentgate.mcp_server import main

if __name__ == "__main__":
    raise SystemExit(main())
