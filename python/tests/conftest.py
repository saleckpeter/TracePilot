from __future__ import annotations

import os
import tempfile
from pathlib import Path

# Isolate the SQLite store before any tracepilot_agent module imports it.
_TEST_ROOT = Path(tempfile.mkdtemp(prefix="tracepilot-tests-"))
os.environ["TRACEPILOT_DB_PATH"] = str(_TEST_ROOT / "tracepilot.db")
os.environ["TRACEPILOT_PROVIDER"] = "offline"
os.environ["LANGSMITH_TRACING"] = "false"
os.environ["LANGCHAIN_TRACING_V2"] = "false"
