"""Run the package CLI from a checkout without setting PYTHONPATH."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
from tracepilot_agent.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
