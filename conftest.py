"""Pytest configuration: make the CLI package importable for all tests."""

import sys
from pathlib import Path

CLI = str(Path(__file__).resolve().parent / "cli")
if CLI not in sys.path:
    sys.path.insert(0, CLI)
