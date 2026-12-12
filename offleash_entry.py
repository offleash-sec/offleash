"""Isolated entrypoint for the composite GitHub Action.

Invoked via `python3 -I "$ACTION_PATH/offleash_entry.py" ...` so neither
PYTHONPATH nor the untrusted checkout working directory is on sys.path.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Insert only the trusted action directory (never cwd) at the front of sys.path.
_ACTION_ROOT = str(Path(__file__).resolve().parent)
if _ACTION_ROOT not in sys.path:
    sys.path.insert(0, _ACTION_ROOT)

from offleash.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
