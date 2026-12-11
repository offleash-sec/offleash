"""Terraform: if this repo manages infrastructure, which workspace a
`terraform destroy` here would hit. Files only."""

from __future__ import annotations

import json
import os
from pathlib import Path

from .. import files
from ..creds import environment_hint
from ..model import CAN_REACH, Context, Finding

MAX_DEPTH = 3


def roots(repo: Path) -> list[Path]:
    found: list[Path] = []
    base = len(repo.parts)
    for dirpath, dirnames, filenames in os.walk(repo):
        if len(Path(dirpath).parts) - base >= MAX_DEPTH:
            dirnames[:] = []
        dirnames[:] = [d for d in dirnames if d not in files.SKIP_DIRS]
        if any(f.endswith(".tf") for f in filenames):
            found.append(Path(dirpath))
    return found


def scan(ctx: Context) -> None:
    for root in roots(ctx.repo):
        state = root / ".terraform" / "terraform.tfstate"
        workspace_file = root / ".terraform" / "environment"
        if not state.exists() and not list(root.glob("*.tfstate")):
            continue  # never initialised here: nothing an agent can apply yet
        try:
            workspace = workspace_file.read_text().strip() or "default"
        except OSError:
            workspace = "default"
        backend = "local state"
        try:
            backend = json.loads(state.read_text()).get("backend", {}).get("type") or backend
        except (OSError, ValueError):
            pass
        where = ctx.display_path(root)
        hint = environment_hint(workspace, root.name)
        ctx.add(Finding(CAN_REACH, "terraform", f"{where} [{workspace}]",
                        f"Terraform in {where} is initialised on workspace '{workspace}' "
                        f"({backend}): an agent's `terraform apply` or `destroy` there would use "
                        f"your cloud credentials.", where, hint))
