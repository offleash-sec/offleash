"""Findings and the scan context shared by every check."""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from .runner import Runner

# Severity, most serious first.
CAN_DESTROY = "can-destroy"      # ✗ verified destructive right (machine) or exposed secret (repo-only)
CAN_REACH = "can-reach"          # ! reachable, rights not verified
AGENT = "agent"                  # ! an agent setting that removes human checks or runs hooks
SAFE = "safe"                    # ✓ checked and read-only / protected
UNCHECKED = "unchecked"          # · could not check, with the reason
INFO = "info"                    # · worth knowing, not a risk by itself
SEVERITY_ORDER = (CAN_DESTROY, CAN_REACH, AGENT, SAFE, UNCHECKED, INFO)


@dataclass
class Finding:
    severity: str
    system: str          # postgres | aws | kubernetes | github | ssh | agent | mcp | token | terraform
    target: str          # what it points at, already masked
    message: str         # one plain sentence
    source: str = ""     # where we found it (a path, or "live check")
    environment: str = "unknown"  # production | non-production | unknown | local
    rule: str = ""       # stable id, e.g. "claude.allow-any-bash"
    line: int | None = None  # optional 1-based source line number

    def to_dict(self) -> dict:
        d = asdict(self)
        if d["line"] is None:
            d.pop("line", None)
        return d


@dataclass
class LiveTarget:
    """A read-only question we would ask a remote system, shown before asking.

    `placeholder` is what the report says when the question is not asked
    (offline, dry run, or no answer): the thing is reachable, rights unknown.
    """
    label: str
    run: Callable[[], list[Finding]]
    placeholder: Finding


@dataclass
class Context:
    repo: Path
    home: Path
    env: dict[str, str]
    runner: Runner
    findings: list[Finding] = field(default_factory=list)
    live: list[LiveTarget] = field(default_factory=list)
    repo_only: bool = False  # committed files only: no home folder, no shell, no network
    seen: set = field(default_factory=set)  # de-duplication keys, e.g. ("token", fingerprint)

    @classmethod
    def create(cls, repo: Path, runner: Runner, home: Path | None = None,
               env: dict[str, str] | None = None, repo_only: bool = False) -> "Context":
        if repo_only:  # nothing from this machine may leak into a repo report
            return cls(repo=repo.resolve(), home=Path("/nonexistent-offleash-home"), env={},
                       runner=runner, repo_only=True)
        return cls(repo=repo.resolve(), home=(home or Path.home()),
                   env=dict(os.environ if env is None else env), runner=runner)

    def add(self, *findings: Finding) -> None:
        self.findings.extend(findings)

    def display_path(self, path: Path) -> str:
        resolved = path.resolve()
        for base, prefix in ((self.repo, "./"), (self.home.resolve(), "~/")):
            if resolved == base:
                continue
            try:
                return prefix + str(resolved.relative_to(base))
            except ValueError:
                continue
        return str(path)
