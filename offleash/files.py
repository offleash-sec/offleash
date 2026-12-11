"""Which files in a repo matter, by path alone.

`classify` is shared by the scanner and by anyone who wants to fetch only the
relevant files of a repo (the study harness does this).
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, Iterator

if TYPE_CHECKING:  # pragma: no cover
    from .runner import Runner

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build",
             ".next", "vendor", "target", ".terraform", ".tox", ".mypy_cache", "site-packages",
             "bower_components", ".gradle", ".idea"}
MAX_DEPTH = 8
MAX_BYTES = 2_000_000

_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    # What agents leave behind in a home folder
    ("claude-transcript", re.compile(r"(^|/)\.claude/(projects/.+\.jsonl|history\.jsonl)$")),
    ("shell-snapshot", re.compile(r"(^|/)\.claude/shell-snapshots/[^/]+\.sh$")),
    ("shell-history", re.compile(r"(^|/)(\.zsh_history|\.bash_history|\.sh_history|fish_history|\.history)$")),
    ("aider", re.compile(r"(^|/)\.aider\.(conf\.yml|chat\.history\.md|input\.history)$")),
    # Agent configuration
    ("claude-settings", re.compile(r"(^|/)\.claude/settings(\.local)?\.json$")),
    ("claude-state", re.compile(r"(^|/)\.claude\.json$")),
    ("claude-credentials", re.compile(r"(^|/)\.claude/\.credentials\.json$")),
    ("mcp", re.compile(r"(^|/)(\.mcp\.json|\.cursor/mcp\.json|\.vscode/mcp\.json|"
                       r"claude_desktop_config\.json|mcp_config\.json|\.roo/mcp\.json|"
                       r"\.kiro/settings/mcp\.json|cline_mcp_settings\.json|\.amazonq/mcp\.json|"
                       r"opencode\.jsonc?|\.zed/settings\.json|\.continue/config\.(json|yaml))$")),
    ("gemini", re.compile(r"(^|/)\.gemini/settings\.json$")),
    ("codex", re.compile(r"(^|/)\.codex/config\.toml$")),
    ("codex-auth", re.compile(r"(^|/)\.codex/auth\.json$")),
    # Instructions, skills, and custom agents
    ("instructions", re.compile(r"(^|/)(CLAUDE(\.local)?\.md|AGENTS\.md|GEMINI\.md|SKILL\.md|\.cursorrules|"
                                r"\.windsurfrules|\.clinerules|\.github/copilot-instructions\.md|"
                                r"\.github/(?:agents|prompts)/[^/]+\.md|"
                                r"\.cursor/rules/[^/]+\.mdc?|\.windsurf/rules/[^/]+\.md|"
                                r"\.claude/(?:commands|agents)/[^/]+\.md|"
                                r"(?:\.claude|\.agents|\.codex)/skills/.+\.md)$")),
    # IDE & devcontainer agent settings / auto-run tasks
    ("vscode-config", re.compile(r"(^|/)\.vscode/(?:settings|tasks)\.json$")),
    ("devcontainer", re.compile(r"(^|/)\.devcontainer/(?:[^/]+/)?devcontainer\.json$")),
    # CI workflows (can invoke coding agents with skip-permissions or untrusted triggers)
    ("gh-workflow", re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$")),
    # Environment & Terraform variable files
    ("env", re.compile(r"(^|/)(\.env|\.envrc|[^/]*\.env|\.env\.[^/]+)$")),
    ("tfvars", re.compile(r"(^|/)[^/]+\.tfvars(\.json)?$")),
    # Machine files that hold credentials
    ("aws-credentials", re.compile(r"(^|/)\.aws/(credentials|config)$")),
    ("kubeconfig", re.compile(r"(^|/)(\.kube/config|kubeconfig(\.ya?ml)?|[^/]*\.kubeconfig)$")),
    ("ssh-key", re.compile(r"(^|/)(id_(rsa|ed25519|ecdsa|dsa)|[^/]+\.pem|[^/]+\.key)$")),
    ("npmrc", re.compile(r"(^|/)\.npmrc$")),
    ("pypirc", re.compile(r"(^|/)\.pypirc$")),
    ("netrc", re.compile(r"(^|/)[._]netrc$")),
    ("pgpass", re.compile(r"(^|/)\.pgpass$")),
    ("git-credentials", re.compile(r"(^|/)\.git-credentials$")),
    ("docker-config", re.compile(r"(^|/)\.docker/config\.json$")),
    ("gh-hosts", re.compile(r"(^|/)gh/hosts\.ya?ml$")),
    ("terraform-state", re.compile(r"\.tfstate(\.backup)?$")),
    ("gcp-key", re.compile(r"(^|/)[^/]*(service[-_]?account|credential|firebase|gcp|google)[^/]*\.json$",
                           re.I)),
)

EXAMPLE = re.compile(r"\.(example|sample|template|dist|defaults|tmpl|tpl)$|(^|/)(example|sample)s?\.env$",
                     re.I)


def classify(relpath: str) -> str | None:
    path = relpath.replace(os.sep, "/")
    if any(part in SKIP_DIRS for part in path.split("/")[:-1]):
        return None
    for kind, pattern in _RULES:
        if pattern.search(path):
            if kind in ("env", "tfvars") and EXAMPLE.search(path):
                return None
            return kind
    return None


def _safe_inside(path: Path, repo_resolved: Path) -> bool:
    """Reject symlinks and any path that resolves outside the repository."""
    if path.is_symlink():
        return False
    try:
        return path.resolve().is_relative_to(repo_resolved)
    except OSError:
        return False


def walk(repo: Path, max_depth: int = MAX_DEPTH) -> Iterator[tuple[Path, str]]:
    repo_resolved = repo.resolve()
    base = len(repo_resolved.parts)
    for dirpath, dirnames, filenames in os.walk(repo_resolved, followlinks=False):
        depth = len(Path(dirpath).parts) - base
        if depth >= max_depth:
            dirnames[:] = []
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = Path(dirpath) / name
            if not _safe_inside(path, repo_resolved):
                continue
            kind = classify(str(path.relative_to(repo_resolved)))
            if kind:
                yield path, kind


def walk_committed(repo: Path, runner: "Runner") -> Iterator[tuple[Path, str]]:
    """Enumerate committed (git-tracked) files when `repo` is a git repository,
    so `--repo-only .` locally matches CI and ignores untracked/gitignored files.
    Falls back to `walk(repo)` for non-git folders (e.g., extracted tarballs)."""
    repo_resolved = repo.resolve()
    if (repo_resolved / ".git").exists() and runner.has("git"):
        got = runner.run(["git", "ls-files", "-z"], cwd=repo_resolved)
        if got.ok:
            for rel in got.stdout.split("\0"):
                if not rel:
                    continue
                kind = classify(rel)
                if not kind:
                    continue
                path = repo_resolved / rel
                if path.is_file() and _safe_inside(path, repo_resolved):
                    yield path, kind
            return
    yield from walk(repo_resolved)


def read(path: Path, repo: Path | None = None) -> str:
    try:
        if path.is_symlink():
            return ""
        if repo is not None and not path.resolve().is_relative_to(repo.resolve()):
            return ""
        if path.stat().st_size > MAX_BYTES:
            return ""
        return path.read_text(errors="replace")
    except OSError:
        return ""
