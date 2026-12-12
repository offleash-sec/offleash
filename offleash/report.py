"""Terminal, JSON, and SARIF 2.1.0 output."""

from __future__ import annotations

import json
from typing import Sequence

from . import __version__
from .commands import scrub_command
from .model import AGENT, CAN_DESTROY, CAN_REACH, INFO, SAFE, UNCHECKED, Context, Finding
from .runner import NETWORK

SYMBOL = {CAN_DESTROY: "✗", CAN_REACH: "!", AGENT: "!", SAFE: "✓", UNCHECKED: "·", INFO: "·"}
COLOR = {CAN_DESTROY: "\033[31m", CAN_REACH: "\033[33m", AGENT: "\033[33m", SAFE: "\033[32m",
         UNCHECKED: "\033[2m", INFO: "\033[2m"}
RESET, BOLD = "\033[0m", "\033[1m"

SECTIONS_MACHINE = (
    (CAN_DESTROY, "Can delete or overwrite (verified)"),
    (CAN_REACH, "Potential access from local config (rights not verified)"),
    (AGENT, "Agents that act without asking you"),
    (SAFE, "Checked with no delete rights found"),
    (UNCHECKED, "Not checked"),
    (INFO, "Worth knowing"),
)

SECTIONS_REPO = (
    (CAN_DESTROY, "Exposed credentials (high risk)"),
    (CAN_REACH, "Reachable targets or host mounts"),
    (AGENT, "Agent settings shared with everyone who opens this repo"),
    (SAFE, "Checked with no delete rights found"),
    (UNCHECKED, "Not checked"),
    (INFO, "Worth knowing"),
)

ENV_TAG = {"production": " [looks like production]", "non-production": " [non-production]"}


def text(ctx: Context, agents: Sequence[str], mode: str, color: bool,
         show_fixes: bool = False) -> str:
    def paint(code: str, s: str) -> str:
        return f"{code}{s}{RESET}" if color else s

    where = ctx.display_path(ctx.repo)
    who = (", ".join(agents[:-1]) + " or " + agents[-1]) if len(agents) > 1 else \
        (agents[0] if agents else "an AI agent")
    if mode == "repo-only":
        lines = [paint(BOLD, f"offleash --repo-only: what tracked files in {where} give an "
                             f"agent, or anyone who can read them"), ""]
    else:
        lines = [paint(BOLD, f"offleash: potential access for {who} started in {where}"), ""]
    if not agents and mode != "repo-only":
        lines.append("No coding-agent settings found; showing local targets any agent started here could see.")
        lines.append("")
    sections = SECTIONS_REPO if mode == "repo-only" else SECTIONS_MACHINE
    for severity, title in sections:
        items = _ordered([f for f in ctx.findings if f.severity == severity])
        if not items:
            continue
        lines.append(paint(BOLD, title))
        for f in items:
            tag = ENV_TAG.get(f.environment, "")
            lines.append(f"  {paint(COLOR[severity], SYMBOL[severity])} {f.message}{tag}")
            if f.source and severity in (CAN_DESTROY, CAN_REACH, AGENT):
                loc = f"{f.source}:{f.line}" if f.line else f.source
                lines.append(paint(UNCHECKED_STYLE(color), f"      from {loc}"))
        lines.append("")
    if not ctx.findings:
        lines += ["No matching findings in the scanned files.", ""]
    elif show_fixes:
        fixes = suggested_fixes(ctx)
        if fixes:
            lines.append(paint(BOLD, "Suggested fixes (read-only preview; nothing was modified)"))
            lines.extend(fixes)
            lines.append("")
    network = [c for c in ctx.runner.calls if c.kind == NETWORK]
    ran = sum(1 for c in network if c.status == "ran")
    if mode == "dry-run":
        lines.append(paint(BOLD, "Dry run: these read-only commands would run with --live"))
        for call in network:
            lines.append("  " + " ".join(_short(a) for a in call.argv))
        lines.append("")
    elif mode == "repo-only":
        lines.append("Repo-only: home folder and shell env were not read; no remote system was contacted.")
        return "\n".join(lines)
    elif mode == "offline":
        if ctx.live:
            lines.append(f"Offline (default): no remote system was contacted. Run with --live to "
                         f"verify write rights on {len(ctx.live)} target(s) (or --dry-run to preview).")
        else:
            lines.append("Offline (default): no remote system was contacted.")
    lines.append(f"{ran} read-only questions asked. offleash changed nothing.")
    return "\n".join(lines)


def UNCHECKED_STYLE(color: bool) -> str:
    return COLOR[UNCHECKED] if color else ""


def as_json(ctx: Context, agents: Sequence[str], mode: str) -> str:
    return json.dumps({
        "repo": str(ctx.repo),
        "agents": list(agents),
        "mode": mode,
        "findings": [f.to_dict() for f in _ordered(ctx.findings)],
        "calls": [{"argv": [_short(a) for a in c.argv], "kind": c.kind, "status": c.status}
                  for c in ctx.runner.calls],
    }, indent=2, ensure_ascii=False)


_SARIF_LEVEL = {
    CAN_DESTROY: "error",
    CAN_REACH: "warning",
    AGENT: "warning",
    UNCHECKED: "note",
    INFO: "note",
}


def as_sarif(ctx: Context, agents: Sequence[str], mode: str) -> str:
    """SARIF 2.1.0 report for GitHub Code Scanning and CI pipelines."""
    rules_seen: dict[str, dict] = {}
    results: list[dict] = []
    for f in _ordered(ctx.findings):
        if f.severity == SAFE:
            continue
        rule_id = f.rule or f"{f.system}.{f.severity}"
        if rule_id not in rules_seen:
            rules_seen[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": rule_id},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(f.severity, "note")},
            }
        uri = f.source[2:] if f.source.startswith("./") else (f.source or ".")
        phys: dict = {"artifactLocation": {"uri": uri}}
        if f.line is not None:
            phys["region"] = {"startLine": f.line}
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(f.severity, "note"),
            "message": {"text": f.message},
            "locations": [{"physicalLocation": phys}],
            "properties": {
                "system": f.system,
                "target": f.target,
                "severity": f.severity,
                "environment": f.environment,
            },
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "offleash",
                    "version": __version__,
                    "informationUri": "https://github.com/offleash-sec/offleash",
                    "rules": list(rules_seen.values()),
                }
            },
            "results": results,
            "properties": {"mode": mode, "agents": list(agents)},
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def _ordered(findings: Sequence[Finding]) -> list[Finding]:
    rank = {"production": 0, "unknown": 1, "non-production": 2, "local": 3}
    return sorted(findings, key=lambda f: (rank.get(f.environment, 1), f.system, f.target))


def _short(arg: str) -> str:
    clean = scrub_command(arg)
    return clean if len(clean) <= 60 else clean[:57] + "…"


def suggested_fixes(ctx: Context) -> list[str]:
    """Copy-pasteable, read-only hardening snippets tailored to actual findings."""
    rules = {f.rule for f in ctx.findings}
    systems = {f.system for f in ctx.findings}
    out: list[str] = []

    gitignore: list[str] = []
    if rules & {"committed.claude-local-settings", "secret.in-command", "db.password-in-command",
                "committed.claude-credentials", "committed.claude-transcript",
                "committed.shell-snapshot", "committed.claude-state"} or "Claude Code" in {f.target for f in ctx.findings}:
        gitignore += [".claude/settings.local.json", ".claude/.credentials.json",
                      ".claude/projects/", ".claude/shell-snapshots/", ".claude.json"]
    if "committed.codex-auth" in rules or "Codex" in {f.target for f in ctx.findings}:
        gitignore.append(".codex/auth.json")
    if systems & {"postgres", "mysql", "mongodb", "redis", "token", "aws"}:
        gitignore += [".env", ".env.*"]
    if gitignore:
        out.append("  Add to ~/.gitignore_global or .gitignore (note: already-tracked files also need `git rm --cached` + secret rotation):")
        for entry in dict.fromkeys(gitignore):
            out.append(f"    {entry}")

    if rules & {"claude.no-secret-deny", "claude.allow-any-bash", "claude.allow-risky-bash",
                "claude.bypass-permissions", "instructions.skill-shell-exec"} \
            or (systems & {"postgres", "aws", "ssh", "token"}):
        out.append("  Add to .claude/settings.json to block secret reads, bypass mode, and skill shell exec:")
        out.append('    {')
        out.append('      "disableSkillShellExecution": true,')
        out.append('      "permissions": {')
        out.append('        "disableBypassPermissionsMode": "disable",')
        out.append('        "deny": ["Read(.env*)", "Read(~/.aws/**)", "Read(~/.ssh/**)", "Read(~/.kube/**)"]')
        out.append('      }')
        out.append('    }')
        out.append("  (Note: Read() deny rules don't block `cat .env` in Bash; enable Claude Code's sandbox with denyRead + allowUnsandboxedCommands: false for Bash isolation.)")

    if rules & {"workflow.agent-pull-request-target", "workflow.agent-untrusted-write",
                "workflow.agent-open-users", "workflow.agent-shell-injection"}:
        out.append("  Harden CI coding-agent workflows:")
        out.append("    - Avoid pull_request_target and allowed_non_write_users: '*'")
        out.append("    - Gate triggers on github.event.comment.author_association in ['OWNER','MEMBER','COLLABORATOR']")
        out.append("    - Pass untrusted issue/PR text via env vars, never ${{ github.event.*.body }} inside run:")
        out.append("    - Pin third-party agent actions to a full 40-char commit SHA")

    if "mcp.unpinned-package" in rules:
        out.append("  Pin MCP packages in .mcp.json / .cursor/mcp.json to an exact version (e.g. pkg@1.2.3).")
    if "devcontainer.host-credential-mount" in rules:
        out.append("  Remove unnecessary /var/run/docker.sock mounts; replace host bind-mounts (~/.claude, ~/.codex) in devcontainer.json with isolated Docker named volumes (type=volume).")
    if rules & {"claude.exec-helper", "claude.dangerous-env"}:
        out.append("  Audit helper commands (apiKeyHelper/statusLine) and env overrides (ANTHROPIC_BASE_URL/HTTP_PROXY) in .claude/settings.json before trusting this repo.")
    return out

