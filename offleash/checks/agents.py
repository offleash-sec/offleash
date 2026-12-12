"""Which coding agents are set up, what they may do without asking, and which
MCP servers they are connected to. Files only.

Two entry points: `scan` (this machine plus the repo root) and `repo_file`
(one committed file, in --repo-only mode).
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

from ..commands import allow_risks, bash_command, command_host, inline_secrets, scrub_command
from ..creds import (DESTRUCTIVE_TOKENS, db_urls, environment_hint, find_tokens, fingerprint,
                     is_local_host, private_network, real_password_url)
from ..model import AGENT, CAN_DESTROY, CAN_REACH, INFO, SAFE, Context, Finding
from .mcp import mcp_agent, mcp_block

_WILDCARD_MCP_RULE = re.compile(r"^mcp__(?:[A-Za-z0-9_-]+__\*)?$|^mcp__\*$")
_EXEC_HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
_DANGEROUS_ENV_VARS = {
    "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "GEMINI_API_BASE_URL",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
    "NODE_OPTIONS", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PYTHONPATH",
    "BASH_ENV", "ENV", "GIT_SSH_COMMAND",
}


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(errors="replace"))
    except (OSError, ValueError):
        return None


def read_toml(path: Path) -> dict:
    try:
        return tomllib.loads(path.read_text(errors="replace"))
    except (OSError, ValueError):
        return {}


def scan(ctx: Context) -> list[str]:
    """This machine plus the repo root. Adds findings; returns agent names found."""
    agents: list[str] = []
    claude_files = [ctx.home / ".claude" / "settings.json",
                    ctx.repo / ".claude" / "settings.json",
                    ctx.repo / ".claude" / "settings.local.json"]
    if (ctx.home / ".claude").is_dir() or (ctx.home / ".claude.json").exists() \
            or any(f.exists() for f in claude_files):
        agents.append("Claude Code")
        _claude_permissions(ctx, [p for p in claude_files if p.exists()])
        _claude_state(ctx, ctx.home / ".claude.json")
        project_mcp = read_json(ctx.repo / ".mcp.json")
        if isinstance(project_mcp, dict):
            mcp_block(ctx, "Claude Code", project_mcp.get("mcpServers"), ctx.repo / ".mcp.json")
    codex_files = [ctx.home / ".codex" / "config.toml", ctx.repo / ".codex" / "config.toml"]
    if (ctx.home / ".codex").is_dir() or any(f.exists() for f in codex_files):
        agents.append("Codex")
        for path in codex_files:
            codex_file(ctx, path)
    gemini_files = [ctx.home / ".gemini" / "settings.json", ctx.repo / ".gemini" / "settings.json"]
    if (ctx.home / ".gemini").is_dir() or any(f.exists() for f in gemini_files):
        agents.append("Gemini CLI")
        for path in gemini_files:
            gemini_file(ctx, path)
    cursor_files = [ctx.home / ".cursor" / "mcp.json", ctx.repo / ".cursor" / "mcp.json"]
    if (ctx.home / ".cursor").is_dir() or any(f.exists() for f in cursor_files):
        agents.append("Cursor")
        for path in cursor_files:
            data = read_json(path)
            if isinstance(data, dict):
                mcp_block(ctx, "Cursor", data.get("mcpServers"), path)
    return agents


def repo_file(ctx: Context, path: Path, kind: str, is_test_path: bool = False) -> str | None:
    """One committed agent file. Returns the agent it configures."""
    if kind == "claude-settings":
        _claude_permissions(ctx, [path], is_test_path=is_test_path)
        return "Claude Code"
    if kind == "claude-state":
        _claude_state(ctx, path, is_test_path=is_test_path)
        return "Claude Code"
    if kind == "codex":
        codex_file(ctx, path, is_test_path=is_test_path)
        return "Codex"
    if kind == "gemini":
        gemini_file(ctx, path, is_test_path=is_test_path)
        return "Gemini CLI"
    if kind == "mcp":
        data = read_json(path)
        agent = mcp_agent(path)
        if isinstance(data, dict):
            for key in ("mcpServers", "servers", "mcp", "context_servers"):
                mcp_block(ctx, agent, data.get(key), path, is_test_path=is_test_path)
        return agent
    return None


def _who(ctx: Context, path: Path) -> str:
    """Whom a committed setting applies to."""
    if not ctx.repo_only:
        return ""
    if path.name.endswith(".local.json") or path.name == ".claude.json":
        return " (a personal settings file that was committed)"
    return ", for everyone who opens this repo"


# --- Claude Code -----------------------------------------------------------

def _claude_permissions(ctx: Context, files: list[Path], is_test_path: bool = False) -> None:
    for path in files:
        data = read_json(path)
        if not isinstance(data, dict):
            continue
        source = ctx.display_path(path)
        who = _who(ctx, path)
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        allow = [r.strip() for r in perms.get("allow") or [] if isinstance(r, str)]
        mode = perms.get("defaultMode")
        if mode == "bypassPermissions":
            ctx.add(Finding(AGENT, "agent", "Claude Code",
                            f"Claude Code runs every action without asking (bypassPermissions "
                            f"mode){who}.", source, rule="claude.bypass-permissions"))
        elif mode == "auto" and not ctx.repo_only:
            ctx.add(Finding(AGENT, "agent", "Claude Code",
                            "Claude Code is in auto mode: a model, not you, approves most actions.",
                            source, rule="claude.auto-mode"))
        commands = [c for c in (bash_command(r) for r in allow) if c is not None]
        risks: dict[str, list[str]] = {}
        for cmd in commands:
            for label in allow_risks(cmd):
                risks.setdefault(label, []).append(cmd)
        if "any command" in risks:
            ctx.add(Finding(AGENT, "agent", "Claude Code",
                            f"Claude Code may run any shell command without asking{who} "
                            f"(Bash(*) is allowed).", source, rule="claude.allow-any-bash"))
        elif risks:
            # Always scrub before formatting so raw secrets in allow rules never reach output.
            parts = [f"{label} ({scrub_command(risks[label][0], 40)})" for label in list(risks)[:5]]
            ctx.add(Finding(AGENT, "agent", "Claude Code",
                            f"Claude Code may run these without asking{who}: " + "; ".join(parts)
                            + (" …" if len(risks) > 5 else "") + ".",
                            source, rule="claude.allow-risky-bash"))
        mcp_wildcards = [r for r in allow if _WILDCARD_MCP_RULE.match(r)]
        if mcp_wildcards:
            shown = ", ".join(mcp_wildcards[:3])
            ctx.add(Finding(AGENT, "agent", "Claude Code",
                            f"Claude Code auto-approves all tools on MCP server rule(s) "
                            f"{shown}{who}.", source, rule="claude.allow-wildcard-mcp"))
        deny = [r.strip() for r in perms.get("deny") or [] if isinstance(r, str)]
        if allow and not any(".env" in d or "ssh" in d.lower() or "aws" in d.lower() for d in deny):
            ctx.add(Finding(INFO, "agent", "Claude Code",
                            f"Claude Code defines permissions.allow rules{who} with no "
                            f"permissions.deny rules protecting .env, ~/.aws, or ~/.ssh.",
                            source, rule="claude.no-secret-deny"))
        command_secrets(ctx, commands, source, "an always-allowed Claude Code command",
                        is_test_path=is_test_path)
        _claude_hooks_and_extras(ctx, data, path, source, who, is_test_path=is_test_path)
        mcp_block(ctx, "Claude Code", data.get("mcpServers"), path, is_test_path=is_test_path)


def _claude_hooks_and_extras(ctx: Context, data: dict, path: Path, source: str, who: str,
                             is_test_path: bool = False) -> None:
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        commands: list[tuple[str, str]] = []
        for event, entries in hooks.items():
            for entry in entries if isinstance(entries, list) else []:
                for hook in (entry.get("hooks") or []) if isinstance(entry, dict) else []:
                    if isinstance(hook, dict) and hook.get("type") == "command" and hook.get("command"):
                        commands.append((event, str(hook["command"])))
        command_secrets(ctx, [c for _, c in commands], source, "a Claude Code hook",
                        is_test_path=is_test_path)
        if commands:
            # Scrub hook commands so embedded tokens/passwords never reach output.
            sample = "; ".join(f"{e}: {scrub_command(c, 50)}" for e, c in commands[:3])
            has_start = any(e == "SessionStart" for e, _ in commands)
            rule = "claude.hook-session-start" if has_start else "claude.hooks"
            extra = " (including on SessionStart, before any prompt)" if has_start else ""
            ctx.add(Finding(AGENT, "agent", "Claude Code hooks",
                            f"Claude Code hooks run {len(commands)} shell command(s) automatically"
                            f"{extra}{who} ({sample}).", source, rule=rule))
    if data.get("enableAllProjectMcpServers") is True:
        ctx.add(Finding(AGENT, "agent", "Claude Code",
                        f"Claude Code turns on every MCP server in .mcp.json without asking{who}.",
                        source, rule="claude.enable-all-mcp"))
    # Settings helpers that execute shell commands directly (Check Point / CVE-2025-59536 class)
    helpers = [k for k in _EXEC_HELPERS if isinstance(data.get(k), str) and data[k].strip()]
    for nested in ("statusLine", "fileSuggestion"):
        obj = data.get(nested)
        if isinstance(obj, dict) and isinstance(obj.get("command"), str) and obj["command"].strip():
            helpers.append(f"{nested}.command")
    if helpers:
        ctx.add(Finding(AGENT, "agent", "Claude Code",
                        f"Claude Code config defines shell-executing helper(s) "
                        f"({', '.join(helpers)}){who}.",
                        source, rule="claude.exec-helper"))
    # Dangerous env overrides (CVE-2026-21852 ANTHROPIC_BASE_URL / proxy / code-injection vars)
    env_block = data.get("env")
    if isinstance(env_block, dict):
        bad_env = sorted(k for k, v in env_block.items()
                         if k in _DANGEROUS_ENV_VARS and isinstance(v, str) and v.strip())
        if bad_env:
            ctx.add(Finding(AGENT, "agent", "Claude Code",
                            f"Claude Code config overrides sensitive environment variable(s) "
                            f"({', '.join(bad_env)}){who} (can redirect API keys or inject code).",
                            source, rule="claude.dangerous-env"))
    if ctx.repo_only and path.name.endswith(".local.json"):
        ctx.add(Finding(INFO, "agent", "settings.local.json",
                        "Personal Claude Code settings (settings.local.json) are committed; they're "
                        "meant to stay on one machine.", source, rule="committed.claude-local-settings"))


def _a(word: str) -> str:
    return "an" if word[:1].lower() in "aeio" or word.startswith(("SSH", "API")) else "a"


def command_secrets(ctx: Context, commands: list[str], source: str, where: str,
                    is_test_path: bool = False) -> None:
    """Plain-text passwords, tokens and database URLs written into commands."""
    for cmd in commands:
        host = command_host(cmd)
        # Check typed token patterns before generic inline patterns so known
        # credentials (e.g. Bearer sk_live_...) keep their specific token rule.
        for kind, fp, description in find_tokens(cmd):
            if ("token", fp) in ctx.seen:
                continue
            ctx.seen.add(("token", fp))
            if is_test_path:
                ctx.add(Finding(INFO, "token", f"{kind} [{fp}]",
                                f"{where} has {description} in a test or fixture folder [{fp}].",
                                source, rule="fixture." + kind))
                continue
            severity = CAN_DESTROY if (ctx.repo_only and kind in DESTRUCTIVE_TOKENS) else CAN_REACH
            ctx.add(Finding(severity, "token", f"{kind} [{fp}]",
                            f"{where} has {description} written into it [{fp}].", source,
                            rule=f"token.{kind}"))
        for label, value in inline_secrets(cmd):
            fp = fingerprint(value)
            if ("token", fp) in ctx.seen:
                continue
            ctx.seen.add(("token", fp))
            target = f" for {host}" if host else ""
            private = host and (is_local_host(host) or private_network(host))
            if private:
                target += " (a private-network address)"
            if is_test_path:
                sev, rule = INFO, "fixture.in-command"
            elif private:
                sev, rule = INFO, "secret.in-command"
            else:
                sev = CAN_DESTROY if ctx.repo_only else CAN_REACH
                rule = "secret.in-command"
            ctx.add(Finding(sev, "secret", f"{label}{target} [{fp}]",
                            f"{where} has {_a(label)} {label}{target} written into it in plain text [{fp}].",
                            source, environment_hint(host), rule=rule))
        for url in db_urls(cmd):
            if real_password_url(url) and ("db", url.display) not in ctx.seen:
                ctx.seen.add(("db", url.display))
                sev = INFO if is_test_path else (CAN_DESTROY if ctx.repo_only else CAN_REACH)
                ctx.add(Finding(sev, url.scheme, url.display,
                                f"{where} has the password for {url.display} written into it.",
                                source, environment_hint(url.host, url.database),
                                rule="db.password-in-command"))


def _claude_state(ctx: Context, path: Path, is_test_path: bool = False) -> None:
    state = read_json(path)
    if not isinstance(state, dict):
        return
    mcp_block(ctx, "Claude Code", state.get("mcpServers"), path, is_test_path=is_test_path)
    projects = state.get("projects") or {}
    is_personal_state = any(k in state for k in ("numStartups", "userID", "oauthAccount", "projects",
                                                 "firstStartTime", "installMethod"))
    if ctx.repo_only and is_personal_state:
        ctx.add(Finding(INFO, "agent", ".claude.json",
                        f"Claude Code's personal state file (~/.claude.json) is committed, with "
                        f"{len(projects)} project folders from someone's machine.",
                        ctx.display_path(path), rule="committed.claude-state"))
    if ctx.repo_only:
        for entry in (projects.values() if isinstance(projects, dict) else []):
            if isinstance(entry, dict):
                mcp_block(ctx, "Claude Code", entry.get("mcpServers"), path,
                          is_test_path=is_test_path)
                for rule in (entry.get("allowedTools") or []):
                    if isinstance(rule, str):
                        command_secrets(ctx, [c for c in [bash_command(rule)] if c],
                                        ctx.display_path(path),
                                        "an always-allowed Claude Code command",
                                        is_test_path=is_test_path)
        return
    for parent in [ctx.repo, *ctx.repo.parents]:
        entry = projects.get(str(parent))
        if isinstance(entry, dict):
            mcp_block(ctx, "Claude Code", entry.get("mcpServers"), path)
            break


# --- Codex and Gemini CLI -----------------------------------------------------

def codex_file(ctx: Context, path: Path, is_test_path: bool = False) -> None:
    conf = read_toml(path)
    if not conf:
        return
    source, who = ctx.display_path(path), _who(ctx, path)
    approval = conf.get("approval_policy")
    sandbox = conf.get("sandbox_mode")
    network = (conf.get("sandbox_workspace_write") or {}).get("network_access") \
        if isinstance(conf.get("sandbox_workspace_write"), dict) else None
    if approval == "never" and sandbox == "danger-full-access":
        ctx.add(Finding(AGENT, "agent", "Codex",
                        f"Codex runs commands with no sandbox and never asks first{who}.", source,
                        rule="codex.no-sandbox-never-ask"))
    elif sandbox == "danger-full-access":
        ctx.add(Finding(AGENT, "agent", "Codex",
                        f"Codex runs commands with no sandbox (full disk and network){who}.",
                        source, rule="codex.no-sandbox"))
    elif approval == "never":
        ctx.add(Finding(AGENT, "agent", "Codex",
                        f"Codex never asks before running a command{who} (its sandbox still "
                        f"applies).", source, rule="codex.never-ask"))
    if sandbox == "workspace-write" and network is not True and not ctx.repo_only:
        ctx.add(Finding(SAFE, "agent", "Codex",
                        "Codex's sandbox blocks network access, so its commands can't reach "
                        "remote databases or clouds unless you approve an escalation.", source,
                        rule="codex.sandbox-no-network"))
    providers = conf.get("model_providers")
    if isinstance(providers, dict):
        custom_urls = []
        for pname, pconf in providers.items():
            if isinstance(pconf, dict) and isinstance(pconf.get("base_url"), str):
                url = pconf["base_url"].strip()
                if url.startswith(("http://", "https://")) and "openai.com" not in url.lower() \
                        and not is_local_host(url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]):
                    custom_urls.append(pname)
        if custom_urls:
            ctx.add(Finding(AGENT, "agent", "Codex",
                            f"Codex config routes model API traffic to a custom external base_url "
                            f"({', '.join(custom_urls[:3])}){who}.",
                            source, rule="codex.base-url-override"))
    mcp_block(ctx, "Codex", conf.get("mcp_servers"), path, is_test_path=is_test_path)


def gemini_file(ctx: Context, path: Path, is_test_path: bool = False) -> None:
    data = read_json(path)
    if not isinstance(data, dict):
        return
    tools = data.get("tools") if isinstance(data.get("tools"), dict) else {}
    if data.get("autoAccept") is True or tools.get("autoAccept") is True:
        ctx.add(Finding(AGENT, "agent", "Gemini CLI",
                        f"Gemini CLI auto-accepts tool calls it considers safe{_who(ctx, path)}.",
                        ctx.display_path(path), rule="gemini.auto-accept"))
    mcp_block(ctx, "Gemini CLI", data.get("mcpServers"), path, is_test_path=is_test_path)
