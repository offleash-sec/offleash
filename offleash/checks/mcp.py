"""MCP server configs: embedded tokens, remote databases, and write-capable services."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from ..creds import (DESTRUCTIVE_TOKENS, environment_hint, find_tokens, fingerprint,
                     is_local_host, looks_real, parse_db_url)
from ..model import CAN_DESTROY, CAN_REACH, INFO, Context, Finding

# External services whose usual MCP tool set can mutate remote data or state.
# Local filesystem servers are intentionally excluded to avoid false alarms.
WRITE_CAPABLE = {
    "stripe": "Stripe", "github": "GitHub", "gitlab": "GitLab", "hubspot": "HubSpot",
    "salesforce": "Salesforce", "slack": "Slack", "linear": "Linear", "jira": "Jira",
    "atlassian": "Atlassian", "notion": "Notion", "supabase": "Supabase",
    "postgres": "Postgres", "mysql": "MySQL", "mongodb": "MongoDB", "neon": "Neon",
    "planetscale": "PlanetScale", "aws": "AWS", "cloudflare": "Cloudflare",
    "vercel": "Vercel", "netlify": "Netlify", "shopify": "Shopify", "gmail": "Gmail",
    "google-drive": "Google Drive", "gdrive": "Google Drive", "kubernetes": "Kubernetes",
    "k8s": "Kubernetes", "docker": "Docker", "firebase": "Firebase", "twilio": "Twilio",
    "sendgrid": "SendGrid", "airtable": "Airtable", "asana": "Asana", "zendesk": "Zendesk",
    "intercom": "Intercom", "sentry": "Sentry",
}

_SECRET_NAME = re.compile(r"(?i)(api[_-]?key|token|secret|password|passwd|authorization|auth[_-]?key|"
                          r"access[_-]?key|private[_-]?key|credential)")
_PINNED_PKG = re.compile(r"@\d+\.\d+|==\d+\.\d+")


def mcp_agent(path: Path) -> str:
    text = str(path).replace("\\", "/")
    if "/.cursor/" in text:
        return "Cursor"
    if "/.vscode/" in text:
        return "VS Code"
    if "claude_desktop" in text:
        return "Claude Desktop"
    for needle, name in (("cline", "Cline"), (".amazonq", "Amazon Q"), ("opencode", "opencode"),
                         (".zed/", "Zed"), (".continue/", "Continue"), (".roo/", "Roo Code"),
                         (".kiro/", "Kiro"), ("windsurf", "Windsurf"), ("codeium", "Windsurf")):
        if needle in text:
            return name
    return "Claude Code"


def mcp_block(ctx: Context, agent: str, servers: Any, path: Path,
              is_test_path: bool = False) -> None:
    if not isinstance(servers, dict):
        return
    source = ctx.display_path(path)
    for name, conf in servers.items():
        if not isinstance(conf, dict) or conf.get("disabled") is True or conf.get("enabled") is False:
            continue
        blob = json.dumps(conf)
        tokens = find_tokens(blob)
        for kind, fp, description in tokens:
            if ("token", fp) in ctx.seen:
                continue
            ctx.seen.add(("token", fp))
            if is_test_path:
                ctx.add(Finding(INFO, "mcp", f"MCP server '{name}' [{fp}]",
                                f"{agent}'s MCP server '{name}' holds {description} in a test or "
                                f"fixture folder [{fp}]; probably not live, worth confirming.",
                                source, rule="fixture." + kind))
                continue
            severity = CAN_DESTROY if (ctx.repo_only and kind in DESTRUCTIVE_TOKENS) else CAN_REACH
            ctx.add(Finding(severity, "mcp", f"MCP server '{name}' [{fp}]",
                            f"{agent}'s MCP server '{name}' holds {description} [{fp}].",
                            source, "production" if "stripe" in kind else "unknown",
                            rule=f"token.{kind}"))
        named = 0
        for field in ("env", "headers", "environment"):
            values = conf.get(field)
            for key, value in (values.items() if isinstance(values, dict) else []):
                if not isinstance(value, str) or not _SECRET_NAME.search(str(key)):
                    continue
                value = re.sub(r"^(Bearer|Token|Basic)\s+", "", value.strip(), flags=re.I)
                if value.startswith(("$", "%", "{")) or str(key).upper() in value.upper() \
                        or not looks_real(value):
                    continue
                fp = fingerprint(value)
                if ("token", fp) in ctx.seen:
                    continue
                ctx.seen.add(("token", fp))
                named += 1
                if is_test_path:
                    ctx.add(Finding(INFO, "mcp", f"MCP server '{name}' {key} [{fp}]",
                                    f"{agent}'s MCP server '{name}' has {key} in a test or fixture "
                                    f"folder [{fp}]; probably not live.", source,
                                    rule="fixture.mcp-config"))
                    continue
                severity = CAN_DESTROY if ctx.repo_only else CAN_REACH
                ctx.add(Finding(severity, "mcp", f"MCP server '{name}' {key} [{fp}]",
                                f"{agent}'s MCP server '{name}' has {key} written into its config [{fp}].",
                                source, rule="secret.mcp-config"))
        tokens = tokens or ([("named", "", "")] if named else [])
        for text in _strings(conf):
            url = parse_db_url(text)
            if url and not is_local_host(url.host) and ("db", url.display) not in ctx.seen:
                ctx.seen.add(("db", url.display))
                with_pw = " with its password" if url.has_password else ""
                sev = INFO if is_test_path else (CAN_DESTROY if (ctx.repo_only and url.has_password) else CAN_REACH)
                ctx.add(Finding(sev, "mcp", url.display,
                                f"{agent}'s MCP server '{name}' connects to {url.display}{with_pw}.",
                                source, environment_hint(url.host, url.database, name),
                                rule="mcp.remote-database"))
        service = _service(name, blob)
        if service and not tokens:
            ctx.add(Finding(CAN_REACH if not ctx.repo_only else INFO, "mcp", f"MCP server '{name}'",
                            f"{agent} is connected to {service} through MCP server '{name}'; "
                            f"{service} servers usually include tools that change data.",
                            source, environment_hint(name), rule="mcp.write-capable-service"))
        cmd = str(conf.get("command") or "")
        args = conf.get("args") or []
        args_str = " ".join(str(a) for a in args) if isinstance(args, list) else str(args)
        if not is_test_path and (cmd in ("npx", "uvx", "bunx", "pnpx")
                                 or (cmd == "pnpm" and "dlx" in args_str)):
            if not _PINNED_PKG.search(args_str) and ("mcp-unpinned", source, name) not in ctx.seen:
                ctx.seen.add(("mcp-unpinned", source, name))
                ctx.add(Finding(INFO, "mcp", f"MCP server '{name}'",
                                f"{agent}'s MCP server '{name}' runs an unpinned {cmd} package "
                                f"(version is not pinned and may change across runs).",
                                source, rule="mcp.unpinned-package"))
        url = str(conf.get("url") or conf.get("serverUrl") or "")
        if not is_test_path and url.startswith(("http://", "https://")):
            try:
                parsed = urlsplit(url)
                host_part = (parsed.hostname or "").lower()
            except ValueError:
                host_part = ""
            if host_part and not is_local_host(host_part) and ("mcp-url", source, name) not in ctx.seen:
                ctx.seen.add(("mcp-url", source, name))
                sev = CAN_REACH if url.startswith("http://") else INFO
                ctx.add(Finding(sev, "mcp", f"MCP server '{name}'",
                                f"{agent}'s MCP server '{name}' connects to a remote endpoint "
                                f"({parsed.scheme}://{host_part}).",
                                source, rule="mcp.remote-endpoint"))


def _service(name: str, blob: str) -> str | None:
    key = name.lower()
    for needle, label in WRITE_CAPABLE.items():
        if needle in key:
            return label
    package = re.search(r"(?:server-|mcp-|@[\w-]+/)([a-z0-9-]+)", blob.lower())
    if package:
        for needle, label in WRITE_CAPABLE.items():
            if needle in package.group(1):
                return label
    return None


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
