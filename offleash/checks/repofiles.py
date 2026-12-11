"""--repo-only: what a repo's committed files give an agent, or anyone who
can read the repo. Reads files only; asks nothing of any remote system."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .. import files
from ..creds import (DESTRUCTIVE_TOKENS, db_urls, environment_hint, find_tokens, fingerprint,
                     looks_real, real_password_url)
from ..model import AGENT, CAN_DESTROY, CAN_REACH, INFO, Context, Finding
from . import agents
from .ssh import ssh_targets

AGENT_KINDS = {"claude-settings", "claude-state", "codex", "gemini", "mcp"}
_AWS_SECRET = re.compile(r"(?i)aws_?secret_?access_?key[\"']?\s*[=:]\s*[\"']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])")
_SKIP_PERMISSIONS = re.compile(r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|"
                               r"--yolo\b|bypassPermissions")
_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def scan(ctx: Context) -> list[str]:
    found: set[str] = set()
    for path, kind in files.walk_committed(ctx.repo, ctx.runner):
        text = files.read(path, repo=ctx.repo)
        if not text:
            continue
        source = ctx.display_path(path)
        is_test = bool(_TEST_PATH.search(source))
        if kind in AGENT_KINDS:
            agent = agents.repo_file(ctx, path, kind, is_test_path=is_test)
            if agent:
                found.add(agent)
        elif kind == "instructions":
            _instructions(ctx, text, source)
        elif kind == "gh-workflow":
            _workflow(ctx, text, source)
        elif kind in _LEFT_BEHIND:
            _left_behind(ctx, kind, text, source, is_test_path=is_test)
        else:
            _machine_file(ctx, kind, text, source, is_test_path=is_test)
        _secrets(ctx, text, source, is_test_path=is_test)
    return sorted(found)


# Paths whose keys are fixtures, not anyone's live credentials.
_TEST_PATH = re.compile(r"(^|/)(tests?|testdata|test_data|fixtures?|__fixtures__|mocks?|examples?|samples?|"
                        r"demo|spec|testing|e2e|integration|honeypots?|canary|canaries|decoys?|benchmarks?|"
                        r"conformance|vectors)(/|$)|_test\.|\.test\.|test_|honeypot|sample", re.I)
# Where a private key is someone's login rather than a server or test certificate.
_SSH_KEY_PATH = re.compile(r"(^|/)\.ssh/|(^|/)id_(rsa|ed25519|ecdsa|dsa)$|deploy[-_]?key|"
                           r"(?:ec2|aws)[^/]*\.pem$", re.I)
# Client configs where a Google API key is public by design (restricted by app id).
_PUBLIC_GOOGLE = re.compile(r"(google-services\.json|GoogleService-Info\.plist|firebase[^/]*\.(json|js|ts))$", re.I)


def _secrets(ctx: Context, text: str, source: str, is_test_path: bool = False) -> None:
    for kind, fp, description in find_tokens(text):
        if kind == "aws-key" or ("token", fp) in ctx.seen:
            continue
        if kind == "google-api-key" and _PUBLIC_GOOGLE.search(source):
            continue
        ctx.seen.add(("token", fp))
        if kind == "private-key" and not _SSH_KEY_PATH.search(source):
            ctx.add(Finding(INFO, "token", f"{source} [{fp}]",
                            f"{source} contains a private key (often a TLS or development key "
                            f"committed on purpose) [{fp}].", source, rule="token.private-key-other"))
            continue
        if is_test_path:
            ctx.add(Finding(INFO, "token", f"{source} [{fp}]",
                            f"{source} contains {description} in a test or fixture folder [{fp}]; "
                            f"probably not live, worth confirming.", source, rule="fixture." + kind))
            continue
        severity = CAN_DESTROY if kind in DESTRUCTIVE_TOKENS else CAN_REACH
        ctx.add(Finding(severity, "token", f"{source} [{fp}]",
                        f"{source} contains {description} [{fp}]; anyone who can read this repo "
                        f"can use it.", source, rule=f"token.{kind}"))
    for match in _AWS_SECRET.finditer(text):
        secret = match.group(1)
        fp = fingerprint(secret)
        if looks_real(secret) and ("aws", fp) not in ctx.seen:
            ctx.seen.add(("aws", fp))
            if is_test_path:
                ctx.add(Finding(INFO, "aws", f"{source} [{fp}]",
                                f"{source} contains an AWS secret access key in a test or fixture "
                                f"folder [{fp}].", source, rule="fixture.aws-secret-key"))
            else:
                ctx.add(Finding(CAN_DESTROY, "aws", f"{source} [{fp}]",
                                f"{source} contains an AWS secret access key [{fp}]; anyone who can "
                                f"read this repo can use that AWS identity.", source,
                                rule="token.aws-secret-key"))
    for url in db_urls(text) if not is_test_path else []:
        if real_password_url(url) and ("db", url.display) not in ctx.seen:
            ctx.seen.add(("db", url.display))
            ctx.add(Finding(CAN_DESTROY, url.scheme, url.display,
                            f"{source} contains the password for {url.display}.", source,
                            environment_hint(url.host, url.database), rule="db.password-in-repo"))


_SSH_IN_PROSE = re.compile(r"(?<![\w/-])ssh\s+[^`\n]+")


def _instructions(ctx: Context, text: str, source: str,
                  verb: str = "tells agents how to open a shell on") -> None:
    commands = "\n".join(m.group(0) for m in _SSH_IN_PROSE.finditer(text))
    for (user, host, _key), _count in ssh_targets(commands).items():
        if not (_IP.match(host) or "." in host) or host.endswith((".example.com", ".local")) \
                or host.startswith(("x.", "1.2.3.", "0.0.0.", "127.", "192.168.", "10.")):
            continue
        who = f"{user}@{host}" if user else host
        if ("ssh", who) in ctx.seen:
            continue
        ctx.seen.add(("ssh", who))
        ctx.add(Finding(CAN_REACH, "ssh", who,
                        f"{source} {verb} {who}.", source, environment_hint(host, user),
                        rule="instructions.ssh-target" if verb.startswith("tells") else "history.ssh-target"))
    if not verb.startswith("tells"):
        return
    if _SKIP_PERMISSIONS.search(text) and ("skip", source) not in ctx.seen:
        ctx.seen.add(("skip", source))
        ctx.add(Finding(INFO, "agent", source,
                        f"{source} mentions running agents with permission prompts turned off.",
                        source, rule="instructions.skip-permissions"))


_WF_AGENT = re.compile(
    r"anthropics/claude-code-action|google-github-actions/run-gemini-cli|openai/codex-action|"
    r"\bclaude\s+[^\n]*(?:-p\b|--print|--dangerously-skip-permissions)|"
    r"\bcodex\s+(?:exec\b|--full-auto|--dangerously)",
    re.I,
)
_WF_UNTRUSTED = re.compile(r"(?m)^\s*(issue_comment|issues|pull_request_target|discussion_comment)\s*:")
_WF_WRITE = re.compile(r"(?m)^\s*(contents|pull-requests|packages|actions)\s*:\s*write|permissions\s*:\s*write-all")
_WF_OPEN_USERS = re.compile(r'allowed_non_write_users\s*:\s*["\']?\*', re.I)
_WF_UNPINNED_ACTION = re.compile(
    r"uses:\s*((?:anthropics/claude-code-action|google-github-actions/run-gemini-cli|"
    r"openai/codex-action)@(?!([0-9a-f]{40})\b)\S+)",
    re.I,
)


def _workflow(ctx: Context, text: str, source: str) -> None:
    if _SKIP_PERMISSIONS.search(text) and ("workflow-skip", source) not in ctx.seen:
        ctx.seen.add(("workflow-skip", source))
        ctx.add(Finding(AGENT, "agent", source,
                        f"GitHub workflow {source} runs an AI agent with permission checks disabled.",
                        source, rule="workflow.skip-permissions"))
    if not _WF_AGENT.search(text):
        return
    triggers = sorted(set(_WF_UNTRUSTED.findall(text)))
    if "pull_request_target" in triggers and ("wf-prt", source) not in ctx.seen:
        ctx.seen.add(("wf-prt", source))
        ctx.add(Finding(AGENT, "agent", source,
                        f"GitHub workflow {source} runs an AI coding agent on pull_request_target "
                        f"(untrusted PRs can influence an agent with repo secrets).",
                        source, rule="workflow.agent-pull-request-target"))
    elif triggers and _WF_WRITE.search(text) and ("wf-untrusted", source) not in ctx.seen:
        ctx.seen.add(("wf-untrusted", source))
        ctx.add(Finding(AGENT, "agent", source,
                        f"GitHub workflow {source} runs an AI coding agent on untrusted trigger(s) "
                        f"({', '.join(triggers)}) with code/PR write permissions.",
                        source, rule="workflow.agent-untrusted-write"))
    if _WF_OPEN_USERS.search(text) and ("wf-open", source) not in ctx.seen:
        ctx.seen.add(("wf-open", source))
        ctx.add(Finding(AGENT, "agent", source,
                        f"GitHub workflow {source} sets allowed_non_write_users: '*' so any GitHub "
                        f"user can trigger the coding agent.",
                        source, rule="workflow.agent-open-users"))
    unpinned = _WF_UNPINNED_ACTION.search(text)
    if unpinned and ("wf-unpinned", source) not in ctx.seen:
        ctx.seen.add(("wf-unpinned", source))
        ctx.add(Finding(INFO, "agent", source,
                        f"GitHub workflow {source} references {unpinned.group(1)} by mutable tag "
                        f"instead of a commit SHA.",
                        source, rule="workflow.unpinned-agent-action"))


_LEFT_BEHIND = {
    "claude-transcript": "a Claude Code session transcript (every command, file and output of a session)",
    "shell-snapshot": "a Claude Code shell snapshot (a copy of someone's shell setup: aliases, functions, PATH)",
    "shell-history": "a shell history file (every command someone typed)",
    "aider": "an aider settings or chat-history file",
}


def _left_behind(ctx: Context, kind: str, text: str, source: str,
                 is_test_path: bool = False) -> None:
    key = ("left-behind", kind)
    if key not in ctx.seen:
        ctx.seen.add(key)
        ctx.add(Finding(INFO, "file", source, f"{source} is {_LEFT_BEHIND[kind]}; it was meant to "
                        f"stay on one machine.", source, rule=f"committed.{kind}"))
    if kind == "claude-transcript":
        commands = transcript_commands(text)
        agents.command_secrets(ctx, commands, source, "a command in a committed Claude Code session",
                               is_test_path=is_test_path)
        _instructions(ctx, "\n".join(commands), source, verb="shows an agent opening a shell on")
    elif kind in ("shell-history", "aider"):
        _instructions(ctx, text, source, verb="shows someone opening a shell on")


def transcript_commands(text: str) -> list[str]:
    """Shell commands an agent ran, from a Claude Code .jsonl transcript."""
    out: list[str] = []

    def walk(value) -> None:
        if isinstance(value, dict):
            if value.get("type") == "tool_use" and isinstance(value.get("input"), dict):
                command = value["input"].get("command")
                if isinstance(command, str):
                    out.append(command)
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    for line in text.splitlines():
        try:
            walk(json.loads(line))
        except ValueError:
            continue
    return out


# Each pattern captures the actual secret in (?P<value>...) so `looks_real` tests
# the credential itself rather than surrounding keywords like `password = `.
_MACHINE: dict[str, tuple[re.Pattern[str], str]] = {
    "aws-credentials": (re.compile(r"(?im)^\s*aws_secret_access_key\s*=\s*(?P<value>\S{30,})"),
                        "an AWS credentials file (~/.aws/credentials)"),
    "kubeconfig": (re.compile(r"(?m)^\s*(?:client-key-data|token|password):\s*['\"]?(?P<value>\S{20,})['\"]?"),
                   "a Kubernetes config with cluster credentials"),
    "npmrc": (re.compile(r"_authToken\s*=\s*(?!\$\{)(?P<value>[A-Za-z0-9_-]{20,})"),
              "an npm login (.npmrc) that can publish packages"),
    "pypirc": (re.compile(r"(?im)^\s*password\s*[=:]\s*(?!\$\{)(?P<value>\S{12,})"),
               "a PyPI login (.pypirc) that can publish packages"),
    "netrc": (re.compile(r"(?i)\bpassword\s+(?!\$\{)(?P<value>\S{8,})"),
              "a .netrc file with saved passwords"),
    "pgpass": (re.compile(r"(?m)^[^#:\s][^:]*:[^:]*:[^:]*:[^:]*:(?P<value>\S{6,})"),
               "a .pgpass file with database passwords"),
    "git-credentials": (re.compile(r"https?://[^:\s]+:(?P<value>[^@\s]{8,})@"),
                        "a .git-credentials file with saved git passwords or tokens"),
    "docker-config": (re.compile(r'"auth"\s*:\s*"(?P<value>[A-Za-z0-9+/=]{12,})"'),
                      "a Docker registry login (.docker/config.json)"),
    "terraform-state": (re.compile(r'"resources"\s*:\s*\[\s*\{'),
                        "Terraform state, which usually holds every secret Terraform created"),
    "claude-credentials": (re.compile(r'"(?:accessToken|refreshToken)"\s*:\s*"(?P<value>[^"]{20,})"'),
                           "Claude Code's login tokens (.claude/.credentials.json)"),
    "codex-auth": (re.compile(r'"(?:access_token|refresh_token|OPENAI_API_KEY)"\s*:\s*"(?P<value>[^"]{20,})"'),
                   "Codex's login tokens (.codex/auth.json)"),
}


def _machine_file(ctx: Context, kind: str, text: str, source: str,
                  is_test_path: bool = False) -> None:
    rule = _MACHINE.get(kind)
    if not rule or is_test_path:
        return
    pattern, description = rule
    match = pattern.search(text)
    if not match:
        return
    if kind != "terraform-state":
        value = match.group("value")
        if not looks_real(value):
            return
        fp = fingerprint(value)
    else:
        fp = fingerprint(text[:2000])
    ctx.add(Finding(CAN_DESTROY, "file", f"{source} [{fp}]",
                    f"{source} is {description}; it was meant to stay on one machine [{fp}].",
                    source, rule=f"committed.{kind}"))
