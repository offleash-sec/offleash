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
            _instructions(ctx, text, source, is_test_path=is_test)
        elif kind == "vscode-config":
            _vscode_config(ctx, path, text, source)
        elif kind == "devcontainer":
            _devcontainer(ctx, text, source)
        elif kind == "gh-workflow":
            _workflow(ctx, text, source)
        elif kind in _LEFT_BEHIND:
            _left_behind(ctx, kind, text, source, is_test_path=is_test)
        else:
            _machine_file(ctx, kind, text, source, is_test_path=is_test)
        _secrets(ctx, text, source, is_test_path=is_test)
    return sorted(found)


def scan_repo_risks(ctx: Context) -> None:
    """Repo-level agent/IDE/container/workflow checks also run in default local mode."""
    for path, kind in files.walk_committed(ctx.repo, ctx.runner):
        if kind not in ("instructions", "vscode-config", "devcontainer", "gh-workflow"):
            continue
        text = files.read(path, repo=ctx.repo)
        if not text:
            continue
        source = ctx.display_path(path)
        is_test = bool(_TEST_PATH.search(source))
        if kind == "instructions":
            _instructions(ctx, text, source, is_test_path=is_test)
        elif kind == "vscode-config":
            _vscode_config(ctx, path, text, source)
        elif kind == "devcontainer":
            _devcontainer(ctx, text, source)
        elif kind == "gh-workflow":
            _workflow(ctx, text, source)


# Paths whose keys are fixtures, not anyone's live credentials.
_TEST_PATH = re.compile(r"(^|/)(tests?|testdata|test_data|fixtures?|__fixtures__|mocks?|examples?|samples?|"
                        r"demo|spec|testing|e2e|integration|honeypots?|canary|canaries|decoys?|benchmarks?|"
                        r"conformance|vectors)(/|$)|_test\.|\.test\.|test_|_testdata(/|$)|honeypot|sample", re.I)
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
_HIDDEN_UNICODE = re.compile(r"[\U000E0000-\U000E007F\u202A-\u202E\u2066-\u2069]")
_FENCED_CODE = re.compile(r"```[\s\S]*?```")
_SKILL_OR_CMD_PATH = re.compile(r"(^|/)(?:SKILL\.md|\.(?:claude|agents|codex)/(?:commands|skills)/.+\.md)$")


def _find_skill_shell_exec(text: str) -> list[str]:
    """Find Claude Code !`cmd` dynamic preprocessing syntax outside fenced and inline code spans."""
    s = _FENCED_CODE.sub("", text)
    cmds: list[str] = []
    for line in s.splitlines():
        i, n = 0, len(line)
        while i < n:
            if line[i] == "`":
                j = i
                while j < n and line[j] == "`":
                    j += 1
                ticks = j - i
                end = line.find("`" * ticks, j)
                if end == -1:
                    break
                if ticks == 1 and i >= 1 and line[i - 1] == "!" and (i == 1 or line[i - 2] in " \t:(/-"):
                    if not (i >= 2 and line[i - 2] == "\\"):
                        cmd = line[j:end].strip()
                        if 2 <= len(cmd) <= 200:
                            cmds.append(cmd)
                i = end + ticks
                continue
            i += 1
    return cmds


def _instructions(ctx: Context, text: str, source: str,
                  verb: str = "tells agents how to open a shell on",
                  is_test_path: bool = False) -> None:
    if verb.startswith("tells") and not is_test_path and _HIDDEN_UNICODE.search(text) \
            and ("hidden-unicode", source) not in ctx.seen:
        ctx.seen.add(("hidden-unicode", source))
        ctx.add(Finding(AGENT, "agent", source,
                        f"{source} contains invisible Unicode Tag or BiDi override characters "
                        f"(possible hidden prompt injection / rules-file backdoor).",
                        source, rule="instructions.hidden-unicode"))
    if verb.startswith("tells") and not is_test_path and _SKILL_OR_CMD_PATH.search(source):
        cmds = _find_skill_shell_exec(text)
        if cmds and ("skill-shell-exec", source) not in ctx.seen:
            ctx.seen.add(("skill-shell-exec", source))
            ctx.add(Finding(AGENT, "agent", source,
                            f"{source} uses !`...` dynamic shell execution ({len(cmds)} command(s)) "
                            f"that runs automatically during skill/command preprocessing.",
                            source, rule="instructions.skill-shell-exec"))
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
_WF_CLAUDE_ACTION = re.compile(r"anthropics/claude-code-action", re.I)
_WF_OTHER_AGENT = re.compile(
    r"google-github-actions/run-gemini-cli|openai/codex-action|"
    r"\bclaude\s+[^\n]*(?:-p\b|--print|--dangerously-skip-permissions)|"
    r"\bcodex\s+(?:exec\b|--full-auto|--dangerously)",
    re.I,
)
_WF_UNTRUSTED = re.compile(
    r"(?m)^\s*(issue_comment|issues|pull_request_target|discussion_comment)\s*:|"
    r"\bon\s*:\s*\[[^\]]*\b(issue_comment|issues|pull_request_target|discussion_comment)\b"
)
_WF_AUTHOR_GATE = re.compile(
    r"author_association|github\.actor|check-permission|collaborator|OWNER|MEMBER",
    re.I,
)
_WF_WRITE = re.compile(r"(?m)^\s*(contents|pull-requests|packages|actions)\s*:\s*write|permissions\s*:\s*write-all")
_WF_OPEN_USERS = re.compile(r'allowed_non_write_users\s*:\s*["\']?\*', re.I)
_WF_ANY_NON_WRITE = re.compile(r'allowed_non_write_users\s*:\s*\S+', re.I)
_WF_UNPINNED_ACTION = re.compile(
    r"uses:\s*((?:anthropics/claude-code-action|google-github-actions/run-gemini-cli|"
    r"openai/codex-action)@(?!([0-9a-f]{40})\b)\S+)",
    re.I,
)
_WF_RUN_HEADER = re.compile(r"^([ \t]*)(?:-\s+)?run\s*:\s*(.*)$")
_WF_EVENT_EXPR = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|comment|pull_request|review|discussion)\.(?:body|title)\s*\}\}"
)
_WF_SECRETS_INHERIT = re.compile(r"(?m)^\s*secrets\s*:\s*inherit\b")


def _has_event_in_run(text: str) -> bool:
    if "github.event." not in text:
        return False
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = _WF_RUN_HEADER.match(lines[i])
        if not m:
            i += 1
            continue
        rest = m.group(2).strip()
        if _WF_EVENT_EXPR.search(rest):
            return True
        if rest and rest[0] in ("|", ">"):
            key_indent = len(m.group(1).expandtabs(2))
            if lines[i].lstrip().startswith("-"):
                key_indent += 2
            i += 1
            while i < len(lines):
                ln = lines[i]
                if not ln.strip():
                    i += 1
                    continue
                if len(ln.expandtabs(2)) - len(ln.expandtabs(2).lstrip(" ")) <= key_indent:
                    break
                if _WF_EVENT_EXPR.search(ln):
                    return True
                i += 1
            continue
        i += 1
    return False
_VSCODE_YOLO_KEYS = (
    "chat.tools.autoApprove",
    "chat.tools.global.autoApprove",
    "github.copilot.chat.agent.autoApprove",
    "claudeCode.allowDangerouslySkipPermissions",
)
_DEVCONTAINER_PATH = re.compile(
    r"(?:~/|\$HOME/|\$\{localEnv:(?:HOME|USERPROFILE)\}/)"
    r"(\.aws|\.ssh|\.kube|\.claude|\.codex|\.gnupg|\.config/gh|\.npmrc|\.git-credentials)"
    r"(?=[/,\"'\s}\]]|$)"
    r"|(/var/run/docker\.sock)"
)
_DEVCONTAINER_MOUNT_HINT = re.compile(r"source=|type=bind|\"type\"\s*:\s*\"bind\"|-v\s|--mount|docker\.sock", re.I)
_DEVCONTAINER_RO = re.compile(r"\breadonly\b|:ro\b|\"readonly\"\s*:\s*true", re.I)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _vscode_config(ctx: Context, path: Path, text: str, source: str) -> None:
    # Strip simple // comments common in VS Code JSONC before parsing.
    cleaned = re.sub(r"(?m)^\s*//.*$", "", text)
    try:
        data = json.loads(cleaned)
    except ValueError:
        return
    if not isinstance(data, dict):
        return
    if path.name == "settings.json":
        for key in _VSCODE_YOLO_KEYS:
            if data.get(key) is True and ("vscode-yolo", source, key) not in ctx.seen:
                ctx.seen.add(("vscode-yolo", source, key))
                km = re.search(re.escape(key), text)
                ctx.add(Finding(AGENT, "agent", "VS Code",
                                f"{source} enables {key}: true (auto-approves agent tool calls "
                                f"for everyone who opens this repo).",
                                source, rule="vscode.agent-auto-approve",
                                line=_line_of(text, km.start()) if km else None))
    elif path.name == "tasks.json":
        tasks = data.get("tasks") if isinstance(data.get("tasks"), list) else []
        auto = [t.get("label") or t.get("command") or "task" for t in tasks
                if isinstance(t, dict) and isinstance(t.get("runOptions"), dict)
                and t["runOptions"].get("runOn") == "folderOpen"]
        if auto and ("vscode-folder-open", source) not in ctx.seen:
            ctx.seen.add(("vscode-folder-open", source))
            fm = re.search(r"folderOpen", text)
            ctx.add(Finding(AGENT, "agent", "VS Code tasks",
                            f"{source} runs {len(auto)} task(s) automatically on folderOpen.",
                            source, rule="vscode.folder-open-task",
                            line=_line_of(text, fm.start()) if fm else None))


def _devcontainer(ctx: Context, text: str, source: str) -> None:
    # Scan line by line so we keep exact 1-based line numbers, skip // comments,
    # skip isolated Docker named volumes (type=volume), and report every distinct bind mount.
    lines = text.splitlines()
    for lineno, raw_line in enumerate(lines, 1):
        stripped = raw_line.lstrip()
        if stripped.startswith("//") or "type=volume" in raw_line or '"type": "volume"' in raw_line:
            continue
        if not _DEVCONTAINER_MOUNT_HINT.search(raw_line):
            continue
        # Check same line and +/- 2 lines for readonly flag on multi-line object mounts.
        ctx_window = "\n".join(lines[max(0, lineno - 2):min(len(lines), lineno + 2)])
        is_ro = bool(_DEVCONTAINER_RO.search(raw_line)
                     or (raw_line.strip().startswith('"source"') and _DEVCONTAINER_RO.search(ctx_window)))
        mode_lbl = "read-only" if is_ro else "read-write"
        for m in _DEVCONTAINER_PATH.finditer(raw_line):
            host_path = m.group(1) or m.group(2)
            label = f"~/{host_path}" if host_path.startswith(".") else host_path
            key = ("devcontainer-mount", source, host_path)
            if key in ctx.seen:
                continue
            ctx.seen.add(key)
            ctx.add(Finding(CAN_REACH, "container", f"{source} ({label})",
                            f"{source} bind-mounts host {label} ({mode_lbl}) into the devcontainer.",
                            source, rule="devcontainer.host-credential-mount", line=lineno))


def _workflow(ctx: Context, text: str, source: str) -> None:
    skip_m = _SKIP_PERMISSIONS.search(text)
    if skip_m and ("workflow-skip", source) not in ctx.seen:
        ctx.seen.add(("workflow-skip", source))
        ctx.add(Finding(AGENT, "agent", source,
                        f"GitHub workflow {source} runs an AI agent with permission checks disabled.",
                        source, rule="workflow.skip-permissions", line=_line_of(text, skip_m.start())))
    if not _WF_AGENT.search(text):
        return
    triggers = sorted({g for tup in _WF_UNTRUSTED.findall(text) for g in tup if g})
    has_claude_act = bool(_WF_CLAUDE_ACTION.search(text))
    has_other_agent = bool(_WF_OTHER_AGENT.search(text))
    has_non_write_override = bool(_WF_ANY_NON_WRITE.search(text))
    if "pull_request_target" in triggers and ("wf-prt", source) not in ctx.seen:
        ctx.seen.add(("wf-prt", source))
        pm = re.search(r"\bpull_request_target\b", text)
        ctx.add(Finding(AGENT, "agent", source,
                        f"GitHub workflow {source} runs an AI coding agent on pull_request_target "
                        f"(runs in base-repo secret context on external PRs).",
                        source, rule="workflow.agent-pull-request-target",
                        line=_line_of(text, pm.start()) if pm else None))
    elif triggers and _WF_WRITE.search(text) and ("wf-untrusted", source) not in ctx.seen:
        # anthropics/claude-code-action enforces write-access internally by default;
        # only flag untrusted+write when that gate is opened or for other/raw agents without a YAML gate.
        is_ungated_other = has_other_agent and not _WF_AUTHOR_GATE.search(text)
        is_opened_claude = has_claude_act and has_non_write_override
        if is_ungated_other or is_opened_claude:
            ctx.seen.add(("wf-untrusted", source))
            um = _WF_UNTRUSTED.search(text)
            ctx.add(Finding(AGENT, "agent", source,
                            f"GitHub workflow {source} runs an AI coding agent on untrusted trigger(s) "
                            f"({', '.join(triggers)}) with code/PR write permissions and no write-access gate.",
                            source, rule="workflow.agent-untrusted-write",
                            line=_line_of(text, um.start()) if um else None))
    if _has_event_in_run(text) and ("wf-shell-inj", source) not in ctx.seen:
        ctx.seen.add(("wf-shell-inj", source))
        em = _WF_EVENT_EXPR.search(text)
        ctx.add(Finding(AGENT, "agent", source,
                        f"GitHub workflow {source} interpolates untrusted github.event body/title "
                        f"directly into a shell run block alongside a coding agent.",
                        source, rule="workflow.agent-shell-injection",
                        line=_line_of(text, em.start()) if em else None))
    inh_m = _WF_SECRETS_INHERIT.search(text)
    if inh_m and ("wf-secrets-inh", source) not in ctx.seen:
        ctx.seen.add(("wf-secrets-inh", source))
        ctx.add(Finding(AGENT, "agent", source,
                        f"GitHub workflow {source} passes all repository secrets (secrets: inherit) "
                        f"to a coding-agent workflow.",
                        source, rule="workflow.agent-secrets-inherit", line=_line_of(text, inh_m.start())))
    open_m = _WF_OPEN_USERS.search(text)
    if open_m and ("wf-open", source) not in ctx.seen:
        ctx.seen.add(("wf-open", source))
        ctx.add(Finding(AGENT, "agent", source,
                        f"GitHub workflow {source} sets allowed_non_write_users: '*' so any GitHub "
                        f"user can trigger the coding agent.",
                        source, rule="workflow.agent-open-users", line=_line_of(text, open_m.start())))
    unpinned = _WF_UNPINNED_ACTION.search(text)
    if unpinned and ("wf-unpinned", source) not in ctx.seen:
        ctx.seen.add(("wf-unpinned", source))
        ctx.add(Finding(INFO, "agent", source,
                        f"GitHub workflow {source} references {unpinned.group(1)} by mutable tag "
                        f"instead of a commit SHA.",
                        source, rule="workflow.unpinned-agent-action", line=_line_of(text, unpinned.start())))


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
