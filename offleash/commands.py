"""What a shell command (an "always allow" rule, a hook, a line in CLAUDE.md)
lets an agent do, and which secrets it carries in plain text."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from .creds import TOKEN_PATTERNS, _PLACEHOLDER, _URL_RE, parse_db_url

# (label, pattern on the normalised command). Read-only forms are excluded.
_BROAD = (
    ("any code (interpreter)", r"^(python3?(\.\d+)?|node|bash|sh|zsh|npx|bunx|deno|ruby|perl|uv run|"
                               r"pnpm dlx|php|pwsh|powershell)(\s+(-c|-e|-m|--eval|-Command))?\s+\*$"),
    ("git push (force-push included)", r"^git push(\s|$)"),
    ("git history rewrite", r"^git (reset|clean|rebase|filter-branch|filter-repo)(\s|$)"),
    ("gh api (any GitHub API call)", r"^gh api(\s|$)"),
    ("gh (any GitHub action)", r"^gh(\s+\*)?$|^gh \*"),
    ("GitHub repo admin", r"^gh (repo (delete|edit|archive|rename)|release|secret|variable|"
                          r"workflow run|pr merge|run (rerun|cancel))"),
    ("rm", r"^rm(\s|$)"),
    ("sudo", r"^sudo(\s|$)"),
    ("network requests (curl/wget)", r"^(curl|wget|http|xh)(\s|$)"),
    ("database client", r"^(psql|mysql|mariadb|mongosh|mongo|redis-cli|sqlcmd|cqlsh|clickhouse-client)(\s|$)"),
    ("ssh", r"^(ssh|scp|rsync|sshpass|sftp)(\s|$)"),
    ("aws", r"^aws(?!\s+\S+\s+(ls|describe|get|list)\S*)(\s|$)"),
    ("gcloud / az", r"^(gcloud|az)(\s|$)"),
    ("kubectl", r"^kubectl(?!\s+(get|describe|logs|top|explain|version|config (view|get)))(\s|$)"),
    ("helm", r"^helm(?!\s+(list|status|get|show|template|lint|version))(\s|$)"),
    ("terraform apply/destroy", r"^(terraform|tofu|pulumi)(\s+(\*|apply|destroy|up|import|state)|$)"),
    ("package publish", r"^(npm|pnpm|yarn|cargo|twine|gem|poetry) (publish|upload|push)"),
    ("deploy CLI", r"^(vercel|netlify|fly|flyctl|railway|heroku|firebase|wrangler|supabase|"
                   r"serverless|sls|cdk|sam|eb|amplify)(\s|$)"),
    ("docker cleanup", r"^docker (rm|rmi|system prune|volume (rm|prune)|compose down)"),
    ("drop database", r"^(dropdb|dropuser)(\s|$)"),
)
_BROAD_RE = [(label, re.compile(pattern)) for label, pattern in _BROAD]
_DESTRUCTIVE_EXACT = re.compile(
    r"--force\b|\bpush -f\b|\brm\s+-(?:[a-z]*f[a-z]*r|[a-z]*r[a-z]*f)\b|\brm\s+--recursive\b|"
    r"\bterraform\s+(apply|destroy)\b|\bkubectl\s+(delete|apply)\b|\baws\s+s3\s+(rm|rb)\b|"
    r"\bgit\s+push\b|\bdrop\s+(table|database|schema)\b|\btruncate\b|\bdelete\s+from\b|"
    r"\bdropdb\b|reset --hard",
    re.I,
)


def bash_command(rule: str) -> str | None:
    rule = rule.strip()
    if rule == "Bash":
        return "*"
    m = re.match(r"^(?:Bash|PowerShell|Shell)\((.*)\)$", rule, re.S)
    return m.group(1).strip() if m else None


def _normalise(cmd: str) -> str:
    cmd = cmd.replace(":*", " *").strip()
    words = cmd.split()
    while words and ("=" in words[0] and not words[0].startswith("-")):
        words = words[1:]  # FOO=bar cmd
    while words and words[0] in ("sudo", "env", "command", "exec", "time", "nohup") and len(words) > 1:
        if words[0] == "sudo":
            return "sudo " + " ".join(words[1:])
        words = words[1:]
    return " ".join(words)


def allow_risks(cmd: str) -> list[str]:
    """Labels for what a pre-approved command lets an agent do. Empty if harmless."""
    if cmd in ("*", ":*", "**", ""):
        return ["any command"]
    norm = _normalise(cmd)
    broad = "*" in norm
    if not broad:
        return ["a destructive command"] if _DESTRUCTIVE_EXACT.search(norm) else []
    return [label for label, pattern in _BROAD_RE if pattern.search(norm)][:1]


# --- plain-text secrets inside commands -------------------------------------

_INLINE = (
    ("password variable", re.compile(
        r"(?:\$env:)?\b(?P<name>[A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|PGPASS|_PWD|MYSQL_PWD))"
        r"\s?=\s?(?P<q>['\"]?)(?P<value>[^\s'\"$`;]{6,})(?P=q)")),
    ("secret variable", re.compile(
        r"(?:\$env:)?\b(?P<name>[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|APIKEY|ACCESS_KEY))"
        r"\s?=\s?(?P<q>['\"]?)(?P<value>[^\s'\"$`;]{12,})(?P=q)")),
    ("Bearer token", re.compile(
        r"(?i)authorization:\s*bearer\s+(?P<value>[A-Za-z0-9._~+/=-]{16,})")),
    ("API key header", re.compile(
        r"(?i)\b(?:x-api-key|api-key|apikey|x-auth-token|x-access-token)"
        r"\s*[:=]\s*['\"]?(?P<value>[A-Za-z0-9._-]{16,})")),
    ("SSH password", re.compile(
        r"sshpass\s+-p\s*(?P<q>['\"]?)(?P<value>[^\s'\"$`]{4,})(?P=q)")),
    ("database password", re.compile(
        r"\b(?:mysql|mariadb)\b[^|;&\n]*?\s-p(?P<q>['\"]?)(?P<value>[^\s'\"$`]{4,})(?P=q)")),
    ("basic-auth password", re.compile(
        r"\bcurl\b[^|;&\n]*?\s(?:-u|--user)\s+['\"]?[^:\s'\"]+:(?P<value>[^\s'\"@$`]{6,})")),
    ("password flag", re.compile(
        r"--password[= ](?P<q>['\"]?)(?P<value>[^\s'\"$`]{6,})(?P=q)")),
)
_PLACEHOLDER_WORDS = {"password", "secret", "token", "changeme", "admin", "root", "postgres", "test",
                      "example", "yourpassword", "mypassword", "pass", "xxxx", "dummy", "redacted"}


def plausible_secret(value: str) -> bool:
    v = value.strip("'\"")
    if len(v) < 6 or v.lower() in _PLACEHOLDER_WORDS or _PLACEHOLDER.search(v):
        return False
    if v.startswith(("$", "%", "{", "<", "/")) or len(set(v)) < 4:
        return False
    return True


def inline_secrets(text: str) -> list[tuple[str, str]]:
    """(label, the secret value) for each plain-text secret in a command.
    Callers must fingerprint the value, never print it."""
    out = []
    for label, pattern in _INLINE:
        for m in pattern.finditer(text or ""):
            value = m.group("value")
            if plausible_secret(value):
                name = m.group("name") if "name" in pattern.groupindex else ""
                out.append((f"{label} {name}".strip(), value))
    return out


def scrub_command(cmd: str, max_len: int = 40) -> str:
    """Return a short command label safe for display: strips env assignments and
    masks any embedded URLs, tokens, or inline secrets."""
    s = _normalise(cmd)
    for _, pattern in _INLINE:
        s = pattern.sub(lambda m: m.group(0).replace(m.group("value"), "<redacted>"), s)
    for _, pattern, _ in TOKEN_PATTERNS:
        s = pattern.sub("<redacted>", s)
    def _mask_url(m: re.Match[str]) -> str:
        url = parse_db_url(m.group(0))
        return url.display if url else m.group(0)
    s = _URL_RE.sub(_mask_url, s)
    return s if len(s) <= max_len else s[:max_len - 1] + "…"


def command_host(cmd: str) -> str:
    """The remote host a command talks to, if it says so."""
    m = re.search(r"https?://[^\s'\"]+", cmd)
    if m:
        try:
            host = urlsplit(m.group(0)).hostname or ""
            if host and host not in ("localhost", "127.0.0.1"):
                return host
        except ValueError:
            pass
    m = re.search(r"\s-h\s*['\"]?([A-Za-z0-9.-]+\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})", cmd)
    if m:
        return m.group(1)
    if re.search(r"\b(ssh|scp|rsync|sftp|sshpass|psql|mysql|mongosh|redis-cli)\b", cmd):
        m = re.search(r"\b[\w.-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})\b", cmd)
        if m and not m.group(1).endswith(".iam.gserviceaccount.com"):
            return m.group(1)
    return ""
