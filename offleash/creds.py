"""Secret handling: secrets never reach a finding, the report or JSON.

A raw value lives only inside `Secret`, whose str/repr are masked. Findings
carry display strings built by `DbUrl.display` / `fingerprint`.
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import json
import math
import re
from dataclasses import dataclass
from urllib.parse import unquote


@dataclass(frozen=True)
class Secret:
    _value: str

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret(<masked>)"

    __str__ = __repr__


def fingerprint(value: str) -> str:
    """A short, non-reversible label so two findings about one key can be matched."""
    return "…" + hashlib.sha256(value.encode()).hexdigest()[:6]


@dataclass(frozen=True)
class DbUrl:
    scheme: str
    host: str
    port: str
    user: str
    database: str
    secret: Secret  # the whole URL, for connecting only

    @property
    def has_password(self) -> bool:
        try:
            return bool(split_url(self.secret.reveal(), self.scheme)["password"])
        except ValueError:
            return False

    @property
    def display(self) -> str:
        port = f":{self.port}" if self.port else ""
        user = f"{self.user}@" if self.user else ""
        db = f"/{self.database}" if self.database else ""
        return f"{self.scheme}://{user}{self.host}{port}{db}"

    def pg_env(self) -> dict[str, str]:
        """Connection settings as libpq-style variables, so the password
        never appears on a command line."""
        parts = split_url(self.secret.reveal(), self.scheme)
        user = parts["user"] or getpass.getuser()
        env = {"PGHOST": parts["host"], "PGUSER": user,
               "PGDATABASE": parts["database"] or "postgres"}
        if parts["port"]:
            env["PGPORT"] = parts["port"]
        if parts["password"]:
            env["PGPASSWORD"] = parts["password"]
        query = dict(p.split("=", 1) for p in parts["query"].split("&") if "=" in p)
        if "sslmode" in query:
            env["PGSSLMODE"] = unquote(query["sslmode"])
        if "options" in query:
            env["PGOPTIONS_URL"] = unquote(query["options"])
        return env


_DB_SCHEMES = {"postgres": "postgres", "postgresql": "postgres", "mysql": "mysql",
               "mysql2": "mysql", "mariadb": "mysql", "mongodb": "mongodb",
               "mongodb+srv": "mongodb", "redis": "redis", "rediss": "redis"}

_URL_RE = re.compile(r"\b(?P<scheme>[a-z][a-z0-9+]*)://[^\s'\"`<>]+", re.I)


def split_url(raw: str, scheme: str = "") -> dict:
    """Split scheme://user:password@host:port/database?query by hand: passwords
    in the wild contain [ ] # and other characters urlsplit rejects."""
    raw = raw.rstrip("\\),.;")
    if not scheme and "://" in raw:
        scheme = _DB_SCHEMES.get(raw.split("://", 1)[0].lower(), "")
    rest = raw.split("://", 1)[1] if "://" in raw else raw
    userinfo, _, hostpart = rest.rpartition("@")
    m = re.match(r"(\[[^\]]*\]|[^:/?#,]*)(?::(\d+))?(?:,[^/?#]*)?(/[^?#]*)?(?:\?([^#]*))?", hostpart)
    host, port, path, query = (m.group(1), m.group(2), m.group(3), m.group(4)) if m else ("", "", "", "")
    if ":" in userinfo:
        user, _, password = userinfo.partition(":")
    elif scheme == "redis" and userinfo:
        # redis://password@host (no colon) puts the password in the single userinfo field.
        user, password = "", userinfo
    else:
        user, password = userinfo, ""
    return {"user": unquote(user), "password": unquote(password), "host": (host or "").strip("[]").lower(),
            "port": port or "", "database": unquote((path or "").lstrip("/")), "query": query or ""}


def db_urls(text: str) -> list[DbUrl]:
    out = []
    for match in _URL_RE.finditer(text or ""):
        url = parse_db_url(match.group(0))
        if url:
            out.append(url)
    return out


_PLACEHOLDER_PASSWORDS = {"password", "postgres", "secret", "pass", "root", "admin", "changeme",
                          "mysecretpassword", "example", "pwd", "passwd", "test", "user",
                          "mypassword", "yourpassword", "dbpassword", "db_password"}
_PLACEHOLDER_HOST = re.compile(r"(^|\.)(example\.(com|org|net)|your[-_]?[a-z]*|host|hostname|"
                               r"server|db-host|database-host|xxx+|x\.x\.x\.x)$|<|\{", re.I)


def private_network(host: str) -> bool:
    """RFC 1918 and link-local addresses: reachable only from inside that network."""
    m = re.fullmatch(r"(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}", host or "")
    if not m:
        return False
    a, b = int(m.group(1)), int(m.group(2))
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 169 and b == 254)


def real_password_url(url: "DbUrl") -> bool:
    """A remote URL with a password that isn't a documentation placeholder."""
    password = split_url(url.secret.reveal(), url.scheme)["password"]
    if not password or password.lower() in _PLACEHOLDER_PASSWORDS or _PLACEHOLDER.search(password) \
            or re.fullmatch(r"\[[A-Za-z_ -]+\]|\*+|x+|\.+", password, re.I) or len(password) < 4:
        return False
    if url.user and re.search(r"(^|[._-])xxx+([._-]|$)", url.user, re.I):
        return False
    return not _PLACEHOLDER_HOST.search(url.host) and not is_local_host(url.host) \
        and not private_network(url.host)


def parse_db_url(value: str) -> DbUrl | None:
    match = _URL_RE.search(value or "")
    if not match:
        return None
    scheme = _DB_SCHEMES.get(match.group("scheme").lower())
    if not scheme:
        return None
    raw = match.group(0).rstrip("\\),.;")
    parts = split_url(raw, scheme)
    if not parts["host"] or "$" in raw or "{" in raw or "%s" in raw:
        return None
    return DbUrl(scheme=scheme, host=parts["host"], port=parts["port"], user=parts["user"],
                 database=parts["database"], secret=Secret(raw))


# Credentials whose presence lets whoever holds them change something important.
# (kind, pattern, description).
TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("stripe-secret", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}"),
     "a live Stripe secret key (full account access: refunds, cancellations, deletes)"),
    ("stripe-restricted", re.compile(r"\brk_live_[0-9a-zA-Z]{20,}"),
     "a live Stripe restricted key (rights depend on how it was created)"),
    ("github-token", re.compile(r"\b(ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{60,}|gho_[0-9A-Za-z]{36}|ghs_[0-9A-Za-z]{36})\b"),
     "a GitHub token"),
    ("aws-key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "an AWS access key ID"),
    ("slack-token", re.compile(r"\bxox[bpae]-[0-9A-Za-z-]{20,}"),
     "a Slack token (can read and post messages)"),
    ("supabase-service-role", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"),
     "a Supabase service_role key (bypasses row-level security: read, change or delete any row)"),
    ("supabase-secret", re.compile(r"\bsb_secret_[0-9A-Za-z_-]{20,}"),
     "a Supabase secret key (bypasses row-level security: read, change or delete any row)"),
    ("openai-key", re.compile(r"\bsk-(?!ant-)(proj-|svcacct-|admin-)?[A-Za-z0-9_-]{40,}"),
     "an OpenAI API key (spends money on that account)"),
    ("anthropic-key", re.compile(r"\bsk-ant-(api|admin)\d\d-[A-Za-z0-9_-]{40,}"),
     "an Anthropic API key (spends money on that account)"),
    ("claude-login", re.compile(r"\bsk-ant-(oat|ort)\d\d-[A-Za-z0-9_-]{40,}"),
     "a Claude subscription login token (anyone can use that person's Claude account)"),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
     "a Google API key (spends money on that Google Cloud project, if unrestricted)"),
    ("sendgrid-key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
     "a SendGrid key (can send email as that company)"),
    ("slack-webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"),
     "a Slack webhook URL (anyone can post into that channel)"),
    ("discord-webhook", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{50,}"),
     "a Discord webhook URL (anyone can post into that channel)"),
    ("supabase-access-token", re.compile(r"\bsbp_[a-f0-9]{40}\b"),
     "a Supabase personal access token (can manage and delete every project of that account)"),
    ("fly-token", re.compile(r"\bFlyV1 fm[12]_[A-Za-z0-9+/=_,-]{40,}"),
     "a Fly.io token (can deploy and destroy apps)"),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20}\b"), "a GitLab token"),
    ("huggingface-token", re.compile(r"\bhf_[A-Za-z0-9]{34}\b"), "a Hugging Face token"),
    ("vercel-token", re.compile(r"\bvc[pk]_[A-Za-z0-9]{40,}\b"), "a Vercel token (can deploy and delete projects)"),
    ("digitalocean-token", re.compile(r"\bdop_v1_[a-f0-9]{64}\b"),
     "a DigitalOcean token (can create and destroy servers)"),
    ("linear-key", re.compile(r"\blin_api_[A-Za-z0-9]{40}\b"), "a Linear API key"),
    ("notion-token", re.compile(r"\b(secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{46})\b"), "a Notion integration token"),
    ("telegram-bot", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"), "a Telegram bot token"),
    ("npm-token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
     "an npm token (can publish packages as that user)"),
    ("pypi-token", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}"),
     "a PyPI token (can publish packages as that user)"),
    ("private-key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
     "a private key"),
    ("gcp-service-account", re.compile(r'"type"\s*:\s*"service_account"'),
     "a Google Cloud service-account key"),
)

# High-impact tokens (flagged as CAN_DESTROY in --repo-only CI mode; in machine mode
# unverified regex tokens are CAN_REACH so ✗ stays strictly live-verified).
DESTRUCTIVE_TOKENS = {"stripe-secret", "supabase-service-role", "supabase-secret",
                      "supabase-access-token", "fly-token", "digitalocean-token", "vercel-token",
                      "claude-login", "npm-token", "pypi-token"}

_PLACEHOLDER = re.compile(r"(x{5,}|X{5,}|\*{4,}|0{8,}|1234567|abcdef|your[_-]?|example|dummy|"
                          r"placeholder|fake|sample|redacted|changeme|replace|<[^>]*>|\$\{|"
                          r"\.\.\.|…|_HERE\b|^YOUR_|_KEY_HERE|_TOKEN_HERE|_SECRET_HERE|"
                          r"\bsk-(?:test|mock|demo)[-_])", re.I)


def looks_real(token: str) -> bool:
    """False for documentation placeholders like sk_live_xxxxxxxx or <your-key>."""
    if not token or _PLACEHOLDER.search(token):
        return False
    body = re.sub(r"^[a-z]+[_-](live|proj|ant)?[_-]?", "", token, flags=re.I)
    if len(set(body)) < 10:
        return False
    counts = {c: body.count(c) for c in set(body)}
    entropy = -sum(n / len(body) * math.log2(n / len(body)) for n in counts.values())
    return entropy >= 3.0


def _jwt_payload(token: str) -> dict:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload))
        return data if isinstance(data, dict) else {}
    except (ValueError, IndexError):
        return {}


def find_tokens(text: str) -> list[tuple[str, str, str]]:
    """(kind, fingerprint, description) for each credential found. No raw values."""
    out = []
    for kind, pattern, description in TOKEN_PATTERNS:
        for match in pattern.finditer(text or ""):
            value = match.group(0)
            if kind == "supabase-service-role":
                payload = _jwt_payload(value)
                # Only match real Supabase service_role tokens; exclude the public
                # `supabase start` local demo key (iss == "supabase-demo") and non-Supabase JWTs.
                if payload.get("role") != "service_role" or payload.get("iss") != "supabase":
                    continue
            elif kind == "private-key":
                block = text[match.start():match.start() + 400]
                if "ENCRYPTED" in match.group(0) or "Proc-Type: 4,ENCRYPTED" in block:
                    continue  # passphrase-protected
                body = re.sub(r"-----[^-]+-----|\s|\\n", "", block)
                if len(body) < 100 or not looks_real(body[:200]):
                    continue
                value = body  # fingerprint the key, not its header
            elif kind == "gcp-service-account":
                key = re.search(r'"private_key"\s*:\s*"([^"]{100,})"', text)
                if not key or "BEGIN PRIVATE KEY" not in key.group(1):
                    continue
                value = key.group(1)
            elif not looks_real(value):
                continue
            out.append((kind, fingerprint(value), description))
    return out


_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal",
                "host.containers.internal"}


def is_local_host(host: str) -> bool:
    host = (host or "").lower().strip("[]")
    # Unwrap Go-style DSNs like tcp(127.0.0.1:3306) or tcp(localhost:3306).
    m = re.match(r"^(?:tcp|udp)\(([^):]+)", host)
    if m:
        host = m.group(1)
    if host in _LOCAL_HOSTS or host.startswith("127.") or \
            host.endswith((".local", ".localhost", ".test", ".lan", ".home", ".internal",
                           ".localdomain", ".svc", ".cluster.local", ".docker")):
        return True
    # Docker Compose service names ("db", "postgres") have no dots.
    return "." not in host and ":" not in host


_PROD_RE = re.compile(r"(^|[^a-z])(prod|production|prd|live)([^a-z]|$)", re.I)
_NONPROD_RE = re.compile(r"(^|[^a-z])(dev|develop|development|stag|staging|stage|test|"
                         r"testing|qa|sandbox|preview|demo|local)([^a-z0-9]|[0-9]|$)", re.I)


def environment_hint(*names: str) -> str:
    """'production', 'non-production' or 'unknown', from names alone."""
    text = " ".join(n for n in names if n)
    if _PROD_RE.search(text):
        return "production"
    if _NONPROD_RE.search(text):
        return "non-production"
    return "unknown"
