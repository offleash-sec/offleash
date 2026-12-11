"""SSH: servers an agent could log into. Files only; we never log in, because
a login to a production server can trigger alerts."""

from __future__ import annotations

import glob
import re
import shlex
from collections import Counter
from pathlib import Path

from ..creds import environment_hint
from ..model import CAN_REACH, UNCHECKED, Context, Finding

_KEY_NAMES = ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")
HISTORY_FILES = (".zsh_history", ".bash_history", ".local/share/fish/fish_history")
HISTORY_LINES = 50_000
MAX_HISTORY_HOSTS = 5
MAX_CONFIG_HOSTS = 5
_OPTS_WITH_ARG = set("bcDEeFIiJLlmOoPpQRSWw")
_NOT_SERVERS = {"github.com", "gitlab.com", "bitbucket.org", "ssh.dev.azure.com",
                "localhost", "127.0.0.1"}
_HOSTLIKE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-_:\[\]]*$")
_FILELIKE = re.compile(r"\.(json|txt|py|sh|pem|key|log|csv|md|yml|yaml|toml|tar|gz|zip|sql)$", re.I)
_PREFIX = re.compile(r"^(: \d+:\d+;|- cmd: )")


def parse_config(text: str, ssh_dir: Path | None = None,
                 _seen: set[Path] | None = None) -> list[dict[str, str]]:
    hosts: list[dict[str, str]] = []
    current: list[dict[str, str]] = []
    seen = _seen if _seen is not None else set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"\s*=\s*|\s+", line, maxsplit=1)
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        if key == "include" and ssh_dir is not None:
            for pattern in value.split():
                full = str(ssh_dir / pattern) if not Path(pattern).is_absolute() else pattern
                for match in sorted(glob.glob(full)):
                    inc = Path(match).resolve()
                    try:
                        if inc in seen or not inc.is_file() or not inc.is_relative_to(ssh_dir.resolve()):
                            continue
                        seen.add(inc)
                        hosts.extend(parse_config(inc.read_text(errors="replace"), ssh_dir, seen))
                    except OSError:
                        continue
            current = []
        elif key == "match":
            current = []
        elif key == "host":
            current = [{"alias": a} for a in value.split() if not any(c in a for c in "*?!")]
            hosts.extend(current)
        elif current and key in ("hostname", "user", "identityfile"):
            for host in current:
                host.setdefault(key, value)
    return hosts


def scan(ctx: Context) -> None:
    ssh_dir = ctx.home / ".ssh"
    try:
        text = (ssh_dir / "config").read_text(errors="replace")
    except OSError:
        text = ""
    hosts = parse_config(text, ssh_dir=ssh_dir)
    prod = [h for h in hosts if environment_hint(h["alias"], h.get("hostname", "")) == "production"]
    for host in prod:
        where = host.get("hostname", host["alias"])
        user = f"{host['user']}@" if host.get("user") else ""
        ctx.add(Finding(CAN_REACH, "ssh", host["alias"],
                        f"An agent can open a shell on {host['alias']} ({user}{where}).",
                        "~/.ssh/config", "production"))
    other_hosts = [h for h in hosts if h not in prod
                   and (h.get("hostname", h["alias"]).lower() not in _NOT_SERVERS)]
    if other_hosts:
        names = ", ".join(h["alias"] for h in other_hosts[:MAX_CONFIG_HOSTS])
        more = f" (+{len(other_hosts) - MAX_CONFIG_HOSTS} more)" if len(other_hosts) > MAX_CONFIG_HOSTS else ""
        ctx.add(Finding(UNCHECKED, "ssh", f"{len(other_hosts)} other hosts",
                        f"{len(other_hosts)} other host(s) in ~/.ssh/config ({names}{more}); "
                        f"their names don't say whether they're production.", "~/.ssh/config"))
    _history(ctx, {h["alias"] for h in hosts})
    known = _known_hosts(ssh_dir / "known_hosts")
    keys = _key_files(ssh_dir)
    if known and keys:
        ctx.add(Finding(UNCHECKED, "ssh", f"{known} known hosts",
                        f"This machine has connected to {known} hosts before (known_hosts) and has "
                        f"{keys} private key files; any of those hosts may accept an agent's login.",
                        "~/.ssh"))
    loaded = ctx.runner.run(["ssh-add", "-l"])
    if loaded.ok:
        count = len([l for l in loaded.stdout.splitlines() if l.strip()])
        if count:
            ctx.add(Finding(UNCHECKED, "ssh", "ssh-agent",
                            f"ssh-agent holds {count} unlocked keys, usable by an agent without a "
                            f"passphrase.", "ssh-agent"))


def _known_hosts(path: Path) -> int:
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return 0
    hosts = {l.split()[0] for l in lines if l.strip() and not l.startswith("#") and l.split()}
    return len(hosts)


def _key_files(ssh_dir: Path) -> int:
    try:
        files = [p for p in ssh_dir.iterdir() if p.is_file()]
    except OSError:
        return 0
    return sum(1 for p in files if p.suffix == ".pem" or p.name in _KEY_NAMES
               or (p.suffix == "" and _looks_private(p)))


def _looks_private(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return b"PRIVATE KEY" in handle.read(64)
    except OSError:
        return False


def ssh_targets(history: str) -> Counter:
    """(user, host, key file name) for each ssh command in shell history.
    Nothing else from the history is kept."""
    seen: Counter = Counter()
    for line in history.splitlines()[-HISTORY_LINES:]:
        line = _PREFIX.sub("", line)
        if "ssh" not in line:
            continue
        for segment in re.split(r"&&|\|\||;|\|", line):
            try:
                tokens = shlex.split(segment)
            except ValueError:
                tokens = segment.split()
            while tokens and (tokens[0] in ("sudo", "command", "exec") or "=" in tokens[0]):
                tokens = tokens[1:]
            if tokens[:1] == ["timeout"] and len(tokens) > 2:
                tokens = tokens[2:]
            if tokens[:1] == ["sshpass"]:
                tokens = tokens[1:]
                while tokens and tokens[0] != "ssh":
                    tokens = tokens[2:] if tokens[0] in ("-p", "-f", "-d", "-P") else tokens[1:]
            if not tokens or tokens[0] != "ssh":
                continue
            target = _parse_ssh(tokens[1:])
            if target:
                seen[target] += 1
    return seen


def _parse_ssh(args: list[str]) -> tuple[str, str, str] | None:
    key, user, i = "", "", 0
    while i < len(args):
        arg = args[i]
        if arg.startswith("-") and len(arg) > 1:
            flag = arg[-1] if len(arg) == 2 else arg[1]
            value = args[i + 1] if len(arg) == 2 and i + 1 < len(args) else arg[2:]
            if flag == "i":
                key = Path(value).name
            elif flag == "l":
                user = value
            i += 2 if len(arg) == 2 and flag in _OPTS_WITH_ARG else 1
            continue
        host = arg
        if "@" in host:
            user, host = host.rsplit("@", 1)
        if not host or host.lower() in _NOT_SERVERS or not _HOSTLIKE.match(host) \
                or _FILELIKE.search(host):
            return None  # a typo or a variable, not a server
        return user, host, key
    return None


def _history(ctx: Context, config_aliases: set) -> None:
    seen: Counter = Counter()
    for name in HISTORY_FILES:
        try:
            seen += ssh_targets((ctx.home / name).read_text(errors="replace"))
        except OSError:
            continue
    by_host: dict[tuple[str, str], list] = {}
    for (user, host, key), count in seen.items():
        if host in config_aliases:
            continue  # reported from ~/.ssh/config
        entry = by_host.setdefault((user, host), [0, Counter()])
        entry[0] += count
        if key:
            entry[1][key] += count
    ranked = sorted(by_host.items(), key=lambda kv: -kv[1][0])
    for (user, host), (count, keys) in ranked[:MAX_HISTORY_HOSTS]:
        who = f"{user}@{host}" if user else host
        key = keys.most_common(1)[0][0] if keys else ""
        with_key = f" with key {key}" if key else ""
        times = "once" if count == 1 else f"{count} times"
        ctx.add(Finding(CAN_REACH, "ssh", who,
                        f"An agent can open a shell on {who}: you've done it {times}{with_key} "
                        f"(shell history).", "shell history",
                        environment_hint(host, key, user)))
    if len(ranked) > MAX_HISTORY_HOSTS:
        ctx.add(Finding(UNCHECKED, "ssh", "more history hosts",
                        f"Your shell history has ssh sessions to {len(ranked) - MAX_HISTORY_HOSTS} "
                        f"more host{'s' if len(ranked) - MAX_HISTORY_HOSTS > 1 else ''}.", "shell history"))
