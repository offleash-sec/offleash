"""Credentials an agent inherits: .env files in the repo and the shell environment."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterator
from urllib.parse import quote

from .. import files
from ..creds import (DbUrl, Secret, environment_hint, find_tokens, is_local_host, parse_db_url)
from ..model import CAN_REACH, Context, Finding, LiveTarget
from . import aws, postgres

MAX_DEPTH = 3

_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*[=:]\s*(.*?)\s*$")


def env_files(repo: Path) -> Iterator[Path]:
    root_depth = len(repo.parts)
    for dirpath, dirnames, filenames in os.walk(repo):
        if len(Path(dirpath).parts) - root_depth >= MAX_DEPTH:
            dirnames[:] = []
        dirnames[:] = [d for d in dirnames if d not in files.SKIP_DIRS]
        for name in filenames:
            lower = name.lower()
            is_env = lower == ".env" or lower.startswith(".env.") or lower.endswith(".env") \
                or lower == ".envrc"
            if is_env and not files.EXAMPLE.search(name):
                yield Path(dirpath) / name


def parse_env(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = _LINE.match(line)
        if m:
            value = m.group(2)
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            out[m.group(1)] = value
    return out


def _pg_url_from_vars(values: dict[str, str]) -> DbUrl | None:
    """Synthesize a Postgres DbUrl when separate PGHOST/PGUSER/PGPASSWORD/PGDATABASE
    variables are used instead of a single DATABASE_URL."""
    host = (values.get("PGHOST") or "").strip()
    if not host or is_local_host(host) or "$" in host or "{" in host:
        return None
    user = (values.get("PGUSER") or "").strip()
    password = values.get("PGPASSWORD") or ""
    port = (values.get("PGPORT") or "").strip()
    database = (values.get("PGDATABASE") or "postgres").strip()
    sslmode = (values.get("PGSSLMODE") or "").strip()
    auth = ""
    if user or password:
        auth = f"{quote(user, safe='')}:{quote(password, safe='')}@" if password else f"{quote(user, safe='')}@"
    port_s = f":{port}" if port.isdigit() else ""
    qs = f"?sslmode={quote(sslmode, safe='')}" if sslmode else ""
    raw = f"postgres://{auth}{host}{port_s}/{quote(database, safe='')}{qs}"
    return parse_db_url(raw)


def scan(ctx: Context) -> None:
    seen_urls: set = set()
    sources: list[tuple[str, dict[str, str]]] = []
    for path in sorted(env_files(ctx.repo)):
        try:
            sources.append((ctx.display_path(path), parse_env(path.read_text(errors="replace"))))
        except OSError:
            continue
    sources.append(("your shell environment", ctx.env))

    for source, values in sources:
        for key, value in values.items():
            url = parse_db_url(value)
            # One database reached through two ports (e.g. a session and a
            # transaction pooler) is reported once.
            same_db = url and (url.scheme, url.host, url.user, url.database)
            if url and not is_local_host(url.host) and same_db not in seen_urls:
                seen_urls.add(same_db)
                _db(ctx, url, source, key)
            for kind, fp, description in find_tokens(value):
                if ("token", fp) in ctx.seen or kind == "aws-key":
                    continue
                ctx.seen.add(("token", fp))
                # Unverified regex tokens stay CAN_REACH in machine mode so ✗
                # remains strictly reserved for live-verified destructive rights.
                ctx.add(Finding(CAN_REACH, "token", f"{key} [{fp}]",
                                f"{key} holds {description}.", source,
                                "production" if kind.startswith("stripe") else "unknown",
                                rule=f"token.{kind}"))
        pg_var_url = _pg_url_from_vars(values)
        if pg_var_url:
            same_db = (pg_var_url.scheme, pg_var_url.host, pg_var_url.user, pg_var_url.database)
            if same_db not in seen_urls:
                seen_urls.add(same_db)
                _db(ctx, pg_var_url, source, "PGHOST")
        key_id, secret = values.get("AWS_ACCESS_KEY_ID"), values.get("AWS_SECRET_ACCESS_KEY")
        if key_id and secret and source != "your shell environment":
            aws.schedule_keys(ctx, Secret(key_id), Secret(secret),
                              values.get("AWS_SESSION_TOKEN"), source)


def _db(ctx: Context, url: DbUrl, source: str, key: str) -> None:
    env = environment_hint(url.host, url.database, key, source)
    placeholder = Finding(CAN_REACH, url.scheme, url.display,
                          f"An agent can connect to {url.display} using {key} "
                          f"(write rights not verified).", source, env)
    if url.scheme == "postgres":
        ctx.live.append(LiveTarget(f"postgres  {url.display}  (2 catalog queries in a read-only transaction)",
                                   lambda: postgres.check(ctx, url, source, env), placeholder))
    else:
        placeholder.message = (f"An agent can connect to {url.display} using {key} "
                               f"(this version verifies write rights for Postgres only).")
        ctx.add(placeholder)
