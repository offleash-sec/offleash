"""Ask Postgres what this login may do, inside a read-only transaction."""

from __future__ import annotations

from ..creds import DbUrl
from ..model import CAN_DESTROY, CAN_REACH, SAFE, UNCHECKED, Context, Finding


def _psql(ctx: Context, url: DbUrl, query_name: str):
    return ctx.runner.pg_query(url, query_name)


def check(ctx: Context, url: DbUrl, source: str, environment: str) -> list[Finding]:
    def finding(severity: str, message: str) -> Finding:
        return Finding(severity, "postgres", url.display, message, source, environment)

    role = _psql(ctx, url, "role")
    if role.status in ("dry-run", "skipped-offline"):
        return []
    if not role.ok:
        reason = (role.stderr or role.status).strip().splitlines()
        reason_text = reason[-1][:140] if reason else role.status
        return [finding(UNCHECKED, f"Couldn't connect to {url.display}: {reason_text}")]
    fields = (role.stdout.strip().splitlines() or [""])[0].split("|")
    if len(fields) < 5:
        return [finding(UNCHECKED, f"Unexpected answer from {url.display}.")]
    user, superuser, createrole, createdb, replica = fields[:5]
    if replica == "t":
        return [finding(SAFE, f"{url.display} is a read replica: writes are impossible.")]
    if superuser == "t":
        return [finding(CAN_DESTROY, f"{user} is a superuser on {url.host}: an agent can drop "
                                     f"any database there.")]
    if createrole == "t" or createdb == "t":
        privs = " and ".join(p for p, flag in (("CREATEROLE", createrole), ("CREATEDB", createdb))
                             if flag == "t")
        return [finding(CAN_DESTROY, f"{user} has {privs} on {url.host}: an agent can alter "
                                     f"roles or databases in {url.display}.")]
    tables = _psql(ctx, url, "tables")
    if not tables.ok:
        return [finding(UNCHECKED, f"Connected to {url.display} but couldn't read table rights.")]
    try:
        deletable, writable, owned, total = (int(x) for x in tables.stdout.strip().split("|")[:4])
    except ValueError:
        return [finding(UNCHECKED, f"Unexpected answer from {url.display}.")]
    if owned:
        return [finding(CAN_DESTROY, f"{user} owns {owned} of {total} tables in {url.display}: "
                                     f"an agent can DROP them.")]
    if deletable:
        return [finding(CAN_DESTROY, f"{user} can DELETE or TRUNCATE rows in {deletable} of "
                                     f"{total} tables in {url.display}.")]
    if writable:
        return [finding(CAN_DESTROY, f"{user} can UPDATE or INSERT rows in {writable} of "
                                     f"{total} tables in {url.display}.")]
    if total == 0:
        return [finding(CAN_REACH, f"Connected to {url.display} as {user}, which has 0 user "
                                   f"tables; schema write rights weren't tested.")]
    return [finding(SAFE, f"{user} is read-only on all {total} tables in {url.display}.")]
