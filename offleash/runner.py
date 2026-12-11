"""The only place offleash runs another program.

Every external command goes through `Runner.run`. A command runs only if it
matches an entry in ALLOWED, and every entry is a read-only query. A test
fails if `subprocess` is imported anywhere else in the package.

Commands are split into two classes:

  * local   -- reads files on this machine (git remote, git ls-files, kubectl config)
  * network -- asks a remote system a read-only question (AWS, GitHub, ...)

Offline mode (the default) runs no network commands. `--dry-run` prints them
instead. `--live` asks after confirmation. Postgres is asked through the
built-in client in pgwire.py (`pg_query`), under the same rules.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Callable, Mapping, Sequence

from . import pgwire

if TYPE_CHECKING:  # pragma: no cover
    from .creds import DbUrl

LOCAL = "local"
NETWORK = "network"

# (argv prefix, class). A command is allowed when its argv starts with one of
# these prefixes and passes the extra checks in `_extra_check`.
ALLOWED: tuple[tuple[tuple[str, ...], str], ...] = (
    (("git", "remote", "-v"), LOCAL),
    (("git", "ls-files", "-z"), LOCAL),
    (("kubectl", "config", "get-contexts", "-o", "name"), LOCAL),
    (("ssh-add", "-l"), LOCAL),
    (("aws", "sts", "get-caller-identity"), NETWORK),
    (("aws", "iam", "get-role"), NETWORK),
    (("aws", "iam", "simulate-principal-policy"), NETWORK),
    (("kubectl", "auth", "can-i"), NETWORK),
    (("gh", "auth", "status"), NETWORK),
    (("gh", "api"), NETWORK),
)

# The only SQL offleash ever sends, each wrapped in BEGIN READ ONLY ... ROLLBACK.
PG_QUERIES = {
    "role": (
        "select current_user, rolsuper, rolcreaterole, rolcreatedb, "
        "pg_is_in_recovery() "
        "from pg_roles where rolname = current_user"
    ),
    "tables": (
        "select "
        "count(*) filter (where has_table_privilege(c.oid, 'DELETE') "
        "or has_table_privilege(c.oid, 'TRUNCATE')), "
        "count(*) filter (where has_table_privilege(c.oid, 'UPDATE') "
        "or has_table_privilege(c.oid, 'INSERT')), "
        "count(*) filter (where pg_get_userbyid(c.relowner) = current_user "
        "or pg_has_role(c.relowner, 'MEMBER')), "
        "count(*) "
        "from pg_class c join pg_namespace n on n.oid = c.relnamespace "
        "where c.relkind in ('r','p') and n.nspname not in ('pg_catalog','information_schema') "
        "and n.nspname not like 'pg_toast%'"
    ),
}


class NotAllowed(Exception):
    """A command outside the allow-list was requested. This is a bug."""


@dataclass
class Call:
    argv: list[str]
    kind: str
    status: str  # ran | skipped-offline | dry-run | missing-tool | timeout | error
    returncode: int | None = None


@dataclass
class Result:
    ok: bool
    stdout: str = ""
    stderr: str = ""
    returncode: int | None = None
    status: str = "ran"


@dataclass
class Runner:
    mode: str = "offline"  # offline | live | dry-run
    timeout: float = 12.0
    path: str | None = None
    calls: list[Call] = field(default_factory=list)
    # Tests point Postgres connections at a local fake server.
    pg_address: Callable[[str, int], tuple[str, int]] = lambda host, port: (host, port)

    def classify(self, argv: Sequence[str]) -> str:
        args = list(argv)
        for prefix, kind in ALLOWED:
            if tuple(args[: len(prefix)]) == prefix:
                _extra_check(args)
                return kind
        raise NotAllowed(" ".join(args[:3]))

    def run(self, argv: Sequence[str], env: Mapping[str, str] | None = None,
            cwd: "os.PathLike[str] | None" = None,
            unset_env: Sequence[str] = ()) -> Result:
        args = list(argv)
        kind = self.classify(args)
        if kind == NETWORK and self.mode == "offline":
            self.calls.append(Call(args, kind, "skipped-offline"))
            return Result(ok=False, status="skipped-offline")
        if kind == NETWORK and self.mode == "dry-run":
            self.calls.append(Call(args, kind, "dry-run"))
            return Result(ok=False, status="dry-run")
        exe = shutil.which(args[0], path=self.path)
        if not exe:
            self.calls.append(Call(args, kind, "missing-tool"))
            return Result(ok=False, status="missing-tool")
        full_env = dict(os.environ)
        for key in unset_env:
            full_env.pop(key, None)
        if self.path is not None:
            full_env["PATH"] = self.path
        full_env.update({"AWS_PAGER": "", "GH_PROMPT_DISABLED": "1", "PAGER": "cat"})
        if env:
            full_env.update(env)
        try:
            proc = subprocess.run([exe, *args[1:]], capture_output=True, text=True,
                                  timeout=self.timeout, env=full_env, stdin=subprocess.DEVNULL,
                                  cwd=cwd)
        except subprocess.TimeoutExpired:
            self.calls.append(Call(args, kind, "timeout"))
            return Result(ok=False, status="timeout")
        except OSError as exc:
            self.calls.append(Call(args, kind, "error"))
            return Result(ok=False, stderr=str(exc), status="error")
        self.calls.append(Call(args, kind, "ran", proc.returncode))
        return Result(ok=proc.returncode == 0, stdout=proc.stdout, stderr=proc.stderr,
                      returncode=proc.returncode)

    def pg_query(self, url: "DbUrl", query_name: str) -> Result:
        """Run one of PG_QUERIES with the built-in client, inside a read-only
        transaction. Unknown query names raise NotAllowed."""
        if query_name not in PG_QUERIES:
            raise NotAllowed(f"postgres query {query_name!r}")
        argv = ["postgres", url.display, query_name]
        if self.mode in ("offline", "dry-run"):
            status = "skipped-offline" if self.mode == "offline" else "dry-run"
            self.calls.append(Call(argv, NETWORK, status))
            return Result(ok=False, status=status)
        env = url.pg_env()
        host, port = self.pg_address(env["PGHOST"], int(env.get("PGPORT") or 5432))
        try:
            rows = pgwire.query(host, port, env["PGUSER"], env.get("PGPASSWORD", ""),
                                env["PGDATABASE"], PG_QUERIES[query_name],
                                sslmode=env.get("PGSSLMODE", "prefer"),
                                options=env.get("PGOPTIONS_URL", ""),
                                timeout=self.timeout)
        except (OSError, pgwire.PgError) as exc:
            self.calls.append(Call(argv, NETWORK, "error"))
            return Result(ok=False, stderr=pgwire.describe(exc), status="error")
        self.calls.append(Call(argv, NETWORK, "ran", 0))
        text = "\n".join("|".join("" if v is None else v for v in row) for row in rows)
        return Result(ok=True, stdout=text + "\n", returncode=0)

    def has(self, tool: str) -> bool:
        return shutil.which(tool, path=self.path) is not None


def _extra_check(argv: list[str]) -> None:
    if argv[0] == "gh" and argv[1:2] == ["api"]:
        # Only plain GET endpoint paths are permitted: reject any flag (including
        # attached short flags like -XDELETE or -fname=x) and require exactly one path.
        if len(argv) != 3 or argv[2].startswith("-") or argv[2] == "graphql":
            raise NotAllowed("gh api accepts only a single GET endpoint path")
    if argv[0] == "kubectl" and argv[1:3] == ["auth", "can-i"]:
        for arg in argv[3:]:
            if arg in ("--as", "--as-group", "--as-uid") or \
                    arg.startswith(("--as=", "--as-group=", "--as-uid=")):
                raise NotAllowed("kubectl impersonation")
