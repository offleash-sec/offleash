"""A throwaway home folder, repo and fake CLIs for each test."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
from pathlib import Path

from offleash.cli import main
from offleash.runner import Runner

from .fakepg import FakePostgres

FAKE_SOURCE = (Path(__file__).parent / "fakebin" / "fake.py").read_text()
TOOLS = ("aws", "kubectl", "gh", "git", "ssh-add")


class TTY(io.StringIO):
    def isatty(self) -> bool:
        return True


class Sandbox:
    def __init__(self, tools: tuple[str, ...] = TOOLS) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.home = root / "home"
        self.repo = root / "repo"
        self.bin = root / "bin"
        for d in (self.home, self.repo, self.bin):
            d.mkdir()
        self.log = root / "calls.jsonl"
        self.log.touch()
        self.responses: list[list] = []
        self.pg: FakePostgres | None = None
        for tool in tools:
            path = self.bin / tool
            path.write_text(f"#!{sys.executable}\n" + FAKE_SOURCE)
            path.chmod(0o755)

    def close(self) -> None:
        if self.pg:
            self.pg.close()
        self._tmp.cleanup()

    def postgres(self, role: list[str] | None = None, tables: list[str] | None = None,
                 password: str | None = None, error: str | None = None) -> FakePostgres:
        answers = {}
        if role:
            answers["from pg_roles"] = [role]
        if tables:
            answers["count(*) filter"] = [tables]
        self.pg = FakePostgres(answers, password=password, error=error)
        return self.pg

    def write(self, relative: str, content: str, base: Path | None = None) -> Path:
        path = (base or self.repo) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        return path

    def respond(self, needle: str, stdout: str | dict | list, code: int = 0) -> None:
        if not isinstance(stdout, str):
            stdout = json.dumps(stdout)
        self.responses.append([needle, stdout, code])

    def runner(self) -> Runner:
        os.environ["FAKE_LOG"] = str(self.log)
        os.environ["FAKE_RESPONSES"] = json.dumps(self.responses)
        runner = Runner(path=str(self.bin))
        if self.pg:
            port = self.pg.port
            runner.pg_address = lambda host, _port: ("127.0.0.1", port)
        else:  # never let a test reach a real database
            runner.pg_address = lambda host, _port: ("127.0.0.1", 9)
        return runner

    def run(self, *args: str, env: dict | None = None, tty: bool = True) -> tuple[int, str]:
        out = io.StringIO()
        stdin = TTY("\n") if tty else io.StringIO("")
        code = main([str(self.repo), "--no-color", *args], stdin=stdin, stdout=out,
                     runner=self.runner(), home=self.home, env=env or {})
        return code, out.getvalue()

    def report(self, *args: str, **kw) -> dict:
        code, out = self.run("--json", *args, **kw)
        data = json.loads(out)
        data["exit"] = code
        return data

    def calls(self) -> list[dict]:
        return [json.loads(l) for l in self.log.read_text().splitlines() if l.strip()]


def messages(report: dict, severity: str | None = None) -> list[str]:
    return [f["message"] for f in report["findings"]
            if severity is None or f["severity"] == severity]
