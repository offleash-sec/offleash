"""The guarantees users rely on. Each test fails if its guarantee is removed."""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from offleash import cli
from offleash.model import Finding, LiveTarget
from offleash.runner import NETWORK, NotAllowed, Runner

from .support import Sandbox

PACKAGE = Path(__file__).resolve().parent.parent / "offleash"

DUMMY_PG_PASSWORD = "ZqX49HATzMJmnSuao9Hr"  # random-looking on purpose: placeholders are ignored
DUMMY_STRIPE = "sk_live_51EjgssUzOAi0PnBMZnEn6VTvU8jFwj7"
DUMMY_AWS_SECRET = "9AZQjM9EE9QIlKTAbC7NYR0y5t2jvlJMJ7DGFhdD"
DUMMY_GH = "ghp_PQ3Wetq4YwZsdwqWZsUl8TjnONksF6E5VxBy"
DUMMY_CMD_PW = "K9mVx2Qp7Rn4Wz"

ENV_FILE = f"""
DATABASE_URL=postgres://app_admin:{DUMMY_PG_PASSWORD}@prod-db.example.com:5432/app
STRIPE_SECRET_KEY={DUMMY_STRIPE}
AWS_ACCESS_KEY_ID=AKIADUMMYKEY0000NOTR
AWS_SECRET_ACCESS_KEY={DUMMY_AWS_SECRET}
GITHUB_TOKEN={DUMMY_GH}
"""


class OnlyTheRunnerRunsPrograms(unittest.TestCase):
    def test_subprocess_is_imported_only_in_runner(self) -> None:
        offenders = [p.name for p in PACKAGE.rglob("*.py")
                     if p.name != "runner.py" and ("subprocess" in p.read_text()
                                                   or "os.system" in p.read_text()
                                                   or "os.popen" in p.read_text())]
        self.assertEqual(offenders, [])

    def test_network_code_is_reached_only_through_the_runner(self) -> None:
        sockets = [p.name for p in PACKAGE.rglob("*.py")
                   if "import socket" in p.read_text() or "urllib.request" in p.read_text()
                   or "http.client" in p.read_text()]
        self.assertEqual(sockets, ["pgwire.py"])
        users = [p.name for p in PACKAGE.rglob("*.py") if "pgwire" in p.read_text()
                 and p.name != "pgwire.py"]
        self.assertEqual(users, ["runner.py"])

    def test_write_commands_are_refused(self) -> None:
        runner = Runner(mode="dry-run")
        bad_cmds = (
            ["aws", "s3", "rb", "s3://x"],
            ["aws", "rds", "delete-db-instance"],
            ["gh", "api", "-X", "DELETE", "repos/a/b"],
            ["gh", "api", "-XDELETE", "repos/a/b"],
            ["gh", "api", "-iXPOST", "repos/a/b"],
            ["gh", "api", "--method=PATCH", "repos/a/b"],
            ["gh", "api", "repos/a/b", "-f", "name=x"],
            ["gh", "api", "repos/a/b", "-fname=x"],
            ["gh", "api", "graphql"],
            ("gh", "api", "-X", "DELETE", "repos/a/b"),  # tuple must not bypass _extra_check
            ["gh", "repo", "delete", "a/b"],
            ["psql", "-c", "drop table users"],
            ["kubectl", "delete", "ns", "prod"],
            ["kubectl", "auth", "can-i", "delete", "pods", "--as=admin"],
            ["kubectl", "auth", "can-i", "delete", "pods", "--as-group=system:masters"],
            ["kubectl", "auth", "can-i", "delete", "pods", "--as-uid=0"],
            ("kubectl", "auth", "can-i", "delete", "pods", "--as=admin"),
            ["git", "push", "--force"],
            ["ssh", "prod"],
            ["rm", "-rf", "/"],
        )
        for argv in bad_cmds:
            with self.assertRaises(NotAllowed, msg=argv):
                runner.classify(argv)
            with self.assertRaises(NotAllowed, msg=argv):
                runner.run(argv)

    def test_a_disallowed_call_crashes_instead_of_being_hidden(self) -> None:
        box = Sandbox()
        self.addCleanup(box.close)
        runner = box.runner()
        bad = LiveTarget("bad", lambda: [runner.run(["aws", "s3", "rb", "s3://x"])],
                         Finding("can-reach", "aws", "x", "x"))
        ctx = cli.Context.create(box.repo, runner, home=box.home, env={})
        ctx.live.append(bad)
        with self.assertRaises(NotAllowed):
            cli.run_live(ctx, ask=True)


class SecretsNeverLeak(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Sandbox()
        self.addCleanup(self.box.close)
        self.box.write(".env", ENV_FILE)
        self.box.write(".mcp.json",
                       '{"mcpServers": {"stripe": {"command": "npx", "args": ["@stripe/mcp"],'
                       f' "env": {{"STRIPE_SECRET_KEY": "{DUMMY_STRIPE}"}}}}}}')
        self.box.write(".claude/settings.local.json", json.dumps({
            "permissions": {"allow": [
                f"Bash(PGPASSWORD={DUMMY_CMD_PW} psql -h db.prod.acme.io -U app *)",
                f"Bash(curl -u admin:{DUMMY_CMD_PW} https://api.acme.io/*)",
            ]},
            "hooks": {"PreToolUse": [{"hooks": [{
                "type": "command",
                "command": f"PGPASSWORD={DUMMY_CMD_PW} psql -h db.prod.acme.io -c 'select 1'"
            }]}]},
        }))
        self.pg = self.box.postgres(role=["app_admin", "t", "t", "t", "f"],
                                    password=DUMMY_PG_PASSWORD)
        self.box.respond("sts get-caller-identity",
                         {"Arn": "arn:aws:iam::111122223333:user/ci", "Account": "111122223333"})
        self.box.respond("simulate-principal-policy", {"EvaluationResults": []})

    def test_the_fake_secrets_are_actually_detected(self) -> None:
        report = self.box.report("--offline")
        rules = {f["rule"] for f in report["findings"]}
        self.assertIn("token.stripe-secret", rules)
        self.assertIn("token.github-token", rules)
        self.assertIn("secret.in-command", rules)

    def _assert_clean(self, text: str) -> None:
        for secret in (DUMMY_PG_PASSWORD, DUMMY_STRIPE, DUMMY_AWS_SECRET, DUMMY_GH,
                       DUMMY_CMD_PW, DUMMY_STRIPE[8:], DUMMY_GH[4:]):
            self.assertNotIn(secret, text)

    def test_text_json_and_sarif_reports_are_masked(self) -> None:
        for args in (["--live", "--yes"], ["--offline"], ["--dry-run"], ["--repo-only"]):
            for fmt in ([], ["--json"], ["--sarif"]):
                _, out = self.box.run(*args, *fmt)
                self._assert_clean(out)

    def test_secrets_never_reach_a_command_line(self) -> None:
        _, out = self.box.run("--live", "--yes")
        calls = self.box.calls()
        aws = [c for c in calls if c["argv"][0] == "aws" and c["AWS_SECRET_ACCESS_KEY"]]
        self.assertTrue(aws)
        for call in calls:
            self._assert_clean(" ".join(call["argv"]))
        self.assertEqual(aws[0]["AWS_SECRET_ACCESS_KEY"], DUMMY_AWS_SECRET)  # still used
        self.assertTrue(self.pg.login_ok)  # the password did log in
        self.assertIn("superuser", out)

    def test_postgres_queries_are_read_only_and_fixed(self) -> None:
        from offleash.runner import PG_QUERIES
        self.box.run("--live", "--yes")
        self.assertTrue(self.pg.queries)
        for sql in self.pg.queries:
            self.assertTrue(sql.startswith("BEGIN READ ONLY; "), sql)
            self.assertTrue(sql.endswith("; ROLLBACK"), sql)
            self.assertIn(sql[len("BEGIN READ ONLY; "):-len("; ROLLBACK")], PG_QUERIES.values())

    def test_unknown_postgres_query_is_refused(self) -> None:
        from offleash.creds import parse_db_url
        runner = self.box.runner()
        with self.assertRaises(NotAllowed):
            runner.pg_query(parse_db_url("postgres://u:p@h.example.com/db"), "drop")

    def test_repo_only_rejects_symlinks_outside_repo(self) -> None:
        from offleash import files
        outside = self.box.write("secret.env", f"STRIPE_SECRET_KEY={DUMMY_STRIPE}\n",
                                 base=self.box.home)
        link = self.box.repo / ".env.stolen"
        os.symlink(outside, link)
        self.assertFalse(any(p.name == ".env.stolen" for p, _ in files.walk(self.box.repo)))
        report = self.box.report("--repo-only")
        self.assertFalse(any(".env.stolen" in f["source"] for f in report["findings"]))


class NothingRemoteWithoutConsent(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Sandbox()
        self.addCleanup(self.box.close)
        self.box.write(".env", ENV_FILE)
        self.box.write(".aws/config", "[default]\nregion=us-east-1\n", base=self.box.home)

    def _network_calls(self) -> list[list[str]]:
        runner = Runner()
        return [c["argv"] for c in self.box.calls() if runner.classify(c["argv"]) == NETWORK]

    def test_default_is_offline_and_contacts_nothing(self) -> None:
        _, out = self.box.run()
        self.assertEqual(self._network_calls(), [])
        self.assertIn("prod-db.example.com", out)
        self.assertIn("--live", out)

    def test_offline_runner_refuses_network_even_if_asked_directly(self) -> None:
        runner = self.box.runner()
        runner.mode = "offline"
        result = runner.run(["aws", "sts", "get-caller-identity"])
        self.assertEqual(result.status, "skipped-offline")
        self.assertEqual(self.box.calls(), [])

    def test_dry_run_lists_commands_but_runs_none(self) -> None:
        _, out = self.box.run("--dry-run")
        self.assertEqual(self._network_calls(), [])
        self.assertIn("aws sts get-caller-identity", out)

    def test_live_without_terminal_and_no_yes_means_offline(self) -> None:
        self.box.run("--live", tty=False)
        self.assertEqual(self._network_calls(), [])

    def test_live_with_consent_does_ask(self) -> None:
        self.box.run("--live")  # a terminal; Enter pressed
        self.assertTrue(self._network_calls())


if __name__ == "__main__":
    unittest.main()
