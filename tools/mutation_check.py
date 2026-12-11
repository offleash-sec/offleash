"""Mutation check for the safety guarantees.

Each entry removes one protection from the source, runs the test that should
guard it, and restores the file. Every line should print CAUGHT.
Run from the repository root: python3 tools/mutation_check.py
"""
import pathlib
import subprocess
import sys

MUTATIONS = [
    ("postgres transaction not read-only", "offleash/pgwire.py",
     'return f"BEGIN READ ONLY; {query}; ROLLBACK"', 'return query',
     "tests.test_safety.SecretsNeverLeak.test_postgres_queries_are_read_only_and_fixed"),
    ("postgres any query name", "offleash/runner.py",
     'raise NotAllowed(f"postgres query {query_name!r}")', 'return Result(ok=False)',
     "tests.test_safety.SecretsNeverLeak.test_unknown_postgres_query_is_refused"),
    ("cleartext password without TLS", "offleash/pgwire.py",
     'raise PgError("server asked for a cleartext password without TLS; refused")', 'pass',
     "tests.test_checks.PgWireTests.test_cleartext_password_is_never_sent_without_tls"),
    ("verify-ca skips cert verify", "offleash/pgwire.py",
     'elif sslmode == "verify-ca":', 'elif False:',
     "tests.test_checks.PgWireTests.test_verify_ca_enables_cert_verification"),
    ("display shows password", "offleash/creds.py",
     'return f"{self.scheme}://{user}{self.host}{port}{db}"', 'return self.secret.reveal()',
     "tests.test_safety.SecretsNeverLeak.test_text_json_and_sarif_reports_are_masked"),
    ("allow-rule command unmasked", "offleash/checks/agents.py",
     'scrub_command(risks[label][0], 40)', 'risks[label][0][:40]',
     "tests.test_safety.SecretsNeverLeak.test_text_json_and_sarif_reports_are_masked"),
    ("hook command unmasked", "offleash/checks/agents.py",
     'scrub_command(c, 50)', 'c[:50]',
     "tests.test_safety.SecretsNeverLeak.test_text_json_and_sarif_reports_are_masked"),
    ("gh api flags allowed", "offleash/runner.py",
     'raise NotAllowed("gh api accepts only a single GET endpoint path")', 'pass',
     "tests.test_safety.OnlyTheRunnerRunsPrograms.test_write_commands_are_refused"),
    ("kubectl impersonation allowed", "offleash/runner.py",
     'raise NotAllowed("kubectl impersonation")', 'pass',
     "tests.test_safety.OnlyTheRunnerRunsPrograms.test_write_commands_are_refused"),
    ("default runs live network", "offleash/cli.py",
     '    elif args.live:\n        mode = "live"\n    else:\n        mode = "offline"',
     '    elif args.live:\n        mode = "live"\n    else:\n        mode = "live"',
     "tests.test_safety.NothingRemoteWithoutConsent.test_default_is_offline_and_contacts_nothing"),
    ("offline runs network", "offleash/runner.py",
     'if kind == NETWORK and self.mode == "offline":', 'if False:',
     "tests.test_safety.NothingRemoteWithoutConsent.test_offline_runner_refuses_network_even_if_asked_directly"),
    ("dry-run runs network", "offleash/runner.py",
     'if kind == NETWORK and self.mode == "dry-run":', 'if False:',
     "tests.test_safety.NothingRemoteWithoutConsent.test_dry_run_lists_commands_but_runs_none"),
    ("non-tty live asks anyway", "offleash/cli.py",
     'mode = runner.mode = "offline"', 'pass',
     "tests.test_safety.NothingRemoteWithoutConsent.test_live_without_terminal_and_no_yes_means_offline"),
    ("NotAllowed swallowed", "offleash/cli.py",
     'raise  # a bug in offleash: never hide it', 'results = []',
     "tests.test_safety.OnlyTheRunnerRunsPrograms.test_a_disallowed_call_crashes_instead_of_being_hidden"),
    ("repo-only follows symlinks", "offleash/files.py",
     '    if path.is_symlink():\n        return False\n    try:\n        return path.resolve().is_relative_to(repo_resolved)',
     '    return True\n    try:\n        return True',
     "tests.test_safety.SecretsNeverLeak.test_repo_only_rejects_symlinks_outside_repo"),
    ("history leaks other text", "offleash/checks/ssh.py",
     'value = args[i + 1] if len(arg) == 2 and i + 1 < len(args) else arg[2:]', 'value = " ".join(args)',
     "tests.test_checks.ShellHistoryTests.test_hosts_from_history_without_leaking_other_commands"),
    ("connection failure reported safe", "offleash/checks/postgres.py",
     'return [finding(UNCHECKED, f"Couldn\'t connect to {url.display}: {reason_text}")]', 'return [finding(SAFE, "x")]',
     "tests.test_checks.PostgresTests.test_connection_failure_is_unchecked_not_safe"),
    ("repo-only asks the network", "offleash/cli.py",
     'if args.repo_only or args.offline:', 'if args.offline:',
     "tests.test_checks.RepoOnlyTests.test_repo_only_runner_is_offline"),
    ("repo-only reads home", "offleash/model.py",
     'if repo_only:  # nothing from this machine may leak into a repo report', 'if False:',
     "tests.test_checks.RepoOnlyTests.test_repo_only_context_has_no_home_and_no_environment"),
    ("command secret printed", "offleash/checks/agents.py",
     'written into it in plain text [{fp}].",', 'written into it in plain text [{value}].",',
     "tests.test_checks.RepoOnlyTests.test_password_written_into_an_allowed_command"),
    ("placeholder filter off", "offleash/creds.py",
     '    if not token or _PLACEHOLDER.search(token):\n        return False', '    if False:\n        return False',
     "tests.test_checks.RepoOnlyTests.test_high_entropy_placeholders_and_placeholder_passwords"),
    ("placeholder db password accepted", "offleash/creds.py",
     'password.lower() in _PLACEHOLDER_PASSWORDS or', 'False or',
     "tests.test_checks.RepoOnlyTests.test_high_entropy_placeholders_and_placeholder_passwords"),
]

bad = 0
for name, path, old, new, test in MUTATIONS:
    p = pathlib.Path(path)
    orig = p.read_text()
    assert orig.count(old) == 1, (name, orig.count(old))
    p.write_text(orig.replace(old, new))
    try:
        r = subprocess.run([sys.executable, "-B", "-m", "unittest", test], capture_output=True, text=True)
    finally:
        p.write_text(orig)
    caught = r.returncode != 0
    bad += not caught
    print(("CAUGHT " if caught else "MISSED ") + name)
sys.exit(bad)
