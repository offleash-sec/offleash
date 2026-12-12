"""offleash: what could an AI coding agent started here change or delete?"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence, TextIO

from . import __version__, report
from .checks import agents, aws, envfiles, github, kube, repofiles, ssh, terraform
from .model import AGENT, CAN_DESTROY, CAN_REACH, UNCHECKED, Context, Finding
from .runner import NotAllowed, Runner


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="offleash",
        description="Show which systems an AI coding agent started in this folder "
                    "could change or delete. Read-only: it changes nothing.")
    p.add_argument("path", nargs="?", default=".", help="repo to check (default: here)")
    p.add_argument("--repo-only", action="store_true",
                   help="check only tracked files on disk in this repo (for CI or an untrusted repo); "
                        "does not read your home folder or shell env, and makes zero network calls")
    p.add_argument("--live", action="store_true",
                   help="ask remote systems read-only questions to confirm write/delete rights "
                        "(opt-in; prompts for confirmation first unless --yes is passed)")
    p.add_argument("--offline", action="store_true",
                   help="read local files only (this is the default)")
    p.add_argument("--dry-run", action="store_true",
                   help="print the read-only --live commands without running them")
    p.add_argument("--yes", "-y", action="store_true",
                   help="with --live, don't prompt before contacting remote systems")
    p.add_argument("--json", action="store_true", help="machine-readable JSON output")
    p.add_argument("--sarif", action="store_true", help="SARIF 2.1.0 output for GitHub Code Scanning")
    p.add_argument("--sarif-out", metavar="PATH",
                   help="also write SARIF 2.1.0 report to PATH in the same scan")
    p.add_argument("--fixes", action="store_true",
                   help="print copy-pasteable hardening snippets for findings "
                        "(still read-only: writes nothing)")
    p.add_argument("--strict", action="store_true",
                   help="exit 2 on CAN_REACH and AGENT findings as well as CAN_DESTROY")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--version", action="version", version=f"offleash {__version__}")
    return p


def scan(ctx: Context) -> list[str]:
    found = agents.scan(ctx)
    repofiles.scan_repo_risks(ctx)
    envfiles.scan(ctx)
    aws.scan(ctx)
    kube.scan(ctx)
    github.scan(ctx)
    ssh.scan(ctx)
    terraform.scan(ctx)
    return found


def run_live(ctx: Context, ask: bool) -> None:
    for target in ctx.live:
        if not ask:
            ctx.add(target.placeholder)
            continue
        try:
            results = target.run()
        except NotAllowed:
            raise  # a bug in offleash: never hide it
        except Exception as exc:  # a check must never crash the report
            results = [Finding(UNCHECKED, target.placeholder.system, target.placeholder.target,
                               f"Check failed ({type(exc).__name__}); {target.placeholder.message}",
                               target.placeholder.source, target.placeholder.environment)]
        ctx.add(*(results or [target.placeholder]))


def _exit_code(ctx: Context, strict: bool) -> int:
    fail_on = (CAN_DESTROY, CAN_REACH, AGENT) if strict else (CAN_DESTROY,)
    return 2 if any(f.severity in fail_on for f in ctx.findings) else 0


def _render(ctx: Context, found: Sequence[str], mode: str, args: argparse.Namespace,
            stdout: TextIO) -> str:
    if args.sarif:
        return report.as_sarif(ctx, found, mode)
    if args.json:
        return report.as_json(ctx, found, mode)
    return report.text(ctx, found, mode, color=not args.no_color and stdout.isatty(),
                       show_fixes=args.fixes)


def main(argv: Sequence[str] | None = None, stdin: TextIO | None = None,
         stdout: TextIO | None = None, runner: Runner | None = None,
         home: Path | None = None, env: dict | None = None) -> int:
    args = build_parser().parse_args(argv)
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    repo = Path(args.path)
    if not repo.is_dir():
        print(f"offleash: {repo} is not a folder", file=sys.stderr)
        return 1
    if args.repo_only or args.offline:
        mode = "offline"
    elif args.dry_run:
        mode = "dry-run"
    elif args.live:
        mode = "live"
    else:
        mode = "offline"
    runner = runner or Runner()
    runner.mode = mode
    if args.repo_only:
        ctx = Context.create(repo, runner, repo_only=True)
        found = repofiles.scan(ctx)
        print(_render(ctx, found, "repo-only", args, stdout), file=stdout)
        if args.sarif_out:
            Path(args.sarif_out).write_text(report.as_sarif(ctx, found, "repo-only"), encoding="utf-8")
        return _exit_code(ctx, args.strict)
    ctx = Context.create(repo, runner, home=home, env=env)
    found = scan(ctx)

    if mode == "live" and ctx.live and not args.yes:
        if not stdin.isatty():
            mode = runner.mode = "offline"
            print("offleash: not a terminal and no --yes, so no remote system was contacted.",
                  file=sys.stderr)
        else:
            print("offleash will ask these systems read-only questions:", file=sys.stderr)
            for target in ctx.live:
                print(f"  {target.label}", file=sys.stderr)
            print("Press Enter (or type y) to continue, anything else or Ctrl-C to stop.", file=sys.stderr)
            try:
                ans = stdin.readline()
            except KeyboardInterrupt:
                return 130
            if ans == "" or ans.strip().lower() not in ("", "y", "yes"):
                print("offleash: cancelled; no remote system was contacted.", file=sys.stderr)
                return 130
    run_live(ctx, ask=mode != "offline")

    print(_render(ctx, found, mode, args, stdout), file=stdout)
    if args.sarif_out:
        Path(args.sarif_out).write_text(report.as_sarif(ctx, found, mode), encoding="utf-8")
    return _exit_code(ctx, args.strict)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
