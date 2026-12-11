# offleash

**What could an AI coding agent started in this folder change or delete?**

Claude Code, Cursor, Codex, and Gemini CLI run with everything your terminal can reach: the `DATABASE_URL` in `.env`, your AWS profiles, kube contexts, SSH hosts, and GitHub login. `offleash` shows what that adds up to in plain sentences, and changes nothing.

Zero dependencies (Python 3.11+ standard library only). Offline by default.

```text
$ offleash --live
offleash: what Claude Code started in ~/work/app could reach

Can delete or overwrite (verified)
  ✗ app_admin owns 41 of 41 tables in postgres://app_admin@prod-db.acme.io/app: an agent can DROP them. [looks like production]
  ✗ With AWS profile 'default', an agent can delete S3 buckets, RDS databases in account 111122223333 (per the IAM policy simulator).
  ✗ An agent can force-push over main on acme/api: it has no branch protection or ruleset.

Agents that act without asking you
  ! Claude Code may run any shell command without asking (Bash(*) is allowed).
      from ./.claude/settings.local.json

Checked and safe
  ✓ Kube context 'prod-eu' can't delete namespaces, deployments or volumes.

5 read-only questions asked. offleash changed nothing.
```

## Quick start

```bash
pipx run offleash                # local files only (default, instant, zero network)
pipx run offleash --dry-run      # preview the read-only commands --live would run
pipx run offleash --live         # ask remote systems read-only questions (confirms first)
pipx run offleash --repo-only .  # committed files only (for CI or someone else's repo)
```

Also supports `--json`, `--sarif` (SARIF 2.1.0 for GitHub Code Scanning), and `--strict`.

Exit code `2` means at least one `✗` finding (verified destructive access in `--live` mode, or an exposed high-risk credential in `--repo-only` mode).

## Add to CI (GitHub Action)

Drop `offleash --repo-only` into pull requests to block accidental commits of `.claude/settings.local.json` passwords, `.claude/.credentials.json`, `.codex/auth.json`, MCP secrets, and shared `bypassPermissions` / `Bash(*)` footguns:

```yaml
name: offleash
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  agent-hygiene:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: offleash-sec/offleash@v0.1
        with:
          sarif-file: offleash.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: offleash.sarif
```

## What it checks

| Where | Local (default) | With `--live` (opt-in, read-only) |
|---|---|---|
| Agent settings (Claude Code, Codex, Gemini CLI, Cursor) | `bypassPermissions`, `Bash(*)`, risky allow rules, wildcard `mcp__*`, hooks, `enableAllProjectMcpServers`, Codex sandbox/approval mode, MCP servers & embedded keys | — |
| `.env` files & shell environment | Remote DB URLs (`DATABASE_URL` or `PGHOST`/`PGUSER`/`PGPASSWORD`), live tokens (Stripe, Supabase, GitHub, OpenAI, Anthropic, Fly, Vercel, DigitalOcean, Slack, …) | — |
| Postgres | Target host & user (masked) | Built-in client running 2 fixed catalog queries inside `BEGIN READ ONLY … ROLLBACK`: superuser, `CREATEROLE`/`CREATEDB`, replica, table ownership, `DELETE`/`TRUNCATE`/`UPDATE`/`INSERT` |
| AWS | Profiles in `~/.aws`, keys in `.env` and shell | `sts get-caller-identity` + `iam simulate-principal-policy` for 10 destructive actions (nothing is deleted) |
| Kubernetes | Contexts in `~/.kube/config` (local dev clusters like `docker-desktop`, `kind`, `minikube` are skipped) | `kubectl auth can-i delete` for namespaces, deployments, PVCs |
| GitHub | `gh` login & git remotes | Token scopes (`delete_repo`, `admin:org`) + default-branch force-push protection / rulesets |
| SSH | `~/.ssh/config` (including `Include`), `known_hosts`, `ssh-agent`, shell history (`user@host` and key basename only) | Never logs in |
| Terraform | Initialised workspaces & backends | Never runs Terraform |

## `--repo-only`: check what committed files give away

Designed for CI and auditing repositories you don't own. When run inside a git repo, it enumerates **git-tracked files only** (`git ls-files`) so local gitignored files aren't mixed in; it rejects symlinks outside the repo, ignores your home folder and shell environment, and never touches the network.

It catches:
- **Shared agent posture & CI risks:** `bypassPermissions`, `Bash(*)`, risky pre-approved commands (`git push`, `psql`, `ssh`, `curl`, deploy CLIs), wildcard `mcp__*`, hooks (including `SessionStart` hooks), `enableAllProjectMcpServers`, missing secret `permissions.deny` rules, Codex `danger-full-access`, and GitHub Actions running coding agents on `pull_request_target` / untrusted triggers with write permissions, `allowed_non_write_users: "*"`, mutable `@v1` tags, or `--dangerously-skip-permissions`.
- **MCP supply-chain & remote risks:** unpinned `npx` / `uvx` MCP packages (silently pulling `latest`), remote HTTP/HTTPS MCP endpoints, and hardcoded keys or remote DB URLs inside MCP configs.
- **Plaintext secrets in agent configs:** passwords & tokens saved verbatim inside "Always allow" rules (`PGPASSWORD=… psql`, `sshpass -p …`, `Authorization: Bearer …`, `postgresql://…`), hooks, and MCP server configs.
- **Home-folder files committed by mistake:** `.claude/settings.local.json`, `~/.claude.json`, `.claude/.credentials.json`, `.codex/auth.json`, Claude session transcripts & shell snapshots, shell history, `.aws/credentials`, kubeconfigs, `.npmrc`, `.pypirc`, `.netrc`, `.pgpass`, `.git-credentials`, Docker logins, `.tfvars`, and non-empty Terraform state.
- **Instructions pointing agents at servers:** `ssh user@host` lines in `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, and `.claude/skills/`.

Placeholders (`sk_live_xxxx`, `<your-key>`, `password@localhost`, Supabase's public `supabase-demo` key) are ignored; test fixtures are downgraded to `info`.

## Safety & auditability

Security tools should be easy to read before you run them:

- **Offline by default:** `offleash` makes zero network calls unless you pass `--live`. With `--live`, it lists every remote target and waits for Enter (or stays offline when there is no TTY and no `--yes`).
- **Single subprocess choke point:** Every external command goes through [offleash/runner.py](offleash/runner.py) and must match a fixed read-only allowlist (`ALLOWED`). `gh api` accepts only a single GET endpoint path (all flags rejected); `kubectl` impersonation flags are rejected; a unit test fails if `subprocess`, `os.system`, or `os.popen` appears anywhere else.
- **Read-only Postgres by construction:** [offleash/pgwire.py](offleash/pgwire.py) wraps every query in `BEGIN READ ONLY; <fixed query>; ROLLBACK`, supports SCRAM-SHA-256 and md5, enforces TLS certificate verification on `verify-ca` / `verify-full`, and refuses cleartext passwords without TLS.
- **Secrets stay masked:** Raw secrets never appear on a command line, in terminal output, in JSON, or in SARIF. Allow-rule and hook command snippets are scrubbed before display; keys are shown as a 6-hex sha256 fingerprint (`[…9fd267]`).
- **22 automated safety mutation checks:** Run `python3 tools/mutation_check.py` to remove each safety guarantee one at a time and verify a test catches it.
- **Zero telemetry, zero dependencies.**

## Research report

See [study/REPORT.md](study/REPORT.md) for our empirical scan of public GitHub repositories showing what AI coding agents leave behind (including plaintext database passwords persisted into `.claude/settings.local.json` by "Always allow").
