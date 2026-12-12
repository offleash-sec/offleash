# offleash

**See what an AI coding agent started in this folder could change or delete. Read-only, zero dependencies, offline by default.**

Claude Code, Codex, Cursor, and Gemini CLI inherit whatever your terminal can reach: the `DATABASE_URL` in `.env`, your AWS profiles, kube contexts, SSH hosts, and GitHub login. `offleash` lists what that adds up to in plain sentences and changes nothing.

![offleash terminal output](docs/demo.svg)

## Quick start

```bash
uvx offleash                    # local files only (default, instant, zero network)
uvx offleash --dry-run          # preview the read-only commands --live would run
uvx offleash --live             # confirm write/delete rights remotely (asks Enter first)
uvx offleash --repo-only .      # committed files only (for CI or someone else's repo)
```

Also works with `pipx run offleash` or `pip install offleash` (Python 3.11+, standard library only).

Extra flags: `--fixes` (prints copy-pasteable `.gitignore` and `permissions.deny` rules without editing anything), `--json`, `--sarif` (SARIF 2.1.0), and `--strict`. Exit code `2` means at least one `✗` finding.

## Add to CI (GitHub Action)

Block PRs that commit `.claude/settings.local.json` passwords, `.claude/.credentials.json`, `.codex/auth.json`, risky shared `Bash(*)` / `bypassPermissions` rules, or unsafe CI agent triggers:

```yaml
name: offleash
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  offleash:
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
| Agent settings (Claude Code, Codex, Gemini CLI, Cursor) | `bypassPermissions`, `Bash(*)`, risky allow rules, wildcard `mcp__*`, hooks (including `SessionStart`), `enableAllProjectMcpServers`, missing secret `deny` rules, Codex sandbox, MCP keys & unpinned `npx`/`uvx` packages | - |
| `.env` files & shell environment | Remote DB URLs (`DATABASE_URL` or `PGHOST`/`PGUSER`/`PGPASSWORD`), live tokens (Stripe, Supabase, GitHub, OpenAI, Anthropic, Fly, Vercel, DigitalOcean, Slack, ...) | - |
| Postgres | Target host and user (masked) | Built-in client running 2 fixed catalog queries inside `BEGIN READ ONLY ... ROLLBACK`: superuser, `CREATEROLE`/`CREATEDB`, replica, table ownership, `DELETE`/`TRUNCATE`/`UPDATE`/`INSERT` |
| AWS | Profiles in `~/.aws`, keys in `.env` and shell | `sts get-caller-identity` + `iam simulate-principal-policy` for 10 destructive actions |
| Kubernetes | Contexts in `~/.kube/config` (local dev clusters like `docker-desktop`, `kind`, `minikube` are skipped) | `kubectl auth can-i delete` for namespaces, deployments, PVCs |
| GitHub | `gh` login & git remotes | Token scopes (`delete_repo`, `admin:org`) + default-branch force-push protection / rulesets |
| SSH | `~/.ssh/config` (including `Include`), `known_hosts`, `ssh-agent`, shell history (`user@host` and key basename only) | Never logs in |
| Terraform | Initialised workspaces & backends | Never runs Terraform |

## `--repo-only`: check what a repo gives away

For CI or auditing someone else's repo. Inside a git repo, it reads **git-tracked files only** (`git ls-files`), rejects symlinks outside the repo, ignores your home folder and shell environment, and makes zero network calls.

It checks for:
- **Shared agent settings & CI workflows:** `bypassPermissions`, `Bash(*)`, risky pre-approved commands, wildcard `mcp__*`, hooks (`SessionStart` and others), `enableAllProjectMcpServers`, missing secret `permissions.deny` rules, shell-executing helpers (`apiKeyHelper`, `awsAuthRefresh`, `statusLine.command`) and proxy/base-URL env overrides (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `NODE_OPTIONS`, `LD_PRELOAD`), Codex `danger-full-access`, VS Code `chat.tools.autoApprove` / `folderOpen` tasks, devcontainer host mounts (`~/.aws`, `~/.ssh`, `docker.sock`), and GitHub Actions running coding agents on `pull_request_target` / untrusted triggers with write access, `allowed_non_write_users: "*"`, or shell-interpolated issue/PR bodies.
- **Plaintext secrets in agent configs:** passwords and tokens saved verbatim by "Always allow" (`PGPASSWORD=... psql`, `sshpass -p ...`, `Authorization: Bearer ...`, `postgresql://...`), hooks, and MCP configs.
- **Skills, unpinned MCP packages & hidden prompt injection:** `` !`cmd` `` preprocessing shell execution in `SKILL.md` / `.claude/commands/`, unpinned `npx`/`uvx` MCP servers, remote HTTP/HTTPS MCP endpoints, and invisible Unicode Tag / BiDi override characters in `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, and `.cursorrules`.
- **Machine files committed by mistake:** `.claude/settings.local.json`, `~/.claude.json`, `.claude/.credentials.json`, `.codex/auth.json`, Claude session transcripts & shell snapshots, shell history, `.aws/credentials`, kubeconfigs, `.npmrc`, `.pypirc`, `.netrc`, `.pgpass`, `.git-credentials`, Docker logins, `.tfvars`, and non-empty Terraform state.

Placeholders (`sk_live_xxxx`, `<your-key>`, `YOUR_API_KEY_HERE`, `password@localhost`, Supabase's public `supabase-demo` key) are ignored; test fixtures are downgraded to `info`.

## Safety & auditability

Security CLIs should be small enough to read before you run them:

- **Offline by default:** Zero network calls unless you pass `--live` (preview exact commands first with `--dry-run`). With `--live`, it lists every target and waits for Enter, or stays offline without a TTY and `--yes`.
- **One subprocess choke point:** Every external command goes through [offleash/runner.py](offleash/runner.py) against a fixed read-only allowlist. `gh api` accepts only a single GET path (all flags rejected); `kubectl` impersonation is rejected; a test fails if `subprocess`, `os.system`, or `os.popen` appears anywhere else.
- **Read-only Postgres client:** [offleash/pgwire.py](offleash/pgwire.py) sends only two fixed catalog queries wrapped in `BEGIN READ ONLY; ...; ROLLBACK`, enforces TLS cert verification for `verify-ca` / `verify-full`, and refuses cleartext passwords without TLS.
- **Secrets stay masked:** Raw secrets never reach command lines, terminal output, JSON, or SARIF. Allow-rule and hook snippets are scrubbed before printing; keys appear only as a 6-hex sha256 prefix (`[…9fd267]`).
- **22 automated safety mutation checks:** `python3 tools/mutation_check.py` removes each safety guard one at a time and confirms a test fails every time.
- **Zero telemetry, zero dependencies.**

## Research report

Read our empirical study of the top 20,000 GitHub repositories (+ 1,260 sampled repos) in [study/REPORT.md](study/REPORT.md) or online at https://offleash-sec.github.io/offleash/.
