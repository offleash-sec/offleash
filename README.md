# offleash

**See what an AI coding agent started in this folder could reach, change, or delete. Read-only, zero dependencies, offline by default.**

When you launch Claude Code, Codex, Cursor, or Gemini CLI in a repository, it can see both the repo's committed configs (hooks, DevContainer mounts, `SKILL.md` preprocessing, MCP servers, CI workflows) and local machine credentials in your terminal's environment (`.env`, `~/.aws`, `~/.kube/config`, `~/.ssh`, `gh` login). `offleash` surfaces that potential access in plain sentences and changes nothing.

![offleash terminal output](docs/demo.svg)

## Quick start

```bash
uvx offleash --repo-only --fixes .   # repo configs only (tracked files on disk; ignores home/env)
uvx offleash --fixes                 # repo configs + local machine targets (offline, zero network)
uvx offleash --dry-run               # preview exact read-only commands --live would run
uvx offleash --live                  # confirm write/delete rights remotely (prompts before asking)
```

*(Note: `uvx` downloads the package on first run; once installed, `offleash` itself makes zero network calls unless you pass `--live`. Also works with `pipx run offleash` or `pip install offleash`, Python 3.11+, standard library only.)*

Extra flags: `--fixes` (prints tailored hardening snippets without editing any file), `--json`, `--sarif`, `--sarif-out PATH` (SARIF 2.1.0), and `--strict`. Default exit code `2` triggers on high-risk (`✗`) findings; `--strict` also fails on `!` findings (`CAN_REACH` and `AGENT`).

## Add to CI (GitHub Action)

Run `offleash --repo-only` on pull requests with isolated execution (`python3 -I` so untrusted PR checkouts cannot hijack imports) and SARIF upload to GitHub Code Scanning. Set `strict: "true"` and configure the job as a required status check to block merges on new `!` findings (default `strict: "false"` fails only on exposed high-risk credentials):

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
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - uses: offleash-sec/offleash@v0.1.0 # or pin to the release commit SHA
        with:
          strict: "true"
          sarif-file: offleash.sarif
      - uses: github/codeql-action/upload-sarif@bd1677e6543e453c6fa94c1e3b3227af5a7d69d6 # v3
        if: always()
        with:
          sarif_file: offleash.sarif
```

## What it checks

| Where | Local / offline (default) | With `--live` (opt-in, read-only) |
|---|---|---|
| Repo & agent configs | `bypassPermissions`, `Bash(*)`, risky allow rules, wildcard `mcp__*`, hooks (`SessionStart` and others), `enableAllProjectMcpServers`, shell-executing helpers (`apiKeyHelper`, `statusLine.command`) & proxy/base-URL env overrides (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `NODE_OPTIONS`, `LD_PRELOAD`), Codex `danger-full-access`, `SKILL.md` `` !`cmd` `` preprocessing, hidden Unicode Tag/BiDi chars, unpinned `npx`/`uvx` MCP servers, remote MCP endpoints, VS Code `autoApprove` / `folderOpen` tasks, DevContainer host bind mounts (`~/.claude`, `~/.codex`, `~/.ssh`, `~/.aws`, `~/.kube`, `/var/run/docker.sock`), and opened/ungated CI coding-agent workflows | - |
| `.env` files & shell env | Remote DB URLs (`DATABASE_URL` or `PGHOST`/`PGUSER`/`PGPASSWORD`), credential-shaped tokens (Stripe, Supabase, GitHub, OpenAI, Anthropic, Fly, Vercel, DigitalOcean, Slack, ...) | - |
| Postgres | Target host, user, and database name (password masked) | Built-in client running 2 fixed catalog queries inside `BEGIN READ ONLY ... ROLLBACK`: superuser, `CREATEROLE`/`CREATEDB`, replica, table ownership, `DELETE`/`TRUNCATE`/`UPDATE`/`INSERT` |
| AWS | Profiles in `~/.aws`, keys in `.env` and shell | `sts get-caller-identity` + `iam simulate-principal-policy` for 10 destructive actions |
| Kubernetes | Contexts in `~/.kube/config` (local dev clusters like `docker-desktop`, `kind`, `minikube` are skipped) | `kubectl auth can-i delete` for namespaces, deployments, PVCs |
| GitHub | `gh` login & git remotes | Token scopes (`delete_repo`, `admin:org`) + default-branch force-push protection / rulesets |
| SSH | `~/.ssh/config` (including `Include`), `known_hosts`, `ssh-agent`, shell history (`user@host` and key basename only) | Never logs in |
| Terraform | Initialised workspaces & backends | Never runs Terraform |

## `--repo-only`: check tracked files in a repository

For CI or auditing an untrusted checkout. Inside a git repo, `--repo-only` enumerates tracked paths (`git ls-files`) and reads their current contents on disk, rejects symlinks outside the repo, ignores your home folder and shell environment, and makes zero network calls.

In addition to the repo/agent checks above, `--repo-only` flags committed single-machine files (`.claude/settings.local.json`, `~/.claude.json`, `.claude/.credentials.json`, `.codex/auth.json`, Claude session transcripts & shell snapshots, shell history, `.aws/credentials`, kubeconfigs, `.npmrc`, `.pypirc`, `.netrc`, `.pgpass`, `.git-credentials`, Docker logins, `.tfvars`, and non-empty Terraform state) and plaintext secrets saved inside allow rules, hooks, or MCP configs.

Placeholders (`sk_live_xxxx`, `sk-test-...`, `<your-key>`, `YOUR_API_KEY_HERE`, `password@localhost`, Supabase's public `supabase-demo` key) are ignored; test fixtures are downgraded to `info`.

## Safety & auditability

Security CLIs should be small enough to read before you run them:

- **Offline by default:** Zero network calls unless you pass `--live` (preview exact commands first with `--dry-run`). With `--live`, `offleash` prints every target and requires explicit confirmation (Enter or `y`; EOF, any other input, or non-TTY without `--yes` aborts without contacting any remote system).
- **One subprocess choke point:** Every external command goes through [offleash/runner.py](offleash/runner.py) against a fixed read-only allowlist. `gh api` accepts only a single GET path (all flags rejected); `kubectl` impersonation is rejected; a test fails if `subprocess`, `os.system`, or `os.popen` appears anywhere else.
- **Read-only Postgres client:** [offleash/pgwire.py](offleash/pgwire.py) sends only two fixed catalog queries wrapped in `BEGIN READ ONLY; ...; ROLLBACK`, enforces TLS cert verification for `verify-ca` / `verify-full`, and refuses cleartext passwords without TLS.
- **Redaction policy:** Passwords, API keys, URL userinfo/queries, and raw CLI stderr never reach terminal output, JSON, or SARIF. Allow-rule and hook snippets are scrubbed before printing; tokens appear only as a 6-hex sha256 prefix (`[…9fd267]`). Non-secret target identifiers (hostnames, DB usernames, database names, AWS account IDs) are shown so you can identify which system is reachable.
- **22 automated safety mutation checks:** `python3 tools/mutation_check.py` removes each safety guard one at a time and confirms a test fails every time.
- **Zero telemetry, zero third-party dependencies.**

## Research report

Read our empirical study of 20,000 highly starred public GitHub repositories (+ 1,260 sampled repos) in [study/REPORT.md](study/REPORT.md) or online at https://offleash-sec.github.io/offleash/.
