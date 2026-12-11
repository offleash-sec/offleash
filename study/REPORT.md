# What AI coding agents leave in public repos

*December 2026. An empirical scan of **3,760 public GitHub repositories** using `offleash --repo-only`: the **top 2,500 most-starred repositories on GitHub** (every repo ≥ 17,242 stars) plus **1,260 repositories** sampled for committed agent configs and home-folder files.*

*Counts only: no credential, host, repository name, username, or copy-pasteable search query is published, and no credential found was ever tested or used. Before publication, we privately notified Anthropic Security, OpenAI Security, and reachable repository owners (60+ hours prior) and deleted all raw study data.*

---

## Executive summary

1. **Clicking "Always allow" in Claude Code silently writes plaintext secrets into `.claude/settings.local.json`.** When a developer approves `PGPASSWORD=… psql`, `sshpass -p …`, `Authorization: Bearer …`, or a `postgresql://user:pass@host` URL, the entire command—credential included—is persisted verbatim into `.claude/settings.local.json`. Over **85,000** personal `settings.local.json` files are committed publicly on GitHub. In targeted samples of files containing those patterns, roughly half held real-looking passwords or tokens for remote hosts (managed Postgres services and bare public IPs).
2. **37.9% of the top 2,500 GitHub repos already ship AI coding-agent files—and major open-source projects are shipping real CI-agent, hook, and MCP supply-chain footguns.** Across the 2,500 most-starred repos on GitHub (every repo ≥ 17,242 stars), **948** commit agent instructions or configs (`AGENTS.md` in 31.0%, `CLAUDE.md` in 18.2%). Among those top 2,500 repos:
   - **91** run coding agents inside GitHub Actions (`claude-code-action`, `codex-action`, `run-gemini-cli`, or agent CLIs): **78** fire on untrusted external-contributor events (`issues`, `issue_comment`, `pull_request_target`), **46** combine untrusted triggers with code/PR write permissions (**26** without an explicit YAML author gate), **12** trigger on **`pull_request_target`**, **11** explicitly set `allowed_non_write_users: "*"`, and **29** pin the agent action only to a mutable tag (`@v1`, `@main`) instead of a commit SHA.
   - **70** ship Claude Code shell hooks (**53%** of top repos with `.claude/settings.json`), including **31** with **`SessionStart`** hooks that execute automatically before a developer even types a prompt; **49** pre-approve `permissions.allow` rules with zero `permissions.deny` rules.
   - **33** commit **unpinned `npx` / `uvx` MCP servers** (fetching `latest` on every contributor's machine) and **39** connect committed MCP configs to third-party remote HTTP/HTTPS endpoints.
3. **Top open-source repos rarely leak raw secrets in agent configs; personal repos and dotfile backups leak them constantly.** After hand-review, **0** of the top 2,500 repos leaked a live credential inside an agent config. In contrast, among **223** public repos with committed home-folder files (dotfiles, synced `~/.claude` or `~/.codex`), **28.3% (63 repos)** contained at least one usable credential—including **29** `.codex/auth.json` logins, **17** `.claude/.credentials.json` OAuth tokens, and **11** `.git-credentials` files—alongside **1,560** committed Claude Code session transcripts across GitHub.

---

## What we scanned

| Cohort | Repos | How they were selected |
|---|---:|---|
| **Top starred GitHub** | 2,500 | Top 2,500 non-fork public repositories by star count (17,242+ stars). Population baseline for major open-source projects. |
| **Agent-config sample** | 1,037 | Public non-fork repos committing agent configs (Claude Code, Codex, Cursor, VS Code, Gemini CLI, opencode, Cline, Windsurf, `CLAUDE.md`, `AGENTS.md`). Two security-benchmark repos holding deliberate fake credentials were excluded by hand. |
| **Home-folder / left-behind sample** | 223 | Public non-fork repos committing files meant for a single machine (session transcripts, prompt history, shell snapshots, `.claude/.credentials.json`, `.codex/auth.json`, shell history, aider files, `.git-credentials`). |

For each repository, we fetched only files matched by `offleash.files.classify` (up to 80 files per repo, ≤ 2 MB each) and ran `offleash --repo-only --json`.

---

## 1. Plaintext passwords saved by "Always allow"

A personal `.claude/settings.local.json` file records every command a developer pre-approves, verbatim. If `settings.local.json` is not gitignored, those commands—and any credentials typed inline—are committed straight to git.

We inspected targeted 24-repo samples of committed `settings.local.json` files matching four inline-secret patterns (excluding `localhost`, Docker service names, RFC 1918 private addresses, and documentation placeholders):

| Pattern inside `settings.local.json` | Matching files on GitHub (same day) | Sample repos with a plain-text remote secret |
|---|---:|---:|
| `Bearer` header | 982 | 13 of 24 |
| `PGPASSWORD` variable | 844 | 13 of 24 |
| `postgresql://` URL | 658 | 12 of 24 |
| `sshpass` password | 165 | 7 of 24 |

*Sampling note:* The four searches overlap, and GitHub relevance ranking puts the most-matching files at the top, so precision in the top 24 is likely higher than across the full tail. Even conservatively, hundreds of public `settings.local.json` files contain real-looking credentials for managed databases (Supabase, Neon, Railway) and public servers.

---

## 2. Adoption & posture in the top 2,500 GitHub repos (≥ 17.2k stars)

### Agent file adoption

| Committed file / folder | Repos (of 2,500) | Share |
|---|---:|---:|
| **Any AI coding-agent file** | **948** | **37.9%** |
| `AGENTS.md` | 774 | 31.0% |
| `CLAUDE.md` | 454 | 18.2% |
| `.claude/{commands,agents,skills}` | 193 | 7.7% |
| `.github/copilot-instructions.md` | 146 | 5.8% |
| `.claude/settings.json` | 123 | 4.9% |
| `.mcp.json` | 87 | 3.5% |
| Cursor rules (`.cursorrules`, `.cursor/rules/`) | 65 | 2.6% |
| `GEMINI.md` | 32 | 1.3% |
| `.codex/config.toml` | 20 | 0.8% |
| `.cursor/mcp.json` | 16 | 0.6% |
| `.gemini/settings.json` | 14 | 0.6% |
| `.vscode/mcp.json` | 13 | 0.5% |
| `.claude/settings.local.json` | 11 | 0.4% |

### Security posture & CI-agent findings across the top 2,500

| Finding | Repos | Note |
|---|---:|---|
| GitHub Actions workflow runs an AI coding agent | 91 | `claude-code-action` (63), `claude` CLI (13), `codex` CLI (12), `codex-action` (11), `run-gemini-cli` (4) |
| … triggered on untrusted events (`issues`, `issue_comment`, `pull_request_target`, `discussion_comment`) | 78 | 85.7% of top repos running CI coding agents |
| … untrusted trigger + code/PR write permissions (`contents: write` / `pull-requests: write`) | 46 | 26 have no explicit YAML `if:` author-association gate |
| … agent workflow triggered on `pull_request_target` | 12 | Runs with base-repo secrets in PR context |
| … agent workflow explicitly sets `allowed_non_write_users: "*"` | 11 | Any external GitHub user can invoke the agent |
| … agent GitHub Action pinned to mutable tag (`@v1`, `@main`) instead of commit SHA | 29 | Supply-chain risk on third-party action tags |
| Claude Code hooks run shell commands automatically | 70 | 53.0% of the 132 top repos with Claude settings; **31** fire on `SessionStart` before any prompt |
| `.claude/settings.json` has `permissions.allow` with no secret `permissions.deny` rules | 52 | 49 have zero `permissions.deny` rules at all |
| Committed MCP config connects to a remote third-party HTTP/HTTPS endpoint | 39 | External MCP servers outside localhost |
| Committed MCP config runs an unpinned `npx` / `uvx` package | 33 | Downloads `latest` automatically on every contributor's laptop |
| Risky Bash commands pre-approved (`git push`, `psql`, `curl`, `ssh`, deploy CLIs) | 17 | Read-only rules (`git status`, `kubectl get`, `gh pr view`) excluded |
| Connected to a write-capable external MCP server (GitHub, Supabase, Stripe, Slack…) | 15 | Local filesystem MCP servers excluded |
| Personal `.claude/settings.local.json` committed | 11 | Meant to stay local to one developer's machine |
| Wildcard `mcp__*` tool auto-approval | 8 | Approves every tool exposed by the matched MCP server(s) |
| `enableAllProjectMcpServers: true` | 7 | Auto-enables every server in `.mcp.json` |
| GitHub Actions workflow runs an AI agent with permission checks disabled | 7 | `--dangerously-skip-permissions` / `--yolo` in `.github/workflows/` |
| `Bash(*)` allowed for everyone | 3 | Any shell command without asking |
| `bypassPermissions` for everyone | 1 | Disables all permission prompts |
| Codex with no sandbox and no approvals (`danger-full-access` + `never`) | 1 | Full disk and network without prompts |
| Live credentials leaked inside agent configs (hand-verified) | 0 | Raw hits were unit-test fixtures, intentional public dev keys, or `ALL_CAPS_HERE` placeholders |

*Note on hooks:* Claude Code hooks do **not** run on `git clone`; they execute when a developer opens the repo in Claude Code, accepts workspace trust, and triggers the configured hook event. Reviewing `.claude/settings.json` like executable code (similar to `Makefile` or `package.json` scripts) is essential.

---

## 3. Broader agent-config sample (1,037 repos)

In the broader GitHub sample of 1,037 repos committing agent settings:

| Finding | Repos | Share |
|---|---:|---:|
| Claude Code hooks run shell commands automatically | 181 | 17.5% |
| Personal `settings.local.json` committed | 124 | 12.0% |
| Risky Bash commands pre-approved | 117 | 11.3% |
| Connected to a write-capable external MCP server | 100 | 9.6% |
| `~/.claude.json` (personal state file) committed | 36 | 3.5% |
| `enableAllProjectMcpServers: true` | 21 | 2.0% |
| Wildcard `mcp__*` auto-approved | 18 | 1.7% |
| `Bash(*)` allowed for everyone | 14 | 1.4% |
| Any usable secret in scanned files | 14 | 1.4% |
| `bypassPermissions` for everyone | 8 | 0.8% |
| Codex with no sandbox and no approvals | 6 | 0.6% |

GitHub-wide totals observed on the same day:
- **96,000** shared `.claude/settings.json` files (**1,284** allow `Bash(*)`, **131** set `bypassPermissions`);
- **85,760** personal `.claude/settings.local.json` files;
- **104,832** `.mcp.json` files and **18,272** committed `~/.claude.json` files;
- **13,376** `.codex/config.toml` files (**524** set `danger-full-access`).

---

## 4. Home folders & dotfiles, committed (223 repos)

Developers frequently back up dotfiles—including `~/.claude` and `~/.codex`—to public repositories (mostly <10 stars) without realizing those folders store live OAuth logins and full session transcripts.

Out of **223** repos sampled for committed home-folder files:

| Finding | Repos | Share |
|---|---:|---:|
| Shell history committed (`.zsh_history`, `.bash_history`, …) | 43 | 19.3% |
| aider settings or chat history | 33 | 14.8% |
| Claude Code session transcripts (`.claude/projects/*.jsonl`) | 33 | 14.8% |
| Codex login (`.codex/auth.json`) | 29 | 13.0% |
| Claude Code shell snapshots | 20 | 9.0% |
| Claude subscription login (`.claude/.credentials.json`) | 17 | 7.6% |
| Saved git passwords (`.git-credentials`) | 11 | 4.9% |
| GitHub tokens | 7 | 3.1% |
| OpenAI API keys | 5 | 2.2% |
| Unencrypted SSH private keys | 5 | 2.2% |
| **Any usable credential** | **63** | **28.3%** |

GitHub-wide totals observed on the same day: **1,560** committed `.claude/projects/*.jsonl` transcripts, **359** shell snapshots, **168** `history.jsonl` files, **61** `.codex/auth.json` files, and **21** `.claude/.credentials.json` files.

---

## What to do

1. **Add agent state and local settings to your global `~/.gitignore_global`:**
   ```gitignore
   .claude/settings.local.json
   .claude/.credentials.json
   .claude/projects/
   .claude/shell-snapshots/
   .claude.json
   .codex/auth.json
   .env
   .env.*
   ```
2. **Never click "Always allow" on commands containing inline secrets.** Keep database passwords in environment variables or `.pgpass` and approve the bare command instead. Check your existing `.claude/settings.local.json` now.
3. **Review `.claude/settings.json`, `.mcp.json`, and `.codex/config.toml` like executable code.** Hooks and allow rules apply to every teammate who opens the repository.
4. **If you ever committed `~/.claude/.credentials.json`, `.codex/auth.json`, or a transcript, rotate/revoke immediately.** Deleting a file in a new commit does not remove it from git history.
5. **Run `offleash --repo-only .` in CI** (or via our GitHub Action with SARIF upload) to catch accidental commits before they merge.

---

## Disclosure & methodology limits

- **Responsible disclosure:** We never tested, authenticated with, or exploited any credential. Before publishing, we privately notified **Anthropic Security** (regarding the 17 exposed `.claude/.credentials.json` repos and the `settings.local.json` "Always allow" secret-persistence UX issue), **OpenAI Security** (regarding the 29 exposed `.codex/auth.json` repos), and reachable owners of affected repositories (via public profile or commit-author emails), then deleted all raw study data.
- **Sampling bias:** The top-2,500 cohort is an exhaustive population slice (every non-fork public repo ≥ 17,242 stars). The 1,037 agent-config and 223 home-folder cohorts come from relevance-ranked GitHub code search, so their percentages describe those samples rather than uniform random draws across all of GitHub.
- **File cap:** At most 80 matched files (≤ 2 MB each) were downloaded per repo, which can undercount very large monorepos.
- **Heuristic detection:** Because we never test credentials live, "usable" means *matches a real credential format and passes placeholder/entropy/local-host filters*. Secret findings in the top-2,500 and sampled cohorts were hand-reviewed to remove fixtures and placeholders, though a small number of false positives or revoked tokens may remain.
