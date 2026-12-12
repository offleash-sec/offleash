# What AI coding agents leave behind in the top 20,000 GitHub repos

*December 2026. An empirical scan of **21,260 public GitHub repositories** using `offleash --repo-only`: the **top 20,000 most-starred non-fork repositories on GitHub** (every repo ≥ 2,593 stars, median 5,006, max 568,713) plus **1,260 repositories** sampled for committed agent configs and home-folder files.*

*Counts only: no credential, host, repository name, username, or copy-pasteable search query is published, and no credential found was ever tested or used. Before publication, we privately notified Anthropic Security, OpenAI Security, and reachable repository owners (60+ hours prior) and deleted all raw study data.*

---

## Key findings

1. **Over half of GitHub's largest repos now ship AI agent files, and 95% of those asking agents not to touch secrets have zero technical enforcement.** Across the top 20,000 public repos, **4,634 (23.2%)** commit AI coding-agent files, rising to **53.7%** (`295/549`) above 50,000 stars. **`SKILL.md` (2,455 repos / 12.3%, 30,873 files)** has already passed `CLAUDE.md` (**2,053 / 10.3%**) behind `AGENTS.md` (**3,260 / 16.3%**). Yet **553 of 582 repos (95.0%)** that explicitly tell the model in prose *"never read, commit, or log `.env` or secrets"* ship **zero** `permissions.deny` rules, `.claudeignore`, `.cursorignore`, or `.aiignore` files. Only **0.24%** (48) of the top 20,000 ship `.cursorignore` and **0.06%** (12) ship `.claudeignore`.
2. **DevContainer "sandboxes" bind-mount `~/.claude`, `~/.codex`, `~/.ssh`, and `/var/run/docker.sock`.** After excluding safe Docker named volumes (`type=volume`) and extension IDs, **46** of the top 20,000 repos bind-mount host credential or escape paths into `.devcontainer/devcontainer.json`: **24** mount `/var/run/docker.sock`, **14** mount `~/.ssh`, **10** mount `~/.claude`, **3** mount `~/.codex`, and **2** mount `~/.config/gh`. Bind-mounting `~/.claude` into a container exposes the host's OAuth credentials, cross-repo transcripts, and writable `~/.claude/settings.json` hooks (a direct container-to-host escape path on the next host session).
3. **284 of the top 20,000 repos run official CI coding agents, and 171 untrusted workflows have no author gate in YAML.** Across the top 20,000 repos, **284** invoke `anthropics/claude-code-action` (257), `openai/codex-action` (22), or `google-github-actions/run-gemini-cli` (10). **410** workflows fire on untrusted contributor events (`issues`, `issue_comment`, `pull_request_target`, `discussion_comment`), **171** without an explicit YAML author-association or actor gate. **141** repos combine untrusted triggers with code or PR write permissions, **52** trigger on `pull_request_target`, **37** explicitly set `allowed_non_write_users: "*"`, **20** pass `--dangerously-skip-permissions` or `--yolo` in CI, and **157** pin the official action to a mutable tag (`@v1`, `@main`) instead of a commit SHA.
4. **Hooks, `SKILL.md` preprocessing, and unpinned MCP servers turn repo configs into executable code.** Across the top 20,000 repos, **197** ship `.claude/settings*.json` shell hooks (**45.8%** of the 430 repos with Claude settings), including **74** with `SessionStart` hooks and **8** with shell-executing helper fields (`statusLine.command`). **32** repos use Claude Code's `` !`cmd` `` dynamic preprocessing syntax in `SKILL.md` / `.claude/commands/` (including **3** interpolating `$ARGUMENTS` or `$1` directly inside `` !`...` ``). **95** commit unpinned `npx`/`uvx` MCP servers (`@playwright/mcp@latest`, `chrome-devtools-mcp@latest`, `shadcn@latest`), **93** point MCP at remote third-party HTTP/HTTPS endpoints, and **132** positively instruct agents to run `curl ... | sh` or `curl ... | bash` inside skill or instruction files.
5. **Clicking "Always allow" in Claude Code writes plaintext passwords into `.claude/settings.local.json`, and 91.8% of AI-adopting repos don't gitignore it.** When a developer approves `PGPASSWORD=… psql`, `sshpass -p …`, `Authorization: Bearer …`, or a `postgresql://user:pass@host` URL, the full command (credential included) is written verbatim to `.claude/settings.local.json`. Only **8.2%** (`370 / 4,486`) of AI-adopting top repos with a `.gitignore` ignore `settings.local.json`. While major open-source repos rarely leak live credentials inside agent configs (**1** confirmed live-looking OpenAI key inside a committed `SKILL.md` across 20,000 repos), **28.3% (63/223)** of public home-folder / dotfile repos leaked at least one usable credential, including **29** `.codex/auth.json` logins and **17** `.claude/.credentials.json` OAuth tokens.

---

## Prior art & what this study adds

We are not the first to spot individual pieces of this attack surface. Earlier security research established several of the underlying vulnerability classes:
- **Apiiro** and **GitGuardian** documented `.claude/settings.local.json` "Always allow" credential leaks and committed agent configs.
- **Check Point Research** disclosed `.claude/settings.json` code-execution and key-exfiltration CVEs (`CVE-2025-59536` hooks/MCP, `CVE-2026-21852` `ANTHROPIC_BASE_URL` / `apiKeyHelper`, `CVE-2026-33068` `bypassPermissions`).
- **Aonan Guan / Aikido** ("PromptPwnd" / "Comment and Control", `CVE-2026-12537`) demonstrated prompt-injection takeover of CI coding-agent GitHub Actions.
- **Pillar Security** documented invisible Unicode "Rules File Backdoor" attacks in agent instruction files, and **Datadog / Snyk** analyzed `SKILL.md` / ToxicSkills execution risks.

What was missing was a **uniform, population-scale baseline** across the **top 20,000 most-starred repositories on GitHub** measuring adoption, the prose-vs-guardrail gap, DevContainer `~/.claude`/`~/.codex` bind mounts, `SKILL.md` supply-chain behavior, and CI coding-agent trigger hygiene side by side, paired with a zero-dependency open-source scanner (`offleash`) that developers can run locally or in CI.

---

## What we scanned

| Cohort | Repos | How they were selected |
|---|---:|---|
| **Top 20,000 GitHub repos** | 20,000 | Every non-fork public repository from rank #1 to #20,000 by star count (2,593 to 568,713 stars; median 5,006). Uniform file census and scan across all 20,000. |
| **Agent-config sample** | 1,037 | Public non-fork repos committing agent configs (Claude Code, Codex, Cursor, VS Code, Gemini CLI, opencode, Cline, Windsurf, `CLAUDE.md`, `AGENTS.md`). Two deliberate honeypot/benchmark repos excluded by hand. |
| **Home-folder / left-behind sample** | 223 | Public non-fork repos committing single-machine files (Claude session transcripts, shell snapshots, `.claude/.credentials.json`, `.codex/auth.json`, shell history, aider files, `.git-credentials`). |

For each repository, we retrieved the full git tree (recording a uniform path census of agent, ignore, skill, IDE, and devcontainer files), downloaded files matched by `offleash.files.classify` plus `.gitignore`/`.cursorignore`/`.claudeignore` (up to 80 files per repo, ≤ 2 MB each), and ran `offleash --repo-only --json`.

---

## 1. AI coding-agent adoption across the top 20,000 GitHub repos

Adoption scales sharply with repository popularity: **more than half** of repositories above 50,000 stars already commit AI coding-agent files.

| Star tier | Repos with AI agent files | Total repos | Adoption |
|---|---:|---:|---:|
| **50,000+ stars** | 295 | 549 | **53.7%** |
| **20,000 – 49,999 stars** | 606 | 1,574 | **38.5%** |
| **10,000 – 19,999 stars** | 770 | 2,598 | **29.6%** |
| **5,000 – 9,999 stars** | 1,217 | 5,299 | **23.0%** |
| **2,593 – 4,999 stars** | 1,740 | 9,980 | **17.4%** |
| **All top 20,000** | **4,634** | **20,000** | **23.2%** |

### Ecosystem breakdown (all 20,000 repos)

| Agent file / ecosystem | Repos (of 20,000) | Share |
|---|---:|---:|
| **Any AI coding-agent file** | **4,634** | **23.2%** |
| `AGENTS.md` | 3,260 | 16.3% |
| `SKILL.md` (30,873 total files in census) | 2,455 | 12.3% |
| `CLAUDE.md` | 2,053 | 10.3% |
| Both `CLAUDE.md` and `AGENTS.md` | 1,505 | 7.5% |
| `.claude/` directory | 1,225 | 6.1% |
| `.agents/` directory (19,856 `.agents/skills/` files) | 1,006 | 5.0% |
| Cursor (`.cursorrules`, `.cursor/`) | 385 | 1.9% |
| MCP config (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`) | 313 | 1.6% |
| `.codex/` directory | 185 | 0.9% |
| `.github/agents/` or `.github/prompts/` | 160 | 0.8% |
| Gemini CLI (`GEMINI.md`, `.gemini/`) | 138 | 0.7% |
| `opencode.json` | 54 | 0.3% |
| Windsurf (`.windsurfrules`, `.windsurf/`) | 31 | 0.2% |
| Cline / Roo (`.clinerules`, `.roo/`) | 17 | 0.1% |
| Kiro (`.kiro/`), Aider (`.aider*`), Continue (`.continue/`) | 14 / 11 / 5 | <0.1% |

---

## 2. The 95% guardrail gap: polite English vs. real enforcement

Developers know agents should stay away from `.env` files and secrets. They write it in Markdown, then skip the configuration files that actually enforce it:

| Guardrail check (all 20,000 repos) | Count | Share |
|---|---:|---:|
| Repos with explicit prose warning (*"never read/commit/log `.env`, secrets, API keys, credentials"*) | **582** | 12.6% of agent repos |
| … of those 582 with **zero** `permissions.deny`, `.claudeignore`, `.cursorignore`, or `.aiignore` | **553** | **95.0%** |
| AI-adopting repos with `.gitignore` that do **not** ignore `settings.local.json` | **4,116 / 4,486** | **91.8%** |
| AI-adopting repos with `.gitignore` that do **not** mention `.claude` at all | **3,053 / 4,486** | **68.1%** |
| Cursor-adopting repos without `.cursorignore` | **360 / 385** | **93.5%** |
| `.claude/settings*.json` repos with `allow` rules and no secret `deny` rules | **192 / 430** | **44.7%** |
| Total repos across all 20,000 with `.cursorignore` / `.claudeignore` / `.aiignore` | **48 / 12 / 5** | **0.24% / 0.06% / 0.03%** |

Even where Claude `Read(.env*)` deny rules are configured, note that `Read()` rules apply to the file-read tool, not arbitrary Bash commands (`cat .env`); filesystem sandboxing (`denyRead` + `allowUnsandboxedCommands: false`) is needed to enforce secret boundaries against Bash.

```text
# Seen in 553 top repos (prose only — no .claude/settings.json deny, no .claudeignore/.cursorignore):
CLAUDE.md: "NEVER read, log, or commit .env files, API keys, or credentials."

# Enforced equivalent (.claude/settings.json + OS sandbox):
{
  "disableSkillShellExecution": true,
  "permissions": { "deny": ["Read(.env*)", "Read(~/.aws/**)", "Read(~/.ssh/**)"] }
}
```

---

## 3. Executable & supply-chain risks across the top 20,000 repos

| Finding | Repos (of 20,000) | Detail |
|---|---:|---|
| Official CI coding-agent GitHub Actions | **284** | `claude-code-action` (257), `codex-action` (22), `run-gemini-cli` (10) |
| … untrusted trigger (`issues`, `issue_comment`, `pull_request_target`, `discussion_comment`) | **410 workflows** | **171 workflows** have no YAML author-association or actor gate |
| … untrusted trigger + code/PR write permissions (`contents: write` / `pull-requests: write`) | **141** | Repo-modifying agent triggered by external contributor text |
| … `pull_request_target` with coding agent | **52** | Executes in base-repo secret context on untrusted PRs |
| … `allowed_non_write_users: "*"` | **37** | Explicitly opens the CI coding agent to any GitHub account |
| … `--dangerously-skip-permissions` / `--yolo` in GitHub Actions | **20** | Permission prompts disabled in CI |
| … `secrets: inherit` passed to coding-agent workflow | **7** | Hands all repository secrets to the agent workflow |
| … official CI coding-agent action pinned to mutable tag (`@v1`, `@main`) | **157** | Not pinned to a 40-char commit SHA |
| Claude Code shell hooks in `.claude/settings*.json` | **197** | **45.8%** of repos with Claude settings; **74** fire on `SessionStart` |
| Claude Code shell-executing helper fields (`statusLine.command`, `apiKeyHelper`, …) | **8** | `CVE-2025-59536` / `CVE-2026-21852` config surface |
| Risky Bash commands pre-approved (`git push`, `psql`, `curl`, `ssh`, deploy CLIs) | **69** | Read-only rules (`git status`, `kubectl get`) excluded |
| `Bash(*)` / `bypassPermissions` / Codex `danger-full-access` + `never` | **8 / 3 / 1** | Unprompted shell execution for anyone opening the repo |
| `enableAllProjectMcpServers: true` / wildcard `mcp__*` | **11 / 11** | Auto-enables all repo MCP servers or tools |
| Unpinned `npx` / `uvx` MCP servers | **95** | Top packages: `@playwright/mcp@latest`, `chrome-devtools-mcp@latest`, `shadcn@latest`, `@eslint/mcp@latest` |
| Remote third-party HTTP/HTTPS MCP endpoints | **93** | External MCP hosts (incl. **1** plain non-localhost `http://`) |
| `SKILL.md` / `.claude/commands/` `` !`cmd` `` preprocessing execution | **32** | 79 files; **3** interpolate unquoted `$ARGUMENTS` or `$1` inside `` !`...` `` |
| Skills/instructions positively instructing `curl … \| sh` or `bash` | **132** | **910** skill repos run `npx`/`uvx`/`pip`/`npm -g`; **460** run `curl`/`wget` to external URLs |
| DevContainer host credential / escape bind mounts | **46** | `/var/run/docker.sock` (24), `~/.ssh` (14), `~/.claude` (10), `~/.codex` (3), `~/.config/gh` (2), `~/.aws`/`~/.kube`/`~/.gnupg`/`~/.npmrc`/`~/.git-credentials` (1 each). Named Docker volumes excluded. |
| VS Code tasks set to run automatically on `folderOpen` | **10** | Auto-executes when workspace is trusted |
| Personal `.claude/settings.local.json` committed | **63** | Meant to stay local to one developer's machine |
| Hidden Unicode Tag / BiDi characters in instruction files | **0 malicious** | The **1** match in 20,000 repos was a security-education skill demonstrating the attack |

### Secrets inside untrusted CI coding-agent workflows

Across the 410 untrusted CI coding-agent workflows, the most frequently exposed non-`GITHUB_TOKEN` secrets were `CLAUDE_CODE_OAUTH_TOKEN` (201 workflows), `ANTHROPIC_API_KEY` (175), `GEMINI_API_KEY` (24), `ANTHROPIC_BASE_URL` (22), `OPENAI_API_KEY` (17), `APP_PRIVATE_KEY` (15), `INBOUND_APP_PRIVATE_KEY` (10), `AUTOFIX_TOKEN` (8), and `BOT_MASTER_RW_GITHUB_TOKEN` (6).

*Note on hooks and VS Code tasks:* Claude Code hooks and VS Code `folderOpen` tasks do **not** run on `git clone`; they execute once a developer opens the repo and accepts workspace trust. `.claude/settings.json`, `.mcp.json`, `.devcontainer/devcontainer.json`, and `SKILL.md` should be reviewed like `Makefile` or `package.json` scripts.

### Anonymized patterns seen in the wild vs. hardened equivalents

```jsonc
// DevContainer: host bind-mount seen in 10 top repos (exposes host OAuth tokens + writable host hooks)
"mounts": ["source=${localEnv:HOME}/.claude,target=/home/vscode/.claude,type=bind"]

// Hardened: isolated Docker named volume
"mounts": ["source=claude-cfg-${devcontainerId},target=/home/vscode/.claude,type=volume"]
```

```yaml
# CI coding agent: ungated issue_comment workflow with write permissions + mutable tag
on: [issue_comment]
permissions: { contents: write, pull-requests: write }
jobs:
  agent:
    # Add an explicit author gate and pin actions to a full 40-char commit SHA:
    if: contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), github.event.comment.author_association)
    steps:
      - uses: anthropics/claude-code-action@<40-char-commit-sha>
```

---

## 4. Plaintext passwords saved by "Always allow"

A personal `.claude/settings.local.json` records every command a developer pre-approves, verbatim. If `settings.local.json` is not gitignored (which is true in **91.8%** of AI-adopting top repos), inline credentials get pushed straight to git.

We inspected targeted 24-repo samples of committed `settings.local.json` files matching four inline-secret patterns (excluding `localhost`, Docker service names, RFC 1918 private addresses, and placeholders):

| Pattern inside `settings.local.json` | Matching files on GitHub (same day) | Sample repos with a plaintext remote secret |
|---|---:|---:|
| `Bearer` header | 982 | 13 of 24 |
| `PGPASSWORD` variable | 844 | 13 of 24 |
| `postgresql://` URL | 658 | 12 of 24 |
| `sshpass` password | 165 | 7 of 24 |

*Sampling note:* The four searches overlap and GitHub relevance ranking puts stronger matches first, so precision in the top 24 is higher than in the long tail. Even conservatively, hundreds of public `settings.local.json` files hold real-looking credentials for managed Postgres services (Supabase, Neon, Railway) and bare public IPs.

---

## 5. Long-tail agent configs (1,037 repos) & home-folder backups (223 repos)

Popular open-source repos rarely leak live raw secrets in committed agent files: across all 20,000 top repos, hand review confirmed just **1** live-looking OpenAI key inside a committed `SKILL.md` (plus **1** fine-grained GitHub PAT in a workflow and **1** MongoDB Atlas URI in `.env`). Personal repos and public dotfile backups tell a very different story.

### Broader agent-config sample (1,037 repos)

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
| `bypassPermissions` / Codex `danger-full-access` + `never` | 8 / 6 | 0.8% / 0.6% |

GitHub-wide totals observed on the same day: **96,000** `.claude/settings.json` files (**1,284** allow `Bash(*)`, **131** set `bypassPermissions`), **85,760** `.claude/settings.local.json` files, **104,832** `.mcp.json` files, **18,272** `~/.claude.json` files, and **13,376** `.codex/config.toml` files (**524** set `danger-full-access`).

### Home-folder & dotfile backup sample (223 repos)

| Finding | Repos | Share |
|---|---:|---:|
| Shell history committed (`.zsh_history`, `.bash_history`, …) | 43 | 19.3% |
| aider settings or chat history | 33 | 14.8% |
| Claude Code session transcripts (`.claude/projects/*.jsonl`) | 33 | 14.8% |
| Codex login (`.codex/auth.json`) | 29 | 13.0% |
| Claude Code shell snapshots | 20 | 9.0% |
| Claude subscription login (`.claude/.credentials.json`) | 17 | 7.6% |
| Saved git passwords (`.git-credentials`) | 11 | 4.9% |
| GitHub tokens / OpenAI API keys / unencrypted SSH private keys | 7 / 5 / 5 | 3.1% / 2.2% / 2.2% |
| **Any usable credential** | **63** | **28.3%** |

GitHub-wide totals observed on the same day: **1,560** `.claude/projects/*.jsonl` transcripts, **359** shell snapshots, **168** `history.jsonl` files, **61** `.codex/auth.json` files, and **21** `.claude/.credentials.json` files.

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
2. **Don't rely on `CLAUDE.md` prose to protect secrets.** Add `permissions.deny` rules plus OS-level sandboxing (`denyRead` + `allowUnsandboxedCommands: false`), `.cursorignore` / `.claudeignore`, and `disableSkillShellExecution: true` if you don't need `` !`cmd` `` preprocessing.
3. **Never click "Always allow" on commands with inline passwords or tokens.** Keep database credentials in environment variables or `.pgpass`, and inspect your existing `.claude/settings.local.json`.
4. **Don't bind-mount `~/.claude`, `~/.codex`, `~/.ssh`, or `/var/run/docker.sock` into DevContainers.** Use isolated Docker named volumes (`type=volume`) for container agent config instead.
5. **Gate CI coding agents and pin action SHAs.** Avoid `pull_request_target` and `allowed_non_write_users: "*"`, gate triggers on `author_association in ['OWNER', 'MEMBER', 'COLLABORATOR']`, pass untrusted event text via env vars (never `${{ github.event.*.body }}` inside `run:`), and pin third-party actions to full 40-char commit SHAs.
6. **Check your machine and CI with `offleash`:**
   ```bash
   uvx offleash                  # local files only, zero network
   uvx offleash --fixes          # print tailored .gitignore + settings.json snippets
   uvx offleash --repo-only .    # CI / PR audit of committed files
   ```

---

## Disclosure & methodology limits

- **Responsible disclosure:** We never tested, authenticated with, or used any discovered credential. Before publication, we privately notified **Anthropic Security** (via email and Anthropic's HackerOne intake for the 17 `.claude/.credentials.json` repos and the `settings.local.json` secret-persistence UX issue), **OpenAI Security** (regarding the 29 `.codex/auth.json` repos), and reachable owners of affected repositories (74 owners notified across the sampled and Top-20k cohorts via public profile or commit-author emails), then deleted all raw study data.
- **Sampling:** The top-20,000 cohort is an exhaustive population slice (every non-fork public repo ≥ 2,593 stars). The 1,037 agent-config and 223 home-folder cohorts come from relevance-ranked GitHub code search, so their percentages describe those samples rather than uniform random draws across all of GitHub.
- **File cap:** At most 80 matched files (≤ 2 MB each) were downloaded per repo, which can undercount very large monorepos (the git-tree path census is unaffected up to 200 interesting paths per repo).
- **Heuristic detection:** Because we never test credentials live, "usable" means *matches a real credential format and passes placeholder, entropy, and local-host filters*. Secret and high-severity findings in the top-20,000 cohort were hand-reviewed to eliminate fixtures and placeholders, though some revoked or rotated tokens may remain.
