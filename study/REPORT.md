# What AI coding agents leave behind in the top 20,000 GitHub repos

*December 2026. An empirical snapshot of **20,000 highly starred public non-fork GitHub repositories** (2,593 to 568,713 stars, median 5,006) plus two targeted samples (**1,037** agent-config repos and **223** home-folder/dotfile repos; 20 repos overlap between the 20,000 set and the 1,037 sample, for **21,240 unique repositories**), scanned with `offleash --repo-only`.*

*Aggregate counts only: no repository name, username, hostname, raw credential, or copy-pasteable search query is published, and no credential-like value was ever tested or used. Reproducible sanitized totals are saved in [study/aggregate_summary.json](aggregate_summary.json).*

---

## Key findings

1. **Over half of GitHub's largest repos commit AI coding-agent files, and `SKILL.md` appears in more repos than `CLAUDE.md`.** Across the 20,000 highly starred repos, **4,638 (23.2%)** contain AI coding-agent files, rising monotonically with stars to **53.7% (295 of 549)** above 50,000 stars. In this snapshot, `AGENTS.md` leads (**3,260 repos / 16.3%**), followed by **`SKILL.md` (2,455 repos / 12.3%, 30,873 files in census)** and `CLAUDE.md` (**2,053 repos / 10.3%**; 1,505 ship both).
2. **DevContainer "sandboxes" bind-mount host `~/.claude` (all 10 read-write) and `~/.codex` directly into the container.** Excluding isolated Docker named volumes (`type=volume`), comments, and IDE extension IDs, **43** of the 20,000 repos bind-mount sensitive host paths into `.devcontainer/devcontainer.json`: **10** bind-mount `~/.claude` (**all 10 read-write**), **3** bind-mount `~/.codex` (2 read-write, 1 read-only), **13** bind-mount `~/.ssh` (6 read-write, 7 read-only), **21** mount `/var/run/docker.sock` (often intentional Docker-from-Docker setups, though granting root-equivalent host access), and smaller numbers mount `~/.npmrc` (2), `~/.config/gh` (2), `~/.git-credentials` (1), and `~/.gnupg` (1). Bind-mounting `~/.claude` read-write exposes both the host's OAuth credentials/transcripts and writable host `~/.claude/settings.json` hooks (a container-to-host escape path on the next host session).
3. **Executable repo configs, skills, and MCP servers are widespread in popular open-source projects.** Across the 20,000 repos:
   - **197** ship `.claude/settings*.json` shell hooks (**45.8%** of the 430 repos with committed Claude settings), including **74** with `SessionStart` hooks and **8** with shell-executing helper fields (`statusLine.command`).
   - **32** use Claude Code's `` !`cmd` `` dynamic preprocessing syntax in `SKILL.md` / `.claude/commands/` (**3** interpolate unquoted `$ARGUMENTS` or `$1` inside `` !`...` ``).
   - **95** commit unpinned `npx`/`uvx` MCP servers (`@playwright/mcp@latest`, `chrome-devtools-mcp@latest`, `shadcn@latest`, `@eslint/mcp@latest`), **93** point MCP at remote third-party endpoints, **132** positively instruct `curl … | sh` or `bash` inside skill/instruction files, and **10** configure VS Code tasks to run on `folderOpen`.
   - Only **25 of 385** Cursor-adopting repos (**6.5%**) commit `.cursorignore` (48 across all 20,000), and **12** repos commit a `.claudeignore` file even though Claude Code explicitly documents that `.claudeignore` has no effect.
4. **268 repos run official CI coding agents, with 37 opening `allowed_non_write_users: "*"` and 52 using `pull_request_target`.** Across the 20,000 repos, **268** invoke `anthropics/claude-code-action` (242), `openai/codex-action` (19), or `google-github-actions/run-gemini-cli` (10). Because `claude-code-action` enforces repository write access internally by default, Anthropic's standard quickstart template is **not** counted as ungated. Focusing strictly on opened or high-risk patterns: **37** repos explicitly set `allowed_non_write_users: "*"` (**24** with code/PR write permissions), **52** trigger a coding agent on `pull_request_target` (**25** check out `github.event.pull_request.head` in the same workflow), **20** pass `--dangerously-skip-permissions` or `--yolo` in CI, **16** combine untrusted triggers + write access with an opened or ungated action, **7** pass `secrets: inherit`, and **157** pin an official coding-agent action to a mutable tag (`@v1`/`@main`) instead of a 40-char commit SHA.
5. **Major open-source repos rarely leak raw secrets in agent configs; personal repos and dotfile backups leak them frequently.** Hand review of the 20,000 highly starred repos found just **1** credential-like OpenAI key inside a committed `SKILL.md` (plus 1 fine-grained GitHub PAT in a workflow and 1 MongoDB URI in `.env`). In contrast, in our targeted sample of **223** public home-folder/dotfile repos, **63 (28.3%)** contained at least one credential-like value (validity untested), including **29** `.codex/auth.json` files and **17** `.claude/.credentials.json` files. Separately, while Claude Code writes its ignore rule for `.claude/settings.local.json` to machine-local Git excludes rather than the repo's `.gitignore`, machine-local excludes do not travel across clones or Docker builds — and **85,760** `settings.local.json` files were publicly visible on GitHub (where GitGuardian independently counted **31,000+** leaked secrets across GitHub and Docker Hub).

---

## Prior art & what this study adds

Earlier security research established several of the underlying vulnerability classes:
- **Apiiro** and **GitGuardian** documented `.claude/settings.local.json` "Always allow" credential persistence (with GitGuardian counting 31,000+ leaked secrets across GitHub and Docker Hub).
- **Check Point Research** disclosed `.claude/settings.json` code-execution and key-exfiltration CVEs (`CVE-2025-59536` hooks/MCP RCE, `CVE-2026-21852` `ANTHROPIC_BASE_URL` / `apiKeyHelper` exfiltration, `CVE-2026-33068` trust-dialog bypass).
- **Aikido Security** coined *"PromptPwnd"* for indirect prompt injection against AI agents in CI/CD pipelines.
- **Cloud Security Alliance / Johns Hopkins / Aonan Guan** published *"Comment and Control"* and disclosed `CVE-2026-12537` (Google Gemini CLI / `run-gemini-cli` pre-sandbox command injection).
- **Pillar Security** documented invisible Unicode *"Rules File Backdoor"* attacks, and **Datadog / Snyk** examined `SKILL.md` / ToxicSkills risks.

What this study adds is a uniform, reproducible 20,000-repo baseline of what popular GitHub projects actually commit — including the star-tier adoption curve, hand-verified DevContainer `~/.claude`/`~/.codex` read-write host bind mounts, `SKILL.md` `` !`cmd` `` preprocessing, and opened CI coding-agent configurations — paired with a zero-dependency scanner (`offleash`) that checks both repo configs and local machine blast radius (`.env` Postgres table ownership, AWS IAM Policy Simulator, `kubectl auth can-i delete`, GitHub branch protection).

---

## Cohorts & completeness

| Cohort | Repos | Selection & completeness |
|---|---:|---|
| **Highly starred GitHub** | 20,000 | Public non-fork repos from 2,593 to 568,713 stars (median 5,006). Git tree truncated on 99 repos; >80 matched files capped on 425 repos; at least one file fetch error on 590 repos. |
| **Agent-config sample** | 1,037 | Relevance-ranked GitHub code search for committed agent configs (2 deliberate honeypot/benchmark repos excluded; 20 repos overlap with the 20,000 set). |
| **Home-folder / dotfile sample** | 223 | Relevance-ranked GitHub code search for single-machine files (transcripts, shell history, `.claude/.credentials.json`, `.codex/auth.json`, `.git-credentials`; 0 overlap with the 20,000 set). |

Because GitHub's search API can drop ties across pagination boundaries and default branches can move during collection, we describe the 20,000 cohort as *20,000 highly starred public non-fork repositories* rather than claiming an exhaustive rank threshold. For each repo we recorded a git-tree path census (up to 200 interesting paths), downloaded matched files (up to 80 per repo, ≤ 2 MB), and ran `offleash --repo-only --json`.

---

## 1. Adoption across 20,000 highly starred GitHub repos

| Star tier | Repos with AI agent files | Total repos | Share |
|---|---:|---:|---:|
| **50,000+ stars** | 295 | 549 | **53.7%** |
| **20,000 – 49,999 stars** | 608 | 1,574 | **38.6%** |
| **10,000 – 19,999 stars** | 772 | 2,598 | **29.7%** |
| **5,000 – 9,999 stars** | 1,219 | 5,299 | **23.0%** |
| **2,593 – 4,999 stars** | 1,744 | 9,980 | **17.5%** |
| **Total (exact sum)** | **4,638** | **20,000** | **23.2%** |

### File presence by ecosystem (20,000 repos)

| Committed file / folder | Repos | Share |
|---|---:|---:|
| **Any AI coding-agent file** | **4,638** | **23.2%** |
| `AGENTS.md` | 3,260 | 16.3% |
| `SKILL.md` (30,873 total files in census) | 2,455 | 12.3% |
| `CLAUDE.md` (1,505 ship both `CLAUDE.md` and `AGENTS.md`) | 2,053 | 10.3% |
| `.claude/` directory | 1,225 | 6.1% |
| `.agents/` directory (19,856 `.agents/skills/` files) | 1,006 | 5.0% |
| Cursor (`.cursorrules`, `.cursor/`) | 385 | 1.9% |
| MCP config (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`) | 313 | 1.6% |
| `.codex/` directory | 185 | 0.9% |
| `.github/agents/` or `.github/prompts/` | 160 | 0.8% |
| Gemini CLI (`GEMINI.md`, `.gemini/`) | 138 | 0.7% |
| `opencode.json` / Windsurf / Cline-Roo | 54 / 31 / 17 | <0.3% |
| `.cursorignore` (25 of 385 Cursor repos = 6.5%) | 48 | 0.24% |
| `.claudeignore` *(unsupported — Claude Code ignores it)* | 12 | 0.06% |
| `.aiignore` | 5 | 0.03% |

---

## 2. DevContainer "sandboxes" bind-mounting host credentials & `~/.claude`

Developers frequently run coding agents inside a DevContainer to isolate the agent from their laptop. Yet across the 20,000 repos, **43 unique repositories** declare host bind mounts of sensitive credential or escape paths inside `.devcontainer/devcontainer.json` (categories overlap; isolated Docker named volumes with `type=volume`, JSONC comments, and IDE extension IDs are excluded):

| Host path bind-mounted | Repos | Read-write | Read-only | Why it matters |
|---|---:|---:|---:|---|
| **`~/.claude`** | **10** | **10** | **0** | Exposes host OAuth tokens, cross-repo transcripts, and writable host `~/.claude/settings.json` hooks (container-to-host escape on the next host session). |
| **`~/.codex`** | **3** | **2** | **1** | Exposes host `~/.codex/auth.json` login (and writable host config on the 2 rw mounts). |
| **`~/.ssh`** | **13** | **6** | **7** | Even read-only mounts expose unencrypted host SSH private keys to processes inside the container. |
| **`/var/run/docker.sock`** | **21** | **21** | **0** | Often deliberate Docker-from-Docker dev setups, but grants root-equivalent host access to any process inside the container. |
| **`~/.npmrc` / `~/.config/gh`** | **2 / 2** | **2 / 1** | **0 / 1** | Exposes npm publish tokens or GitHub CLI OAuth tokens. |
| **`~/.git-credentials` / `~/.gnupg`** | **1 / 1** | **1 / 1** | **0 / 0** | Exposes saved git passwords or GPG signing keys. |

*Note:* A declaration in `devcontainer.json` only takes effect when a developer opens the repo in a DevContainer and the host path exists on their machine.

```jsonc
// Seen in 10 top repos (all 10 read-write): exposes host OAuth tokens + writable host hooks
"mounts": ["source=${localEnv:HOME}/.claude,target=/home/vscode/.claude,type=bind"]

// Safer alternative: isolated Docker named volume per container
"mounts": ["source=claude-cfg-${devcontainerId},target=/home/vscode/.claude,type=volume"]
```

You can check any repo immediately (offline, zero cloud accounts needed):
```bash
uvx offleash --repo-only --fixes .
```

---

## 3. Executable configs, skills, MCP servers & opened CI coding agents

| Finding (20,000 highly starred repos) | Repos | Detail |
|---|---:|---|
| Claude Code shell hooks in `.claude/settings*.json` | **197** | 45.8% of the 430 repos with committed Claude settings; **74** fire on `SessionStart` |
| Claude shell-executing helpers (`statusLine.command`) | **8** | `CVE-2025-59536` / `CVE-2026-21852` config surface |
| Risky Bash allow rules / `Bash(*)` / `bypassPermissions` | **69 / 8 / 3** | Read-only rules (`git status`, `kubectl get`) excluded |
| `enableAllProjectMcpServers: true` / wildcard `mcp__*` | **11 / 11** | Auto-enables all repo MCP servers or tools |
| `SKILL.md` / `.claude/commands/` `` !`cmd` `` preprocessing | **32** | 3 repos interpolate unquoted `$ARGUMENTS` or `$1` inside `` !`...` `` |
| Skills/instructions positively instructing `curl … \| sh` or `bash` | **132** | Verified against negative instructions ("never run curl \| sh") |
| Unpinned `npx`/`uvx` MCP servers | **95** | Top packages: `@playwright/mcp@latest`, `chrome-devtools-mcp@latest`, `shadcn@latest`, `@eslint/mcp@latest` |
| Remote third-party HTTP/HTTPS MCP endpoints | **93** | External MCP hosts outside localhost |
| VS Code tasks set to run on `folderOpen` | **10** | Executes automatically when workspace trust is accepted |
| Official CI coding-agent actions | **268** | `claude-code-action` (242), `codex-action` (19), `run-gemini-cli` (10) |
| … `allowed_non_write_users: "*"` | **37** | Explicitly opens `claude-code-action` to any GitHub account (**24** with write permissions) |
| … `pull_request_target` with coding agent | **52** | Runs in base-repo secret context (**25** also check out `pull_request.head` in the same workflow) |
| … `--dangerously-skip-permissions` / `--yolo` in CI | **20** | Permission prompts disabled inside GitHub Actions |
| … untrusted trigger + write on opened or ungated action | **16** | Excludes default write-gated `claude-code-action` quickstarts |
| … `secrets: inherit` passed to coding-agent workflow | **7** | Passes all repository secrets to the called workflow |
| … official CI coding-agent action pinned to mutable tag | **157** | Not pinned to a 40-char commit SHA (`info`) |
| Personal `.claude/settings.local.json` committed | **63** | Meant to stay local to one developer's machine |
| Hidden Unicode Tag / BiDi chars in instructions | **0 malicious** | The 1 match in 20,000 repos was a security-education skill demonstrating the attack |

*Note on trust boundaries:* Claude Code hooks and VS Code `folderOpen` tasks do **not** run on `git clone`; they run after a developer opens the repo and accepts workspace trust. Treat `.claude/settings.json`, `.mcp.json`, `.devcontainer/devcontainer.json`, and `SKILL.md` like `Makefile` or `package.json` scripts.

```yaml
# Schematic CI hardening: avoid allowed_non_write_users: "*", gate actors, and pin action SHAs
on: [issue_comment]
permissions:
  contents: read
  pull-requests: write
jobs:
  agent:
    runs-on: ubuntu-latest
    if: contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), github.event.comment.author_association)
    steps:
      - uses: anthropics/claude-code-action@<40-char-commit-sha>
```

---

## 4. Targeted samples: long-tail agent configs (1,037) & home-folder backups (223)

Popular open-source repos rarely leak raw secrets in committed agent configs: across the 20,000 highly starred repos, hand review confirmed **1** credential-like OpenAI key inside a committed `SKILL.md` (plus 1 fine-grained GitHub PAT in a workflow and 1 MongoDB URI in `.env`). Targeted code-search samples of personal repos and public dotfile backups show much higher exposure (because these samples are relevance-ranked rather than random draws, percentages describe those samples only):

### Home-folder & dotfile backup sample (223 repos)

| Finding (credential-like values, validity untested) | Repos | Share |
|---|---:|---:|
| Shell history committed (`.zsh_history`, `.bash_history`) | 43 | 19.3% |
| Claude Code session transcripts (`.claude/projects/*.jsonl`) | 33 | 14.8% |
| aider settings or chat history | 33 | 14.8% |
| Codex login (`.codex/auth.json`) | 29 | 13.0% |
| Claude Code shell snapshots | 20 | 9.0% |
| Claude subscription login (`.claude/.credentials.json`) | 17 | 7.6% |
| Saved git passwords (`.git-credentials`) | 11 | 4.9% |
| **Any credential-like value** | **63** | **28.3%** |

In the 1,037-repo agent-config sample: **181 (17.5%)** shipped Claude hooks, **124 (12.0%)** committed `settings.local.json`, **117 (11.3%)** pre-approved risky Bash commands, **36 (3.5%)** committed `~/.claude.json`, and **14 (1.4%)** contained a credential-like value.

### `settings.local.json` and machine-local excludes

When Claude Code creates `.claude/settings.local.json`, it registers an ignore rule in machine-local Git excludes rather than modifying the repository's `.gitignore`. Machine-local excludes do not travel across fresh clones or container builds (`COPY . .`), and we observed **85,760** committed `settings.local.json` files on GitHub (alongside GitGuardian's independent count of **31,000+** leaked secrets in those files across GitHub and Docker Hub).

---

## What to do

1. **Add agent state and local settings to your project `.gitignore` and `.dockerignore` (plus `~/.gitignore_global`):**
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
   *(If a file was already tracked, also run `git rm --cached <file>` and revoke/rotate any exposed credentials.)*
2. **Use real controls, not `.claudeignore`.** Claude Code does not support `.claudeignore`. Configure `permissions.deny` (e.g. `Read(.env*)`) plus Claude Code's OS-level sandbox (`sandbox.filesystem.denyRead` + `allowUnsandboxedCommands: false` so Bash commands like `cat .env` are blocked too), and set `"disableSkillShellExecution": true` if you don't need `` !`cmd` `` preprocessing. For Cursor, configure `.cursorignore`.
3. **Never click "Always allow" on commands with inline passwords or tokens.** Pass credentials through environment variables or `.pgpass` instead.
4. **Don't bind-mount `~/.claude`, `~/.codex`, or `~/.ssh` into DevContainers.** Use isolated Docker named volumes (`type=volume`) for container agent config, and remove `/var/run/docker.sock` mounts unless Docker-from-Docker is strictly required.
5. **Harden CI coding agents.** Avoid `allowed_non_write_users: "*"` and `pull_request_target` with PR-head checkouts, pass untrusted event bodies via env vars (never inside `run:`), and pin third-party actions to 40-char commit SHAs.
6. **Check both repo configs and local machine blast radius with `offleash`:**
   ```bash
   uvx offleash --repo-only --fixes .   # audit tracked repo files (offline)
   uvx offleash --fixes                 # repo configs + local .env/AWS/Kube/SSH targets (offline)
   uvx offleash --live                  # read-only verification of Postgres/AWS/Kube/GitHub rights
   ```

---

## Disclosure & methodology limits

- **Responsible disclosure:** We never tested, authenticated with, or used any discovered credential. Before publication, we privately notified **Anthropic Security** (via email and Anthropic's HackerOne intake for the 17 `.claude/.credentials.json` repos and `settings.local.json` persistence), **OpenAI Security** (regarding the 29 `.codex/auth.json` repos), and **74** reachable repository owners via public profile or commit-author emails. All downloaded credential-bearing files and owner-outreach records were deleted prior to making this repository public; elapsed time does not guarantee every recipient has rotated keys, so no identifying repository names, hosts, or search queries are published.
- **What a repo scan cannot see:** Public repository scans observe only committed files — not a developer's user-level `~/.claude/settings.json`, enterprise managed policies, OS sandboxing, or local `.git/info/exclude`.
- **Completeness & file limits:** Across the 20,000 repos, 99 had truncated GitHub git trees, 425 hit the 80-file download cap, and 590 had at least one transient file fetch error (see [study/aggregate_summary.json](aggregate_summary.json)).
- **Heuristic detection:** Because no credential was tested live, counts reflect credential-shaped strings that passed placeholder, entropy, and local-host filters; rare/high-severity hits in the 20,000 cohort were hand-reviewed to remove test fixtures, though some revoked tokens may remain.
