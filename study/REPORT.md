# What AI coding agents leave behind in 20,000 popular GitHub repos

*December 2026. An empirical snapshot of **20,000 highly starred public non-fork GitHub repositories** (2,593 to 568,713 stars, median 5,006) plus two targeted samples (**1,037** agent-config repos and **223** home-folder/dotfile repos; 20 repos overlap between the 20,000 set and the 1,037 sample, for **21,240 unique repositories**), scanned with `offleash --repo-only`.*

*Aggregate counts only: no repository name, username, hostname, raw credential, or copy-pasteable search query is published, and no credential-like value was ever tested or used. Sanitized totals are saved in [study/aggregate_summary.json](aggregate_summary.json).*

---

## Key findings

1. **Over half of the sampled repos with at least 50,000 stars commit AI coding-agent files, and `SKILL.md` appears in more repos than `CLAUDE.md`.** Across the 20,000 highly starred repos, **4,638 (23.2%)** contain AI coding-agent files, rising monotonically with stars to **53.7% (295 of 549)** at 50,000 stars or more. In this snapshot, `AGENTS.md` leads (**3,260 repos / 16.3%**), followed by **`SKILL.md` (2,455 repos / 12.3%, 30,873 files in census)** and `CLAUDE.md` (**2,053 repos / 10.3%**; 1,505 also contain `AGENTS.md`).
2. **DevContainer "sandboxes" bind-mount host `~/.claude` (all 10 read-write) and `~/.codex` directly into the container.** Excluding Docker named volumes (`type=volume`), comments, and IDE extension IDs, **43** of the 20,000 repos bind-mount sensitive host paths into `.devcontainer/devcontainer.json`: **10** specify a mount for `~/.claude` (**all 10 read-write**), **3** bind-mount `~/.codex` (2 read-write, 1 read-only), **13** bind-mount `~/.ssh` (6 read-write, 7 read-only), **21** mount `/var/run/docker.sock` (which can give a container broad access to the Docker daemon), and smaller numbers mount `~/.npmrc` (2), `~/.config/gh` (2), `~/.git-credentials` (1), and `~/.gnupg` (1). The mount may share settings, transcripts and any credentials stored in that directory. On macOS Claude Code normally uses Keychain. See [Claude Code authentication](https://code.claude.com/docs/en/authentication).
3. **Hooks, skills and MCP servers in the 20,000 repositories**
   - **197** ship `.claude/settings*.json` shell hooks (**45.8%** of the 430 repos with committed Claude settings), including **74** with `SessionStart` hooks and **8** with shell-executing helper fields (`statusLine.command`).
   - **32** use Claude Code's `` !`cmd` `` dynamic preprocessing syntax in `SKILL.md` / `.claude/commands/` (**3** interpolate unquoted `$ARGUMENTS` or `$1` inside `` !`...` ``).
   - **95** commit unpinned `npx`/`uvx` MCP servers (`@playwright/mcp@latest`, `chrome-devtools-mcp@latest`, `shadcn@latest`, `@eslint/mcp@latest`), **93** point MCP at remote third-party endpoints, **132** positively instruct `curl … | sh` or `bash` inside skill/instruction files, and **10** configure VS Code tasks to run on `folderOpen`.
   - Only **25 of 385** Cursor-adopting repos (**6.5%**) commit `.cursorignore` (48 across all 20,000), and **12** repos commit a `.claudeignore` file even though Claude Code explicitly documents that `.claudeignore` has no effect.
4. **268 repos reference official CI coding agents, with 37 opening `allowed_non_write_users: "*"` and 52 using `pull_request_target`.** Across the 20,000 repos, **268** reference `anthropics/claude-code-action` (242), `openai/codex-action` (19), or `google-github-actions/run-gemini-cli` (10). Because `claude-code-action` enforces repository write access internally by default, Anthropic's standard quickstart template is **not** counted as ungated. We found **37** repos that explicitly set `allowed_non_write_users: "*"` (**24** with code/PR write permissions), **52** trigger a coding agent on `pull_request_target` (**25** check out `github.event.pull_request.head` in the same workflow), **20** pass `--dangerously-skip-permissions` or `--yolo` in CI, **16** combine untrusted triggers + write access with an opened or ungated action, **7** pass `secrets: inherit`, and **157** pin an official coding-agent action to a mutable tag (`@v1`/`@main`) instead of a 40-char commit SHA.
5. **We found credential-like values in 63 of 223 targeted home-folder repositories.** This includes 29 repositories with Codex login files and 17 with Claude login files. We never tested their validity. The samples were selected by file type, so this rate applies only to the sample.

---

## Prior art & what this study adds

- Apiiro and [GitGuardian](https://blog.gitguardian.com/claude-code-settings-local-json-secrets-docker-hub/) examined sensitive values saved in local Claude settings. GitGuardian reported 31,088 secrets on public GitHub and 613 more in Docker Hub images.
- [Check Point Research](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/) documented two Claude Code configuration issues. [Anthropic](https://github.com/anthropics/claude-code/security/advisories/GHSA-mmgp-wc2j-qcv7) published a separate advisory about workspace trust.
- [Aikido Security](https://www.aikido.dev/blog/promptpwnd-github-actions-ai-agents) described PromptPwnd in CI. [Cloud Security Alliance](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-coding-agent-ci-prompt-injection-202608/) reviewed the work of Aonan Guan and collaborators at Johns Hopkins and subsequent findings by [Novee Security](https://github.com/advisories/GHSA-wpqr-6v78-jr5g), credited with CVE-2026-12537.
- [Pillar Security](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents) documented risks in editor rules. [Datadog](https://securitylabs.datadoghq.com/articles/malicious-skills-supply-chain-risks-in-coding-agents-with-dynamic-context/) and [Snyk](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/) studied coding-agent skills.

We examined committed agent files, Dev Container mounts and CI settings across the same 20,000 public repositories. The scanner is available in this repository.

---

## Cohorts & completeness

| Cohort | Repos | Selection & completeness |
|---|---:|---|
| **Highly starred GitHub** | 20,000 | Public non-fork repos from 2,593 to 568,713 stars (median 5,006). Git tree truncated on 99 repos; >80 matched files capped on 425 repos; at least one file fetch error on 590 repos. |
| **Agent-config sample** | 1,037 | Relevance-ranked GitHub code search for committed agent configs (2 deliberate honeypot/benchmark repos excluded; 20 repos overlap with the 20,000 set). |
| **Home-folder / dotfile sample** | 223 | Relevance-ranked GitHub code search for single-machine files (transcripts, shell history, `.claude/.credentials.json`, `.codex/auth.json`, `.git-credentials`; 0 overlap with the 20,000 set). |

GitHub search can drop ties across page boundaries, and default branches can move during collection. We cannot establish an exact ranking. For each repo we recorded a git-tree path census (up to 200 interesting paths), downloaded matched files (up to 80 per repo, ≤ 2 MB), and ran `offleash --repo-only --json`.

---

## 1. Which agent files do projects commit?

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

## 2. Which host files can a development container access?

Developers frequently run coding agents inside a DevContainer to isolate the agent from their laptop. Yet across the 20,000 repos, **43 unique repositories** declare host bind mounts of sensitive credential or escape paths inside `.devcontainer/devcontainer.json` (categories overlap; isolated Docker named volumes with `type=volume`, JSONC comments, and IDE extension IDs are excluded):

| Host path bind-mounted | Repos | Read-write | Read-only | Why it matters |
|---|---:|---:|---:|---|
| **`~/.claude`** | **10** | **10** | **0** | May share settings, transcripts and any credentials stored in the mounted directory. |
| **`~/.codex`** | **3** | **2** | **1** | May share local login files and settings. |
| **`~/.ssh`** | **13** | **6** | **7** | Read-only access can reveal private key files. |
| **`/var/run/docker.sock`** | **21** | **21** | **0** | May grant broad access to the Docker daemon. |
| **`~/.npmrc` / `~/.config/gh`** | **2 / 2** | **2 / 1** | **0 / 1** | May expose npm publish tokens or GitHub CLI OAuth tokens. |
| **`~/.git-credentials` / `~/.gnupg`** | **1 / 1** | **1 / 1** | **0 / 0** | May expose saved git passwords or GPG signing keys. |

*Note:* We observed configuration files. We could not determine which containers were run or which files existed on a developer’s machine.

Example of a read-write host mount

```json
{
  "mounts": [
    "source=${localEnv:HOME}/.claude,target=/home/vscode/.claude,type=bind"
  ]
}
```

Separate container state in a named volume

```json
{
  "mounts": [
    "source=claude-cfg-${devcontainerId},target=/home/vscode/.claude,type=volume"
  ]
}
```

The following command checks tracked files as they exist on disk in a Git checkout. `uvx` may download the package. The scan itself runs offline and prints suggestions without editing the checkout.
```bash
uvx offleash@0.1.0 --repo-only --fixes .
```

---

## 3. Hooks, skills, MCP servers and CI workflows

Each number counts repositories with a matching configuration. One repository may match multiple categories. Effective access also depends on job conditions, action versions and token permissions.

| Finding (20,000 highly starred repos) | Repos | Detail |
|---|---:|---|
| Claude Code shell hooks in `.claude/settings*.json` | **197** | 45.8% of the 430 repos with committed Claude settings; **74** specify `SessionStart` |
| Claude shell-executing helpers (`statusLine.command`) | **8** | `CVE-2025-59536` / `CVE-2026-21852` config surface |
| Risky Bash allow rules / `Bash(*)` / `bypassPermissions` | **69 / 8 / 3** | Read-only rules (`git status`, `kubectl get`) excluded |
| `enableAllProjectMcpServers: true` / wildcard `mcp__*` | **11 / 11** | Auto-enables all repo MCP servers or tools |
| `SKILL.md` / `.claude/commands/` `` !`cmd` `` preprocessing | **32** | 3 repos interpolate unquoted `$ARGUMENTS` or `$1` inside `` !`...` `` |
| Skills/instructions positively instructing `curl … \| sh` or `bash` | **132** | Verified against negative instructions ("never run curl \| sh") |
| Unpinned `npx`/`uvx` MCP servers | **95** | Top packages: `@playwright/mcp@latest`, `chrome-devtools-mcp@latest`, `shadcn@latest`, `@eslint/mcp@latest` |
| Remote third-party HTTP/HTTPS MCP endpoints | **93** | External MCP hosts outside localhost |
| VS Code tasks set to run on `folderOpen` | **10** | Configured to run on folder open, subject to user settings |
| Official CI coding-agent actions | **268** | `claude-code-action` (242), `codex-action` (19), `run-gemini-cli` (10) |
| … `allowed_non_write_users: "*"` | **37** | Allows non-writers at the action level, subject to other checks (**24** with write permissions) |
| … `pull_request_target` with coding agent | **52** | Runs in base-repo secret context (**25** also check out `pull_request.head` in the same workflow) |
| … `--dangerously-skip-permissions` / `--yolo` in CI | **20** | Permission prompts disabled inside GitHub Actions |
| … untrusted trigger + write on opened or ungated action | **16** | Excludes default write-gated `claude-code-action` quickstarts |
| … `secrets: inherit` passed to coding-agent workflow | **7** | Passes secrets available to the calling workflow |
| … official CI coding-agent action pinned to mutable tag | **157** | Not pinned to a 40-char commit SHA (`info`) |
| Personal `.claude/settings.local.json` committed | **63** | Meant to stay local to one developer's machine |
| Hidden Unicode Tag / BiDi chars in instructions | **0 malicious** | The 1 match in 20,000 repos was a security-education skill demonstrating the attack |

*Note on trust boundaries:* Claude Code hooks and VS Code `folderOpen` tasks do **not** run on `git clone`; execution depends on client, mode and trust settings. Treat `.claude/settings.json`, `.mcp.json`, `.devcontainer/devcontainer.json`, and `SKILL.md` like `Makefile` or `package.json` scripts.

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

## 4. Two targeted samples of agent configurations and home-folder backups

We examined two targeted, relevance-ranked samples. The percentages below describe these samples only. We did not test credential validity.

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

When Claude Code creates `.claude/settings.local.json`, it can add a global Git exclusion on that machine. We could not observe those exclusions. Docker uses its own ignore rules. See [Claude Code settings](https://code.claude.com/docs/en/settings).

---

## What to do

1. **Add agent state and local settings to your project `.gitignore` and `.dockerignore` after checking for any examples you want to share.**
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
2. **Review file permissions.** [Claude Code permissions](https://code.claude.com/docs/en/permissions) explains why `.claudeignore` has no effect. Check sandbox settings separately.
3. **Never click "Always allow" on commands with inline passwords or tokens.** Pass credentials through environment variables or `.pgpass` instead.
4. **Don't bind-mount `~/.claude`, `~/.codex`, or `~/.ssh` into DevContainers.** Use isolated Docker named volumes (`type=volume`) for container agent config, and remove `/var/run/docker.sock` mounts unless Docker-from-Docker is strictly required.
5. **Harden CI coding agents.** Avoid `allowed_non_write_users: "*"` and `pull_request_target` with PR-head checkouts, pass untrusted event bodies via env vars (never inside `run:`), and pin third-party actions to 40-char commit SHAs.
6. **Check repository files or include local configuration with `offleash`.**
   ```bash
   uvx offleash@0.1.0 --repo-only --fixes .   # audit tracked repo files (offline)
   uvx offleash@0.1.0 --fixes                 # repo configs + local .env/AWS/Kube/SSH targets (offline)
   ```

---

## Disclosure & methodology limits

- **Responsible disclosure:** We never tested, authenticated with, or used any discovered credential. Before publication, we privately notified **Anthropic Security** (via email and Anthropic's HackerOne intake for the 17 `.claude/.credentials.json` repos and `settings.local.json` persistence), **OpenAI Security** (regarding the 29 `.codex/auth.json` repos), and **74** reachable repository owners via public profile or commit-author emails. All downloaded credential-bearing files and owner-outreach records were deleted prior to making this repository public; elapsed time does not guarantee every recipient has rotated keys, so no identifying repository names, hosts, or search queries are published.
- **What a repo scan cannot see:** Public repository scans observe only committed files — not a developer's user-level `~/.claude/settings.json`, enterprise managed policies, OS sandboxing, or local `.git/info/exclude`.
- **Completeness & file limits:** Across the 20,000 repos, 99 had truncated GitHub git trees, 425 hit the 80-file download cap, and 590 had at least one transient file fetch error (see [study/aggregate_summary.json](aggregate_summary.json)).
- **Heuristic detection:** Because no credential was tested live, counts reflect credential-shaped strings that passed placeholder, entropy, and local-host filters; rare/high-severity hits in the 20,000 cohort were hand-reviewed to remove test fixtures, though some revoked tokens may remain.
