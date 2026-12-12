"""Build a sanitized, mathematically verified aggregate_summary.json from raw study results.

Outputs aggregate counts and methodology metadata ONLY (zero repo names, usernames,
hosts, credentials, or search queries). Every tier sum is asserted against its total.
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

_RE_CLAUDE_ACT = re.compile(r"anthropics/claude-code-action", re.I)
_RE_CODEX_ACT = re.compile(r"openai/codex-action", re.I)
_RE_GEMINI_ACT = re.compile(r"google-github-actions/run-gemini-cli", re.I)
_RE_PRT = re.compile(r"(?m)^\s*pull_request_target\s*:|\bon\s*:\s*\[[^\]]*\bpull_request_target\b")
_RE_PR_HEAD = re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref)")
_RE_OPEN_WILD = re.compile(r'allowed_non_write_users\s*:\s*["\']?\*', re.I)
_RE_WRITE = re.compile(r"(?m)^\s*(?:contents|pull-requests|packages|actions)\s*:\s*write|permissions\s*:\s*write-all")
_RE_CURL_SH = re.compile(r"(?:curl|wget)[^\n|]{0,120}\|\s*(?:ba|z)?sh\b")
_RE_PROHIBIT = re.compile(r"(?i)\b(never|don't|do not|avoid|forbid|block|deny|bad)\b")


def has_agent_file(tc: list[str]) -> bool:
    names = {Path(p).name for p in tc}
    if names & {"AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules",
                ".clinerules", ".mcp.json", "SKILL.md", "opencode.json"}:
        return True
    return any(
        p.startswith((".claude/", ".cursor/", ".codex/", ".agents/", ".github/copilot",
                      ".github/instructions/", ".github/agents/", ".github/prompts/",
                      ".windsurf/", ".roo/", ".kiro/", ".continue/", ".aider"))
        or any(f"/{pref}" in p for pref in (".claude/", ".cursor/", ".codex/", ".agents/", ".windsurf/"))
        or p.endswith("mcp.json")
        for p in tc
    )


def build(top20k_dir: Path, rescan_dir: Path, out_path: Path) -> dict:
    rows = [json.loads(l) for l in (top20k_dir / "results.jsonl").read_text().splitlines() if l.strip()]
    repos_dir = top20k_dir / "repos"
    n = len(rows)
    assert n == 20000, f"expected 20000 rows, got {n}"

    stars = [r.get("stars", 0) for r in rows]
    completeness = {
        "repos_scanned": n,
        "stars_min": min(stars),
        "stars_median": sorted(stars)[n // 2],
        "stars_max": max(stars),
        "truncated_git_trees": sum(1 for r in rows if r.get("truncated")),
        "file_capped_over_80": sum(1 for r in rows if r.get("matched", 0) > 80),
        "repos_with_any_fetch_error": sum(1 for r in rows if r.get("fetch_errors")),
    }

    # Reconciled adoption by star tier
    tier_defs = [
        ("50,000+", 50000, 10**9),
        ("20,000-49,999", 20000, 50000),
        ("10,000-19,999", 10000, 20000),
        ("5,000-9,999", 5000, 10000),
        ("2,593-4,999", 0, 5000),
    ]
    tiers = []
    sum_ag, sum_n = 0, 0
    for label, lo, hi in tier_defs:
        sub = [r for r in rows if lo <= r.get("stars", 0) < hi]
        ag = sum(1 for r in sub if has_agent_file(r.get("tree_census", [])))
        sum_ag += ag
        sum_n += len(sub)
        tiers.append({"tier": label, "agent_repos": ag, "total_repos": len(sub),
                      "pct": round(100 * ag / len(sub), 1)})
    overall_ag = sum(1 for r in rows if has_agent_file(r.get("tree_census", [])))
    assert sum_n == n and sum_ag == overall_ag

    # Ecosystem file presence
    eco = Counter()
    skill_files_total = 0
    agents_skills_total = 0
    cursor_has_ignore = 0
    for r in rows:
        tc = r.get("tree_census", [])
        names = {Path(p).name for p in tc}
        if "AGENTS.md" in names: eco["AGENTS.md"] += 1
        if "SKILL.md" in names: eco["SKILL.md"] += 1
        if "CLAUDE.md" in names: eco["CLAUDE.md"] += 1
        if "CLAUDE.md" in names and "AGENTS.md" in names: eco["both_CLAUDE_and_AGENTS"] += 1
        if any(p.startswith(".claude/") or "/.claude/" in p for p in tc): eco[".claude/"] += 1
        if any(p.startswith(".agents/") or "/.agents/" in p for p in tc): eco[".agents/"] += 1
        is_cursor = ".cursorrules" in names or any(p.startswith(".cursor/") or "/.cursor/" in p for p in tc)
        if is_cursor:
            eco["Cursor"] += 1
            if ".cursorignore" in names:
                cursor_has_ignore += 1
        if ".mcp.json" in names or any(p.endswith("mcp.json") for p in tc): eco["MCP_config"] += 1
        if any(p.startswith(".codex/") or "/.codex/" in p for p in tc): eco[".codex/"] += 1
        if any(p.startswith((".github/copilot", ".github/instructions/")) for p in tc): eco["Copilot_instructions"] += 1
        if any(p.startswith((".github/agents/", ".github/prompts/")) for p in tc): eco[".github/agents_or_prompts"] += 1
        if "GEMINI.md" in names or any(p.startswith(".gemini/") or "/.gemini/" in p for p in tc): eco["Gemini_CLI"] += 1
        if "opencode.json" in names: eco["opencode.json"] += 1
        if ".windsurfrules" in names or any(p.startswith(".windsurf/") or "/.windsurf/" in p for p in tc): eco["Windsurf"] += 1
        if ".clinerules" in names or any(p.startswith(".roo/") for p in tc): eco["Cline_or_Roo"] += 1
        if ".cursorignore" in names: eco[".cursorignore"] += 1
        if ".claudeignore" in names: eco[".claudeignore_unsupported"] += 1
        if ".aiignore" in names: eco[".aiignore"] += 1
        skill_files_total += sum(1 for p in tc if Path(p).name == "SKILL.md")
        agents_skills_total += sum(1 for p in tc if p.startswith(".agents/skills/") or "/.agents/skills/" in p)

    # Rule counts directly from hardened offleash results.jsonl
    by_rule: dict[str, set[str]] = defaultdict(set)
    claude_settings_repos: set[str] = set()
    any_hook_repos: set[str] = set()
    devc_mount_cats: dict[str, dict[str, set[str]]] = defaultdict(lambda: {"rw": set(), "ro": set()})
    ci_official = {k: set() for k in ("any", "claude", "codex", "gemini", "prt_head_checkout", "open_wild_write")}
    curl_pipe_sh_positive: set[str] = set()

    for r in rows:
        repo = r["repo"]
        d = repos_dir / repo.replace("/", "__")
        for rel, kind in r.get("files", []):
            if kind == "claude-settings":
                claude_settings_repos.add(repo)
            elif kind == "gh-workflow":
                fp = d / rel
                if fp.exists():
                    txt = fp.read_text(errors="ignore")
                    c, x, g = bool(_RE_CLAUDE_ACT.search(txt)), bool(_RE_CODEX_ACT.search(txt)), bool(_RE_GEMINI_ACT.search(txt))
                    if c or x or g: ci_official["any"].add(repo)
                    if c: ci_official["claude"].add(repo)
                    if x: ci_official["codex"].add(repo)
                    if g: ci_official["gemini"].add(repo)
                    if (c or x or g) and _RE_PRT.search(txt) and _RE_PR_HEAD.search(txt):
                        ci_official["prt_head_checkout"].add(repo)
                    if (c or x or g) and _RE_OPEN_WILD.search(txt) and _RE_WRITE.search(txt):
                        ci_official["open_wild_write"].add(repo)
            elif kind == "instructions":
                fp = d / rel
                if fp.exists():
                    txt = fp.read_text(errors="ignore")
                    for mm in _RE_CURL_SH.finditer(txt):
                        ls = txt.rfind("\n", 0, mm.start()) + 1
                        if not _RE_PROHIBIT.search(txt[ls:mm.start() + 5]):
                            curl_pipe_sh_positive.add(repo)
                            break
        for f in r["findings"]:
            rule = f.get("rule") or f.get("system")
            by_rule[rule].add(repo)
            if rule in ("claude.hooks", "claude.hook-session-start"):
                any_hook_repos.add(repo)
            if rule == "devcontainer.host-credential-mount":
                m = re.search(r"bind-mounts host (\S+) \((read-write|read-only)\)", f["message"])
                if m:
                    cat, mode = m.group(1), ("ro" if m.group(2) == "read-only" else "rw")
                    devc_mount_cats[cat][mode].add(repo)

    devc_summary = {}
    for cat, sets in sorted(devc_mount_cats.items(), key=lambda kv: -len(kv[1]["rw"] | kv[1]["ro"])):
        rw = sets["rw"]
        ro = sets["ro"] - rw  # if a repo has both rw and ro for same path, count as rw
        devc_summary[cat] = {"total": len(rw | ro), "read_write": len(rw), "read_only": len(ro)}

    # Check cross-cohort overlap with rescan cohorts
    top_names = {r["repo"].lower() for r in rows}
    rescan_rows = [json.loads(l) for l in (rescan_dir / "results.jsonl").read_text().splitlines() if l.strip()]
    overlap_agent = sum(1 for r in rescan_rows if not r["source"].startswith("t:") and r["repo"].lower() in top_names)
    overlap_home = sum(1 for r in rescan_rows if r["source"].startswith("t:") and r["repo"].lower() in top_names)

    summary = {
        "completeness": completeness,
        "adoption": {
            "total_agent_repos": overall_ag,
            "total_agent_pct": round(100 * overall_ag / n, 1),
            "by_star_tier": tiers,
            "ecosystem_counts": dict(eco.most_common()),
            "skill_md_files_in_census": skill_files_total,
            "agents_skills_files_in_census": agents_skills_total,
            "cursor_repos_with_cursorignore": cursor_has_ignore,
        },
        "claude_settings_repos": len(claude_settings_repos),
        "claude_any_hook_repos": len(any_hook_repos),
        "devcontainer_bind_mounts": {
            "unique_repos": len(by_rule["devcontainer.host-credential-mount"]),
            "by_host_path": devc_summary,
        },
        "ci_official_actions": {k: len(v) for k, v in ci_official.items()},
        "instructions_positive_curl_pipe_sh_repos": len(curl_pipe_sh_positive),
        "rules_unique_repos": {k: len(v) for k, v in sorted(by_rule.items(), key=lambda kv: -len(kv[1]))},
        "cross_cohort_overlap": {
            "agent_config_sample_in_top20k": overlap_agent,
            "home_folder_sample_in_top20k": overlap_home,
        },
    }
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


if __name__ == "__main__":
    s = build(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]))
    print(json.dumps(s, indent=2))
