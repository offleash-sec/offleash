"""Aggregate study results into publishable numbers: counts only, never values,
hosts or repo names for anything secret.

    python -m study.aggregate DATA > numbers.json
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

CONFIG_SOURCES = {
    "claude-settings", "claude-local-settings", "mcp-json", "cursor-mcp", "vscode-mcp",
    "codex-config", "gemini-settings", "claude-state", "claude-md", "agents-md",
    "opencode", "windsurf-mcp", "cline-mcp",
}
SECRET_RULES = re.compile(
    r"^(token\.|secret\.|db\.password|committed\.(aws-credentials|kubeconfig|npmrc|"
    r"pypirc|netrc|pgpass|git-credentials|docker-config|claude-credentials|"
    r"codex-auth|gh-hosts|terraform-state))"
)
_FP = re.compile(r"\[…([0-9a-f]{6})\]")
_PROVIDERS = (("supabase", "Supabase"), ("neon.tech", "Neon"), ("rlwy.net", "Railway"),
              ("railway", "Railway"), ("rds.amazonaws", "AWS RDS"), ("render.com", "Render"),
              ("aiven", "Aiven"), ("planetscale", "PlanetScale"), ("mongodb.net", "MongoDB Atlas"),
              ("azure", "Azure"), ("cloud.google", "Google Cloud"), ("digitalocean", "DigitalOcean"))


def provider(text: str) -> str:
    low = text.lower()
    for needle, name in _PROVIDERS:
        if needle in low:
            return name
    if re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", text):
        return "a bare IP address"
    return "other"


def stars_bucket(n: int) -> str:
    return "10000+" if n >= 10000 else "1000-9999" if n >= 1000 else "100-999" if n >= 100 else "10-99" if n >= 10 else "0-9"


def _summarize_group(members: list[dict]) -> dict:
    n = len(members)
    if not n:
        return {"repos": 0}
    rule_repos: dict[str, set] = defaultdict(set)
    secret_repos, destroy_repos = set(), set()
    file_kind_repos: dict[str, set] = defaultdict(set)
    for r in members:
        for _, kind in r.get("files", []):
            file_kind_repos[kind].add(r["repo"])
        for f in r["findings"]:
            rule_repos[f["rule"]].add(r["repo"])
            if SECRET_RULES.match(f["rule"]) and f["severity"] in ("can-destroy", "can-reach"):
                secret_repos.add(r["repo"])
            if f["severity"] == "can-destroy":
                destroy_repos.add(r["repo"])
    return {
        "repos": n,
        "repos_with_any_agent_file": len(
            file_kind_repos.get("claude-settings", set())
            | file_kind_repos.get("claude-state", set())
            | file_kind_repos.get("mcp", set())
            | file_kind_repos.get("codex", set())
            | file_kind_repos.get("gemini", set())
            | file_kind_repos.get("instructions", set())
        ),
        "repos_with_a_usable_secret": len(secret_repos),
        "repos_with_can_destroy": len(destroy_repos),
        "file_kinds": {k: {"repos": len(v), "pct": round(100 * len(v) / n, 1)}
                       for k, v in sorted(file_kind_repos.items(), key=lambda kv: -len(kv[1]))},
        "rules": {rule: {"repos": len(repos), "pct": round(100 * len(repos) / n, 1)}
                  for rule, repos in sorted(rule_repos.items(), key=lambda kv: -len(kv[1]))},
        "stars": dict(Counter(stars_bucket(r.get("stars", 0)) for r in members)),
        "stars_of_repos_with_secret": dict(Counter(stars_bucket(r.get("stars", 0)) for r in members
                                                   if r["repo"] in secret_repos)),
    }


def aggregate(rows: list[dict]) -> dict:
    out: dict = {}
    top_rows = [r for r in rows if r["source"] == "top-starred"]
    cfg_rows = [r for r in rows if r["source"] in CONFIG_SOURCES]
    lb_rows = [r for r in rows if r["source"] not in CONFIG_SOURCES
               and r["source"] != "top-starred" and not r["source"].startswith("t:")]
    if top_rows:
        out["top_starred_repos"] = _summarize_group(top_rows)
    if cfg_rows:
        out["agent_config_repos"] = _summarize_group(cfg_rows)
    if lb_rows:
        out["left_behind_repos"] = _summarize_group(lb_rows)

    fp_repos: dict[str, set] = defaultdict(set)
    fp_rule: dict[str, str] = {}
    providers: Counter = Counter()
    for r in rows:
        for f in r["findings"]:
            if not SECRET_RULES.match(f["rule"]) or f["severity"] not in ("can-destroy", "can-reach"):
                continue
            m = _FP.search(f["message"]) or _FP.search(f["target"])
            key = m.group(1) if m else f"{r['repo']}|{f['target']}"
            fp_repos[key].add(r["repo"])
            fp_rule[key] = f["rule"]
            if f["rule"].startswith("db.password"):
                providers[provider(f["target"])] += 1
    shared = {k for k, v in fp_repos.items() if len(v) > 1}
    out["secrets"] = {
        "distinct": len(fp_repos),
        "seen_in_more_than_one_repo": len(shared),
        "by_kind": dict(Counter(fp_rule[k] for k in fp_repos if k not in shared).most_common()),
        "database_password_providers": dict(providers.most_common()),
    }
    out["agents_seen"] = dict(Counter(a for r in rows for a in r.get("agents", [])).most_common())
    return out


def main() -> None:
    data = Path(sys.argv[1])
    rows = [json.loads(l) for l in (data / "results.jsonl").read_text().splitlines() if l.strip()]
    excluded = data / "excluded.txt"
    if excluded.exists():
        names = set(excluded.read_text().split())
        rows = [r for r in rows if r["repo"] not in names]
    json.dump(aggregate(rows), sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
