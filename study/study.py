"""Study harness: run `offleash --repo-only` over public GitHub repos.

    python -m study.study collect-top DATA --count 2500
    python -m study.study fetch       DATA [--limit N] [--workers 12]
    python -m study.study scan        DATA
    python -m study.study summary     DATA

Data holds real leaked credentials from public repos: keep it out of git,
never print raw values, delete it when done. Found credentials are never used.
"""

from __future__ import annotations

import argparse
import http.client
import io
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from pathlib import Path

from offleash import files
from offleash.cli import main as offleash_main

MAX_FILES = 80
_TLS = ssl.create_default_context(cafile="/etc/ssl/cert.pem") if os.path.exists("/etc/ssl/cert.pem") \
    else ssl.create_default_context()


def _gh_token() -> str:
    tok = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if tok:
        return tok
    proc = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=15)
    return proc.stdout.strip() if proc.returncode == 0 else ""


def gh_get(path: str, token: str = "") -> dict | list | None:
    url = f"https://api.github.com/{path.lstrip('/')}"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "offleash-study"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    for attempt in range(12):
        try:
            with urllib.request.urlopen(req, timeout=30, context=_TLS) as resp:
                rem = resp.headers.get("X-RateLimit-Remaining")
                reset = resp.headers.get("X-RateLimit-Reset")
                data = json.loads(resp.read().decode("utf-8", "replace"))
                if rem == "0" and reset and reset.isdigit():
                    wait = max(5, int(reset) - int(time.time()) + 5)
                    print(f"hourly rate limit reached, sleeping {wait}s until reset...", file=sys.stderr)
                    time.sleep(wait)
                return data
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429) and attempt < 11:
                rem = exc.headers.get("X-RateLimit-Remaining")
                reset = exc.headers.get("X-RateLimit-Reset")
                retry_after = exc.headers.get("Retry-After")
                if retry_after and retry_after.isdigit():
                    wait = int(retry_after) + 2
                elif rem == "0" and reset and reset.isdigit():
                    wait = max(10, int(reset) - int(time.time()) + 5)
                elif reset and reset.isdigit():
                    wait = max(10, min(65, int(reset) - int(time.time()) + 2))
                else:
                    wait = 30
                print(f"rate limited ({exc.code}, rem={rem}), sleeping {wait}s...", file=sys.stderr)
                time.sleep(wait)
                continue
            return None
        except (OSError, ValueError, http.client.HTTPException):
            if attempt < 3:
                time.sleep(2)
                continue
            return None
    return None


def collect_top(data: Path, count: int) -> None:
    """Collect the top `count` non-fork public GitHub repositories by star count,
    resuming from any existing candidates.jsonl and paginating across descending
    star-count slices to bypass GitHub's 1,000-result per-query search cap."""
    data.mkdir(parents=True, exist_ok=True)
    out = data / "candidates.jsonl"
    token = _gh_token()
    seen: set[str] = set()
    min_existing_stars: int | None = None
    if out.exists():
        for line in out.read_text().splitlines():
            if line.strip():
                rec = json.loads(line)
                seen.add(rec["repo"])
                s = rec.get("stars")
                if isinstance(s, int):
                    min_existing_stars = s if min_existing_stars is None else min(min_existing_stars, s)
    max_stars: int | None = (min_existing_stars - 1) if min_existing_stars is not None else None
    added = 0
    while len(seen) < count:
        q = f"stars:<={max_stars} fork:false" if max_stars is not None else "stars:>1000 fork:false"
        lowest_in_slice: int | None = None
        got_any = False
        for page in range(1, 11):  # max 10 pages * 100 = 1000 per search slice
            if len(seen) >= count:
                break
            params = urllib.parse.urlencode({"q": q, "sort": "stars", "order": "desc",
                                             "per_page": 100, "page": page})
            res = gh_get(f"search/repositories?{params}", token=token)
            time.sleep(2.2)  # search API: 30 req/min authenticated
            if not isinstance(res, dict) or not res.get("items"):
                break
            items = res["items"]
            got_any = True
            with out.open("a") as handle:
                for repo in items:
                    stars = repo.get("stargazers_count", 0)
                    lowest_in_slice = stars if lowest_in_slice is None else min(lowest_in_slice, stars)
                    name = repo["full_name"]
                    if repo.get("fork") or name in seen:
                        continue
                    seen.add(name)
                    handle.write(json.dumps({
                        "repo": name,
                        "source": "top-starred",
                        "stars": stars,
                        "branch": repo.get("default_branch") or "main",
                        "archived": repo.get("archived"),
                        "pushed_at": repo.get("pushed_at"),
                        "created_at": repo.get("created_at"),
                        "language": repo.get("language"),
                        "owner_type": (repo.get("owner") or {}).get("type"),
                    }) + "\n")
                    added += 1
                    if len(seen) >= count:
                        break
            if len(items) < 100:
                break
        print(f"top-starred: total={len(seen)} (+{added}), lowest_stars={lowest_in_slice}", file=sys.stderr)
        if not got_any or lowest_in_slice is None or (max_stars is not None and lowest_in_slice >= max_stars):
            break
        max_stars = lowest_in_slice - 1


def _fetch_one(data: Path, cand: dict, token: str) -> dict:
    repo = cand["repo"]
    target = data / "repos" / repo.replace("/", "__")
    meta_file = target / ".study-meta.json"
    if meta_file.exists():
        return json.loads(meta_file.read_text())
    branch = cand.get("branch")
    if not branch or "stars" not in cand:
        meta = gh_get(f"repos/{repo}", token=token)
        if not isinstance(meta, dict):
            return {"repo": repo, "error": "repo not readable"}
        branch = meta.get("default_branch") or "main"
        stars = meta.get("stargazers_count", 0)
        archived = meta.get("archived")
        pushed_at = meta.get("pushed_at")
        created_at = meta.get("created_at")
        language = meta.get("language")
        owner_type = (meta.get("owner") or {}).get("type")
    else:
        stars = cand.get("stars", 0)
        archived = cand.get("archived")
        pushed_at = cand.get("pushed_at")
        created_at = cand.get("created_at")
        language = cand.get("language")
        owner_type = cand.get("owner_type")
    tree = gh_get(f"repos/{repo}/git/trees/{urllib.parse.quote(branch, safe='')}?recursive=1",
                  token=token)
    record = {
        "repo": repo, "source": cand["source"], "hit": cand.get("hit"), "stars": stars,
        "archived": archived, "pushed_at": pushed_at, "created_at": created_at,
        "language": language, "owner_type": owner_type, "branch": branch,
        "truncated": bool(isinstance(tree, dict) and tree.get("truncated")),
        "tree_ok": isinstance(tree, dict), "files": [],
    }
    all_blobs = [e["path"] for e in (tree or {}).get("tree", []) if e.get("type") == "blob"]
    # Preserve a compact census of agent/ignore/IDE/container paths across the full tree
    # so we can mine new surfaces without re-fetching all 20k repo trees.
    interesting_prefixes = (".claude/", ".codex/", ".cursor/", ".vscode/", ".devcontainer/",
                            ".windsurf/", ".agents/", ".roo/", ".kiro/", ".github/agents/",
                            ".github/prompts/", ".continue/", ".zed/", ".aider")
    interesting_names = {".gitignore", ".cursorignore", ".claudeignore", ".aiignore",
                         "SKILL.md", "CLAUDE.md", "AGENTS.md", "GEMINI.md", ".cursorrules",
                         ".windsurfrules", ".clinerules", ".mcp.json", "opencode.json",
                         "docker-compose.yml", "compose.yml", "Makefile"}
    record["tree_census"] = [
        p for p in all_blobs
        if p in interesting_names or Path(p).name in interesting_names
        or any(p.startswith(pref) or f"/{pref}" in p for pref in interesting_prefixes)
    ][:200]
    paths = [e["path"] for e in (tree or {}).get("tree", []) if e.get("type") == "blob"
             and e.get("size", 0) <= files.MAX_BYTES
             and (files.classify(e["path"]) or e["path"] in (".gitignore", ".cursorignore", ".claudeignore"))]
    record["matched"] = len(paths)
    for path in paths[:MAX_FILES]:
        url = (f"https://raw.githubusercontent.com/{repo}/{urllib.parse.quote(branch)}/"
               f"{urllib.parse.quote(path)}")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "offleash-study"})
            with urllib.request.urlopen(req, timeout=20, context=_TLS) as resp:
                body = resp.read(files.MAX_BYTES + 1)
        except (OSError, http.client.HTTPException) as exc:
            record.setdefault("fetch_errors", []).append(type(exc).__name__)
            continue
        dest = target / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
        record["files"].append([path, files.classify(path) or "ignore-file"])
    target.mkdir(parents=True, exist_ok=True)
    meta_file.write_text(json.dumps(record))
    return record


def fetch(data: Path, limit: int | None, workers: int) -> None:
    token = _gh_token()
    cands = [json.loads(l) for l in (data / "candidates.jsonl").read_text().splitlines() if l.strip()]
    if limit:
        cands = cands[:limit]
    with ThreadPoolExecutor(workers) as pool:
        for i, _rec in enumerate(pool.map(lambda c: _fetch_one(data, c, token), cands), 1):
            if i % 50 == 0 or i == len(cands):
                print(f"fetched {i}/{len(cands)}", file=sys.stderr)


def scan(data: Path) -> None:
    out = data / "results.jsonl"
    repos_dir = data / "repos"
    targets = sorted(repos_dir.iterdir())
    with out.open("w") as handle:
        for i, target in enumerate(targets, 1):
            meta_file = target / ".study-meta.json"
            if not meta_file.exists():
                continue
            meta = json.loads(meta_file.read_text())
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = offleash_main([str(target), "--repo-only", "--json"], stdout=buf)
            report = json.loads(buf.getvalue())
            handle.write(json.dumps({**meta, "exit": code, "agents": report["agents"],
                                     "findings": report["findings"]}) + "\n")
            if i % 200 == 0 or i == len(targets):
                print(f"scanned {i}/{len(targets)}", file=sys.stderr)


def summary(data: Path, targeted: bool = False) -> None:
    rows = [json.loads(l) for l in (data / "results.jsonl").read_text().splitlines() if l.strip()]
    rows = [r for r in rows if r["source"].startswith("t:") == targeted]
    n = len(rows)
    by_rule: dict[str, set] = defaultdict(set)
    severity: dict[str, str] = {}
    kinds: Counter = Counter()
    sources: Counter = Counter(r["source"] for r in rows)
    for r in rows:
        for _, kind in r.get("files", []):
            kinds[kind] += 1
        for f in r["findings"]:
            by_rule[f["rule"] or f["system"]].add(r["repo"])
            severity[f["rule"] or f["system"]] = f["severity"]
    errors = sum(len(r.get("fetch_errors", [])) for r in rows)
    print(f"repos scanned: {n}   by source: {dict(sources)}")
    print(f"files matched: {sum(r.get('matched', 0) for r in rows)}, fetched: "
          f"{sum(len(r.get('files', [])) for r in rows)}, fetch errors: {errors}")
    print(f"repos with exit 2 (exposed credentials): {sum(1 for r in rows if r['exit'] == 2)}")
    print("\nfiles fetched by kind:", dict(kinds.most_common()))
    print("\nrepos per rule:")
    for rule, repos in sorted(by_rule.items(), key=lambda kv: -len(kv[1])):
        print(f"  {len(repos):4d}  {100 * len(repos) / max(n, 1):5.1f}%  {severity[rule]:12s} {rule}")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("command", choices=["collect-top", "fetch", "scan", "summary"])
    p.add_argument("data", type=Path)
    p.add_argument("--count", type=int, default=2000)
    p.add_argument("--limit", type=int)
    p.add_argument("--workers", type=int, default=10)
    p.add_argument("--targeted", action="store_true")
    args = p.parse_args()
    if args.command == "collect-top":
        collect_top(args.data, args.count)
    elif args.command == "fetch":
        fetch(args.data, args.limit, args.workers)
    elif args.command == "scan":
        scan(args.data)
    else:
        summary(args.data, args.targeted)


if __name__ == "__main__":
    main()
