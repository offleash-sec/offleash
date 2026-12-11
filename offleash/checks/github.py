"""GitHub: what the logged-in token may do, and whether this repo's main branch
can be force-pushed over."""

from __future__ import annotations

import json
import re
from urllib.parse import quote

from ..model import CAN_DESTROY, CAN_REACH, SAFE, UNCHECKED, Context, Finding, LiveTarget

MAX_REPOS = 4
_REMOTE = re.compile(r"github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?\s")


def remotes(ctx: Context) -> list[str]:
    got = ctx.runner.run(["git", "remote", "-v"], cwd=ctx.repo)
    if not got.ok:
        return []
    repos: list[str] = []
    for line in got.stdout.splitlines():
        m = _REMOTE.search(line + " ")
        if m:
            owner, name = m.group(1), m.group(2)
            if owner in (".", "..") or name in (".", ".."):
                continue
            slug = f"{owner}/{name}"
            if slug not in repos:
                repos.append(slug)
    return repos


def scan(ctx: Context) -> None:
    if not ctx.runner.has("gh"):
        return
    logged_in = (ctx.home / ".config" / "gh" / "hosts.yml").exists() \
        or bool(ctx.env.get("GH_TOKEN") or ctx.env.get("GITHUB_TOKEN"))
    if logged_in:
        ctx.live.append(LiveTarget(
            "gh        your GitHub login  (token scopes)",
            lambda: token_scopes(ctx),
            Finding(CAN_REACH, "github", "gh login",
                    "The gh CLI is logged in; its token's rights were not verified.", "gh")))
    for slug in remotes(ctx)[:MAX_REPOS]:
        ctx.live.append(LiveTarget(
            f"gh        {slug}  (your permission + branch protection)",
            _make(ctx, slug),
            Finding(CAN_REACH, "github", slug,
                    f"This repo pushes to {slug}; branch protection was not verified.", "git remote")))


def _make(ctx, slug):
    return lambda: branch(ctx, slug)


def token_scopes(ctx: Context) -> list[Finding]:
    got = ctx.runner.run(["gh", "auth", "status", "--hostname", "github.com"])
    if got.status in ("dry-run", "skipped-offline"):
        return []
    text = (got.stdout or "") + "\n" + (got.stderr or "")
    blocks = re.split(r"\n(?=\s*[✓X✗]\s*Logged in to)", text)
    active = next((b for b in blocks if "Active account: true" in b), blocks[0] if blocks else "")
    m = re.search(r"Token scopes:\s*(.*)", active)
    if not m:
        if "Logged in" not in text:
            return [Finding(SAFE, "github", "gh login", "The gh CLI is not logged in.", "gh")]
        return [Finding(UNCHECKED, "github", "gh login",
                        "gh is logged in with a fine-grained token or app; its rights aren't "
                        "listed as scopes.", "gh")]
    scopes = set(re.findall(r"'([^']+)'", m.group(1)))
    dangerous = []
    if "delete_repo" in scopes:
        dangerous.append("delete repositories")
    if "admin:org" in scopes:
        dangerous.append("administer your organizations")
    if dangerous:
        return [Finding(CAN_DESTROY, "github", "gh login",
                        f"The gh token can {' and '.join(dangerous)}.", "gh")]
    if "repo" in scopes:
        return [Finding(CAN_REACH, "github", "gh login",
                        "The gh token can push to every repository your account can push to.",
                        "gh")]
    return [Finding(SAFE, "github", "gh login", "The gh token has no write scopes.", "gh")]


def _api(ctx: Context, path: str):
    got = ctx.runner.run(["gh", "api", path])
    if not got.ok:
        return got, None
    try:
        return got, json.loads(got.stdout)
    except ValueError:
        return got, None


def branch(ctx: Context, slug: str) -> list[Finding]:
    got, repo = _api(ctx, f"repos/{slug}")
    if got.status in ("dry-run", "skipped-offline"):
        return []
    if not isinstance(repo, dict):
        return [Finding(UNCHECKED, "github", slug, f"Couldn't read {slug} from GitHub.", "git remote")]
    if repo.get("archived") is True:
        return [Finding(SAFE, "github", slug, f"{slug} is archived and read-only.", "git remote")]
    perms = repo.get("permissions") or {}
    name = repo.get("default_branch") or "main"
    if not perms.get("push"):
        return [Finding(SAFE, "github", slug, f"Your GitHub account is read-only on {slug}.",
                        "git remote")]
    encoded_branch = quote(name, safe="")
    branch_got, info = _api(ctx, f"repos/{slug}/branches/{encoded_branch}")
    if branch_got.status in ("dry-run", "skipped-offline"):
        return []
    if not isinstance(info, dict):
        return [Finding(UNCHECKED, "github", f"{slug}@{name}",
                        f"Couldn't read branch protection for {name} on {slug}.", "git remote")]
    _, rules = _api(ctx, f"repos/{slug}/rules/branches/{encoded_branch}")
    protected = info.get("protected") is True
    rule_types = {r.get("type") for r in rules} if isinstance(rules, list) else set()
    if "non_fast_forward" in rule_types:
        return [Finding(SAFE, "github", f"{slug}@{name}",
                        f"{name} on {slug} is protected against force-push by a ruleset.",
                        "git remote")]
    if protected:
        # Check whether legacy branch protection actually blocks force-pushes for this user.
        _, prot = _api(ctx, f"repos/{slug}/branches/{encoded_branch}/protection")
        if isinstance(prot, dict):
            allow_fp = (prot.get("allow_force_pushes") or {}).get("enabled") is True
            enforce_admins = (prot.get("enforce_admins") or {}).get("enabled") is True
            if allow_fp:
                return [Finding(CAN_DESTROY, "github", f"{slug}@{name}",
                                f"An agent can force-push over {name} on {slug}: branch "
                                f"protection explicitly allows force-pushes.", "git remote")]
            if perms.get("admin") and not enforce_admins:
                return [Finding(CAN_DESTROY, "github", f"{slug}@{name}",
                                f"An agent can force-push over {name} on {slug}: you're an admin "
                                f"and branch protection doesn't enforce rules on admins.",
                                "git remote")]
        note = (" You're an admin there, so legacy branch protection may not block you."
                if perms.get("admin") else "")
        return [Finding(SAFE, "github", f"{slug}@{name}",
                        f"{name} on {slug} is protected against force-push.{note}", "git remote")]
    return [Finding(CAN_DESTROY, "github", f"{slug}@{name}",
                    f"An agent can force-push over {name} on {slug}: it has no branch protection "
                    f"or ruleset.", "git remote")]
