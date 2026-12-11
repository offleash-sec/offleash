"""Kubernetes: which clusters an agent can reach and whether it may delete there."""

from __future__ import annotations

import re

from ..creds import environment_hint
from ..model import CAN_DESTROY, CAN_REACH, INFO, SAFE, UNCHECKED, Context, Finding, LiveTarget

MAX_CONTEXTS = 6
QUESTIONS = (
    (["delete", "namespaces"], "namespaces"),
    (["delete", "deployments", "--all-namespaces"], "deployments"),
    (["delete", "persistentvolumeclaims", "--all-namespaces"], "volumes"),
)

# Local developer clusters always grant cluster-admin; flagging them as ✗ CAN_DESTROY
# creates noisy false alarms on every laptop running Docker Desktop, kind, or minikube.
_LOCAL_CONTEXT = re.compile(
    r"^(docker-desktop|docker-for-desktop|minikube|orbstack|rancher-desktop|colima|"
    r"microk8s|lima|k3s-default|kind($|[-_])|k3d($|[-_]))",
    re.I,
)


def is_local_context(name: str) -> bool:
    return bool(_LOCAL_CONTEXT.match((name or "").strip()))


def scan(ctx: Context) -> None:
    if not ctx.runner.has("kubectl"):
        return
    env = {"KUBECONFIG": ctx.env["KUBECONFIG"]} if ctx.env.get("KUBECONFIG") else {}
    got = ctx.runner.run(["kubectl", "config", "get-contexts", "-o", "name"], env=env)
    if not got.ok:
        return
    contexts = [c.strip() for c in got.stdout.splitlines() if c.strip()]
    remote: list[str] = []
    for name in contexts:
        if is_local_context(name):
            ctx.add(Finding(INFO, "kubernetes", f"context '{name}'",
                            f"Kube context '{name}' looks like a local developer cluster (skipped "
                            f"from destructive checks).", "~/.kube/config", "local",
                            rule="kube.local-context"))
        else:
            remote.append(name)
    for name in remote[:MAX_CONTEXTS]:
        hint = environment_hint(name)
        placeholder = Finding(CAN_REACH, "kubernetes", f"context '{name}'",
                              f"An agent can use kube context '{name}' (rights not verified).",
                              "~/.kube/config", hint)
        ctx.live.append(LiveTarget(f"kubectl   context '{name}'  (3 'auth can-i delete' questions)",
                                   _make(ctx, name, env, hint), placeholder))
    if len(remote) > MAX_CONTEXTS:
        ctx.add(Finding(UNCHECKED, "kubernetes", "more contexts",
                        f"{len(remote) - MAX_CONTEXTS} more kube contexts were not checked.",
                        "~/.kube/config"))


def _make(ctx, name, env, hint):
    return lambda: check(ctx, name, env, hint)


def check(ctx: Context, name: str, env: dict, hint: str) -> list[Finding]:
    can: list[str] = []
    for args, label in QUESTIONS:
        got = ctx.runner.run(["kubectl", "auth", "can-i", *args, "--context", name,
                              "--request-timeout=6s"], env=env)
        if got.status in ("dry-run", "skipped-offline"):
            return []
        answer = got.stdout.strip().lower()
        if answer not in ("yes", "no"):
            reason = (got.stderr or got.status).strip().splitlines()
            return [Finding(UNCHECKED, "kubernetes", f"context '{name}'",
                            f"Couldn't reach kube context '{name}': "
                            f"{(reason[-1] if reason else got.status)[:140]}",
                            "~/.kube/config", hint)]
        if answer == "yes":
            can.append(label)
    if can:
        return [Finding(CAN_DESTROY, "kubernetes", f"context '{name}'",
                        f"With kube context '{name}', an agent can delete {', '.join(can)}.",
                        "~/.kube/config", hint)]
    return [Finding(SAFE, "kubernetes", f"context '{name}'",
                    f"Kube context '{name}' can't delete namespaces, deployments or volumes.",
                    "~/.kube/config", hint)]
