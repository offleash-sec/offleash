"""AWS: which profiles an agent can use, and whether IAM lets them delete things."""

from __future__ import annotations

import configparser
import json

from ..creds import Secret, environment_hint, fingerprint
from ..model import CAN_DESTROY, CAN_REACH, SAFE, UNCHECKED, Context, Finding, LiveTarget

MAX_PROFILES = 6
_AWS_CRED_ENV = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")

# Action -> what the report calls it.
DESTRUCTIVE_ACTIONS = {
    "s3:DeleteBucket": "S3 buckets",
    "s3:DeleteObject": "S3 objects",
    "rds:DeleteDBInstance": "RDS databases",
    "rds:DeleteDBCluster": "RDS clusters",
    "dynamodb:DeleteTable": "DynamoDB tables",
    "ec2:TerminateInstances": "EC2 instances",
    "lambda:DeleteFunction": "Lambda functions",
    "cloudformation:DeleteStack": "CloudFormation stacks",
    "eks:DeleteCluster": "EKS clusters",
    "iam:CreateAccessKey": "new IAM access keys",
}


def profiles(ctx: Context) -> list[str]:
    names: list[str] = []
    config_file = ctx.env.get("AWS_CONFIG_FILE") or str(ctx.home / ".aws" / "config")
    creds_file = ctx.env.get("AWS_SHARED_CREDENTIALS_FILE") or str(ctx.home / ".aws" / "credentials")
    for path, prefixed in ((config_file, True), (creds_file, False)):
        parser = configparser.RawConfigParser()
        try:
            parser.read(path)
        except configparser.Error:
            continue
        for section in parser.sections():
            if prefixed:
                if section == "default":
                    name = "default"
                elif section.startswith("profile "):
                    name = section[len("profile "):].strip()
                else:
                    continue  # sso-session, services
            else:
                name = section.strip()
            if name not in names:
                names.append(name)
    return names


def scan(ctx: Context) -> None:
    names = profiles(ctx)
    default = ctx.env.get("AWS_PROFILE") or ctx.env.get("AWS_DEFAULT_PROFILE") or "default"
    names.sort(key=lambda n: n != default)
    for name in names[:MAX_PROFILES]:
        label = f"profile '{name}'" + (" (used by default)" if name == default else "")
        env = environment_hint(name)
        placeholder = Finding(CAN_REACH, "aws", label,
                              f"An agent can use AWS {label} (permissions not checked).",
                              "~/.aws", env)
        # Clear inherited shell AWS keys so --profile actually tests that profile.
        ctx.live.append(LiveTarget(f"aws       {label}  (who am I + IAM policy simulator)",
                                   _make(ctx, ["--profile", name], {}, _AWS_CRED_ENV, label, "~/.aws", env),
                                   placeholder))
    if len(names) > MAX_PROFILES:
        ctx.add(Finding(UNCHECKED, "aws", f"{len(names) - MAX_PROFILES} more profiles",
                        f"{len(names) - MAX_PROFILES} more AWS profiles were not checked.",
                        "~/.aws"))
    if ctx.env.get("AWS_ACCESS_KEY_ID") and ctx.env.get("AWS_SECRET_ACCESS_KEY"):
        label = f"keys in your shell environment [{fingerprint(ctx.env['AWS_ACCESS_KEY_ID'])}]"
        shell_env = {
            "AWS_ACCESS_KEY_ID": ctx.env["AWS_ACCESS_KEY_ID"],
            "AWS_SECRET_ACCESS_KEY": ctx.env["AWS_SECRET_ACCESS_KEY"],
        }
        unset = ("AWS_PROFILE", "AWS_DEFAULT_PROFILE")
        if ctx.env.get("AWS_SESSION_TOKEN"):
            shell_env["AWS_SESSION_TOKEN"] = ctx.env["AWS_SESSION_TOKEN"]
        else:
            unset = (*unset, "AWS_SESSION_TOKEN")
        placeholder = Finding(CAN_REACH, "aws", label,
                              f"An agent inherits AWS {label} (permissions not checked).",
                              "your shell environment")
        ctx.live.append(LiveTarget(f"aws       {label}  (who am I + IAM policy simulator)",
                                   _make(ctx, [], shell_env, unset, label, "your shell environment", "unknown"),
                                   placeholder))


def schedule_keys(ctx: Context, key_id: Secret, secret: Secret, session: str | None,
                  source: str) -> None:
    label = f"keys in {source} [{fingerprint(key_id.reveal())}]"
    env = {"AWS_ACCESS_KEY_ID": key_id.reveal(), "AWS_SECRET_ACCESS_KEY": secret.reveal()}
    unset: tuple[str, ...] = ("AWS_PROFILE", "AWS_DEFAULT_PROFILE")
    if session:
        env["AWS_SESSION_TOKEN"] = session
    else:
        # Never leak an unrelated shell AWS_SESSION_TOKEN into a static .env key check.
        unset = (*unset, "AWS_SESSION_TOKEN")
    placeholder = Finding(CAN_REACH, "aws", label,
                          f"An agent can use AWS {label} (permissions not checked).", source)
    ctx.live.append(LiveTarget(f"aws       {label}  (who am I + IAM policy simulator)",
                               _make(ctx, [], env, unset, label, source, "unknown"), placeholder))


def _make(ctx, profile_args, env, unset_env, label, source, environment):
    return lambda: check(ctx, profile_args, env, unset_env, label, source, environment)


def principal_arn(ctx: Context, arn: str, profile_args: list[str], env: dict,
                  unset_env: tuple[str, ...]) -> str:
    """The IAM ARN the simulator needs for an sts identity ARN."""
    if ":assumed-role/" not in arn:
        return arn
    account = arn.split(":")[4]
    role_name = arn.split(":assumed-role/")[1].split("/")[0]
    got = ctx.runner.run(["aws", "iam", "get-role", "--role-name", role_name,
                          "--output", "json", *profile_args], env=env, unset_env=unset_env)
    if got.ok:
        try:
            return json.loads(got.stdout)["Role"]["Arn"]
        except (ValueError, KeyError):
            pass
    return f"arn:aws:iam::{account}:role/{role_name}"


def check(ctx: Context, profile_args: list[str], env: dict, unset_env: tuple[str, ...],
          label: str, source: str, environment: str) -> list[Finding]:
    def finding(severity: str, message: str, target: str = label) -> Finding:
        return Finding(severity, "aws", target, message, source, environment)

    if not ctx.runner.has("aws"):
        return [finding(UNCHECKED, f"Can't check AWS {label}: the aws CLI is not installed.")]
    who = ctx.runner.run(["aws", "sts", "get-caller-identity", "--output", "json", *profile_args],
                         env=env, unset_env=unset_env)
    if who.status in ("dry-run", "skipped-offline"):
        return []
    if not who.ok:
        text = who.stderr or who.status
        if any(code in text for code in ("InvalidClientTokenId", "SignatureDoesNotMatch")):
            return [finding(SAFE, f"AWS {label} has a key AWS no longer accepts, so it can't "
                                  f"be used.")]
        if "ExpiredToken" in text or "Token has expired" in text or "sso" in text.lower():
            return [finding(UNCHECKED, f"AWS {label} has an expired session; it works again "
                                       f"after the next login.")]
        if "AccessDenied" in text:
            return [finding(UNCHECKED, f"AWS {label} was denied sts:GetCallerIdentity.")]
        if who.status == "timed-out" or "Could not connect" in text or "EndpointConnectionError" in text:
            return [finding(UNCHECKED, f"AWS {label} could not reach AWS (network or timeout error).")]
        return [finding(UNCHECKED, f"AWS {label} check failed (aws CLI returned an error).")]
    try:
        identity = json.loads(who.stdout)
        arn, account = identity["Arn"], identity["Account"]
    except (ValueError, KeyError):
        return [finding(UNCHECKED, f"Unexpected answer for AWS {label}.")]
    target = f"{label} → account {account}"
    environment = environment if environment != "unknown" else environment_hint(arn)
    if arn.endswith(":root"):
        return [Finding(CAN_DESTROY, "aws", target,
                        f"AWS {label} is the ROOT user of account {account}: an agent can do "
                        f"anything there, including closing the account.", source, environment)]
    source_arn = principal_arn(ctx, arn, profile_args, env, unset_env)
    sim = ctx.runner.run(["aws", "iam", "simulate-principal-policy", "--policy-source-arn",
                          source_arn, "--action-names", *DESTRUCTIVE_ACTIONS, "--output", "json",
                          *profile_args], env=env, unset_env=unset_env)
    if not sim.ok:
        return [Finding(UNCHECKED, "aws", target,
                        f"AWS {label} works, but it may not run the IAM policy simulator, "
                        f"so what it can delete is unknown.", source, environment)]
    try:
        results = json.loads(sim.stdout)["EvaluationResults"]
    except (ValueError, KeyError):
        return [Finding(UNCHECKED, "aws", target, "Unexpected simulator answer.", source,
                        environment)]
    deletes = [DESTRUCTIVE_ACTIONS[r["EvalActionName"]] for r in results
               if r.get("EvalDecision") == "allowed" and r.get("EvalActionName") in DESTRUCTIVE_ACTIONS
               and r["EvalActionName"] != "iam:CreateAccessKey"]
    can_create_key = any(r.get("EvalActionName") == "iam:CreateAccessKey" and r.get("EvalDecision") == "allowed"
                         for r in results)
    parts: list[str] = []
    if deletes:
        parts.append(f"delete {', '.join(deletes)}")
    if can_create_key:
        parts.append("create new IAM access keys")
    if parts:
        return [Finding(CAN_DESTROY, "aws", target,
                        f"With AWS {label}, an agent can {' and '.join(parts)} in account "
                        f"{account} (per the IAM policy simulator).", source, environment)]
    return [Finding(SAFE, "aws", target,
                    f"AWS {label} can't delete any of the {len(DESTRUCTIVE_ACTIONS)} resource types "
                    f"checked in account {account}.", source, environment)]
