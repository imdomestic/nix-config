"""Usage of the subscriptions behind CLIProxy, for node_exporter's textfile collector.

usage: CLIProxy keeps a record of each request in a queue that its management
API hands out once (GET /v0/management/usage-queue pops). This takes them all,
adds their tokens to counters kept in a state file, and writes the counters.
Nothing of a request but its account, model, client address and token counts
is kept.

quota: asks ChatGPT, with each Codex credential's own token, how much of its
windows (five hours, a week, a month on a free plan) is used, as the Codex CLI
does.

agy: asks agy-proxy's GET /quota for what Google tells the Antigravity client
of each account: the fraction left of each model group's weekly and five-hour
limits.

See docs/services/cliproxy.md#usage and docs/agy-proxy.md#quota.
"""

import argparse
import datetime
import glob
import json
import os
import tempfile
import time
import urllib.error
import urllib.request

KINDS = ("input", "cached", "output", "reasoning")


def write_atomic(path, text):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".llm-usage.")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def label(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def labels(**pairs):
    return ",".join(f'{k}="{label(v)}"' for k, v in pairs.items())


def account_of(record):
    name = record.get("auth_id") or record.get("source") or "unknown"
    name = os.path.basename(name)
    return name[:-5] if name.endswith(".json") else name


def pop_usage(url, key):
    records = []
    while True:
        request = urllib.request.Request(
            url + "?count=500", headers={"Authorization": "Bearer " + key}
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            batch = json.load(response)
        records.extend(batch)
        if len(batch) < 500:
            return records


def usage(args):
    try:
        with open(args.state) as f:
            state = json.load(f)
    except FileNotFoundError:
        state = {"tokens": {}, "requests": {}}
    records = pop_usage(args.url, os.environ["MANAGEMENT_PASSWORD"])
    for record in records:
        if isinstance(record, str):
            record = json.loads(record)
        account, model = account_of(record), record.get("model") or "unknown"
        client = record.get("client_ip") or "unknown"
        failed = "true" if record.get("failed") else "false"
        key = "\t".join((account, model, client, failed))
        state["requests"][key] = state["requests"].get(key, 0) + 1
        tokens = record.get("tokens") or {}
        counts = {
            "input": tokens.get("input_tokens", 0),
            "cached": tokens.get("cache_read_tokens") or tokens.get("cached_tokens", 0),
            "output": tokens.get("output_tokens", 0),
            "reasoning": tokens.get("reasoning_tokens", 0),
        }
        for kind in KINDS:
            key = "\t".join((account, model, client, kind))
            state["tokens"][key] = state["tokens"].get(key, 0) + (counts[kind] or 0)
    write_atomic(args.state, json.dumps(state))

    lines = [
        "# HELP cliproxy_requests_total Requests CLIProxy served, by account, model and client.",
        "# TYPE cliproxy_requests_total counter",
    ]
    for key, value in sorted(state["requests"].items()):
        account, model, client, failed = key.split("\t")
        lines.append(
            f"cliproxy_requests_total{{{labels(account=account, model=model, client=client, failed=failed)}}} {value}"
        )
    lines += [
        "# HELP cliproxy_tokens_total Tokens of the requests CLIProxy served. input includes cached.",
        "# TYPE cliproxy_tokens_total counter",
    ]
    for key, value in sorted(state["tokens"].items()):
        account, model, client, kind = key.split("\t")
        lines.append(
            f"cliproxy_tokens_total{{{labels(account=account, model=model, client=client, kind=kind)}}} {value}"
        )
    write_atomic(args.output, "\n".join(lines) + "\n")


def window_name(seconds):
    if seconds % 86400 == 0:
        return f"{seconds // 86400}d"
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    return f"{seconds}s"


def quota(args):
    lines = [
        "# HELP codex_quota_up Whether ChatGPT answered for this credential.",
        "# TYPE codex_quota_up gauge",
    ]
    used, resets = [], []
    for path in sorted(glob.glob(os.path.join(args.auths, "*.json"))):
        try:
            with open(path) as f:
                auth = json.load(f)
        except (OSError, ValueError):
            continue
        if auth.get("type") != "codex" or not auth.get("access_token"):
            continue
        account = os.path.basename(path)[:-5]
        request = urllib.request.Request(
            "https://chatgpt.com/backend-api/wham/usage",
            headers={
                "Authorization": "Bearer " + auth["access_token"],
                "ChatGPT-Account-Id": auth.get("account_id", ""),
                "User-Agent": "codex_cli_rs/0.147.0",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                answer = json.load(response)
        except (urllib.error.URLError, OSError, ValueError):
            lines.append(f"codex_quota_up{{{labels(account=account)}}} 0")
            continue
        lines.append(f"codex_quota_up{{{labels(account=account)}}} 1")
        plan = answer.get("plan_type") or "unknown"
        limits = answer.get("rate_limit") or {}
        for which in ("primary_window", "secondary_window"):
            window = limits.get(which)
            if not window:
                continue
            names = labels(
                account=account, plan=plan, window=window_name(window["limit_window_seconds"])
            )
            used.append(f"codex_quota_used_ratio{{{names}}} {window['used_percent'] / 100}")
            resets.append(f"codex_quota_reset_timestamp_seconds{{{names}}} {window['reset_at']}")
        time.sleep(1)
    lines += [
        "# HELP codex_quota_used_ratio How much of a Codex usage window is used.",
        "# TYPE codex_quota_used_ratio gauge",
        *used,
        "# HELP codex_quota_reset_timestamp_seconds When a Codex usage window starts over.",
        "# TYPE codex_quota_reset_timestamp_seconds gauge",
        *resets,
    ]
    write_atomic(args.output, "\n".join(lines) + "\n")


def agy(args):
    with open(args.key_file) as f:
        key = f.read().strip()
    request = urllib.request.Request(args.url, headers={"Authorization": "Bearer " + key})
    with urllib.request.urlopen(request, timeout=90) as response:
        answer = json.load(response)
    up, remaining, resets = [], [], []
    for entry in answer.get("accounts", []):
        account = entry.get("account", "unknown")
        summary = entry.get("summary")
        up.append(f"agy_quota_up{{{labels(account=account)}}} {0 if summary is None else 1}")
        for group in (summary or {}).get("groups", []):
            for bucket in group.get("buckets", []):
                name, _, window = bucket.get("bucketId", "").rpartition("-")
                names = labels(account=account, group=name or "unknown", window=window or "unknown")
                remaining.append(f"agy_quota_remaining_ratio{{{names}}} {bucket.get('remainingFraction', 0)}")
                if bucket.get("resetTime"):
                    at = datetime.datetime.fromisoformat(bucket["resetTime"].replace("Z", "+00:00"))
                    resets.append(f"agy_quota_reset_timestamp_seconds{{{names}}} {int(at.timestamp())}")
    lines = [
        "# HELP agy_quota_up Whether Google answered for this agy-proxy account.",
        "# TYPE agy_quota_up gauge",
        *up,
        "# HELP agy_quota_remaining_ratio How much of an Antigravity model group's limit is left.",
        "# TYPE agy_quota_remaining_ratio gauge",
        *remaining,
        "# HELP agy_quota_reset_timestamp_seconds When an Antigravity limit starts over.",
        "# TYPE agy_quota_reset_timestamp_seconds gauge",
        *resets,
    ]
    write_atomic(args.output, "\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("usage")
    p.add_argument("--url", required=True)
    p.add_argument("--state", required=True)
    p.add_argument("--output", required=True)
    p = commands.add_parser("quota")
    p.add_argument("--auths", required=True)
    p.add_argument("--output", required=True)
    p = commands.add_parser("agy")
    p.add_argument("--url", required=True)
    p.add_argument("--key-file", required=True)
    p.add_argument("--output", required=True)
    args = parser.parse_args()
    {"usage": usage, "quota": quota, "agy": agy}[args.command](args)


if __name__ == "__main__":
    main()
