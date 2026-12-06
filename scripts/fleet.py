#!/usr/bin/env python3
"""Render fleet overview (`just fleet`) and per-host module breakdown (`just inspect`).

Reads `.#fleetSummary` via `nix eval --json`, which evaluates only the three
registry tables (hosts, users, placements) without instantiating nixpkgs or any
system/home closure.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def load_summary() -> dict:
    proc = subprocess.run(
        ["nix", "eval", "--json", ".#fleetSummary"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        sys.exit(proc.returncode)
    return json.loads(proc.stdout)


def format_table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def render_row(cells: list[str]) -> str:
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells)).rstrip()

    lines = [
        render_row(headers),
        "  ".join("-" * w for w in widths),
    ]
    lines.extend(render_row(row) for row in rows)
    return "\n".join(lines)


def auto_flags(host: dict) -> str:
    auto = host["auto"]
    flags = []
    if auto["tailscale"]:
        flags.append("ts")
    if auto["deploy"]:
        flags.append("deploy")
    if auto["telemetry"]:
        flags.append("mon")
    if auto["homeSync"]:
        flags.append("home-sync")
    if auto["rexLoginServer"]:
        flags.append("rex")
    if host["inChina"]:
        flags.append("cn")
    return ",".join(flags) or "-"


def format_services(services: list[dict]) -> str:
    if not services:
        return "-"
    parts = []
    for svc in sorted(services, key=lambda s: s["name"]):
        if svc["port"] is not None:
            parts.append(f"{svc['name']}:{svc['port']}")
        else:
            parts.append(svc["name"])
    return ", ".join(parts)


def format_host_users(users: dict) -> str:
    if not users:
        return "-"
    return ", ".join(f"{name}({info['tier']})" for name, info in sorted(users.items()))


def print_fleet(summary: dict, kind: str | None, role: str | None, user: str | None) -> None:
    hosts = list(summary["hosts"].values())
    if kind:
        hosts = [h for h in hosts if h["kind"] == kind]
    if role:
        hosts = [h for h in hosts if role in h["roles"]]
    if user:
        hosts = [h for h in hosts if user in h["users"]]

    hosts.sort(key=lambda h: (h["kind"], h["name"]))

    print(f"=== Hosts ({len(hosts)}/{len(summary['hosts'])}) ===")
    if hosts:
        host_rows = []
        for h in hosts:
            roles = ",".join(h["roles"]) or "-"
            host_rows.append([
                h["name"],
                h["system"],
                h["kind"],
                roles,
                h["buildMode"],
                auto_flags(h),
                format_services(h["services"]),
                format_host_users(h["users"]),
            ])
        print(
            format_table(
                ["HOST", "SYSTEM", "KIND", "ROLES", "BUILD", "AUTO", "SERVICES", "USERS"],
                host_rows,
            )
        )
    else:
        print("(no hosts matched filter)")

    if not (kind or role or user):
        placements = summary["placements"]
        print(f"\n=== Placements ({len(placements)}) ===")
        placement_rows = []
        for svc_name, info in sorted(placements.items()):
            port = str(info["port"]) if info["port"] is not None else "-"
            ts_name = info["tsName"] or "-"
            endpoint = f"{ts_name}:{info['port']}" if (info["tsName"] and info["port"] is not None) else ts_name
            placement_rows.append([svc_name, info["host"], port, endpoint])
        print(format_table(["SERVICE", "HOST", "PORT", "ENDPOINT"], placement_rows))

        users_map = summary["users"]
        print(f"\n=== Users ({len(users_map)}) ===")
        user_rows = []
        for acct, info in sorted(users_map.items()):
            user_hosts = ", ".join(sorted(info["hosts"])) or "-"
            user_rows.append([acct, info["tier"], info["dir"], user_hosts])
        print(format_table(["USER", "DEFAULT TIER", "DIR", "HOSTS"], user_rows))


def print_module_chain(entries: list[dict], indent: str = "  ") -> None:
    if not entries:
        print(f"{indent}(none)")
        return
    width = max(len(e["source"]) for e in entries)
    for idx, entry in enumerate(entries, 1):
        src = entry["source"].ljust(width)
        print(f"{indent}{idx:2d}. [{src}]  {entry['module']}")


def print_host_inspect(summary: dict, host_name: str, user_filter: str | None) -> None:
    hosts = summary["hosts"]
    if host_name not in hosts:
        available = ", ".join(sorted(hosts))
        print(f"Unknown host: {host_name}\nAvailable hosts: {available}", file=sys.stderr)
        sys.exit(1)

    h = hosts[host_name]
    print(f"=== Host: {h['name']} ===")
    print(f"  system    : {h['system']}  (kind: {h['kind']}, builtHere: {h['builtHere']})")
    print(f"  roles     : {', '.join(h['roles']) or '-'}")
    print(f"  buildMode : {h['buildMode']}  (maxTier: {h['maxTier']}, inChina: {h['inChina']})")
    print(f"  tsName    : {h['tsName'] or '-'}")
    print(f"  lanRoutes : {', '.join(h['lanRoutes']) or '-'}")
    print(f"  services  : {format_services(h['services'])}")

    auto = h["auto"]
    print("\n=== Implicit / Auto-enabled ===")
    print(f"  tailscale        : {'ON ' if auto['tailscale'] else 'off'}  (tsName != null)")
    print(f"  deploy-rs        : {'ON ' if auto['deploy'] else 'off'}  (nixos + tsName != null)")
    print(f"  telemetry        : {'ON ' if auto['telemetry'] else 'off'}  (nixos + role:server + tsName != null)")
    print(f"  home-sync        : {'ON ' if auto['homeSync'] else 'off'}  (nixos + role:server + tsName != null + !buildOn)")
    print(f"  rex-login-server : {'ON ' if auto['rexLoginServer'] else 'off'}  (nixos + role:server + tsName != null)")

    if h["kind"] != "home":
        print(f"\n=== System Modules ({len(h['systemModules'])}) ===")
        print_module_chain(h["systemModules"])

    if h["systemManagerModules"]:
        print(f"\n=== system-manager Modules ({len(h['systemManagerModules'])}) ===")
        print_module_chain(h["systemManagerModules"])

    users = h["users"]
    if user_filter:
        if user_filter not in users:
            print(f"\nUser '{user_filter}' has no account on {host_name}", file=sys.stderr)
            sys.exit(1)
        users = {user_filter: users[user_filter]}

    print(f"\n=== Home Closures ({len(users)}) ===")
    if not users:
        print("  (no users)")
    for acct, info in sorted(users.items()):
        print(f"  {acct}@{host_name}  (tier: {info['tier']}, modules: {len(info['modules'])})")
        print_module_chain(info["modules"], indent="    ")


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect nix-config fleet and host module chains.")
    parser.add_argument("--host", help="Inspect a single host in detail.")
    parser.add_argument("--kind", choices=["nixos", "darwin", "home"], help="Filter fleet by host kind.")
    parser.add_argument("--role", help="Filter fleet by host role.")
    parser.add_argument("--user", help="Filter fleet or host inspection by account name.")
    parser.add_argument("--json", action="store_true", help="Print raw JSON from .#fleetSummary.")
    args = parser.parse_args()

    summary = load_summary()

    if args.json:
        target = summary["hosts"][args.host] if args.host else summary
        print(json.dumps(target, indent=2, ensure_ascii=False))
        return

    if args.host:
        print_host_inspect(summary, args.host, args.user)
    else:
        print_fleet(summary, args.kind, args.role, args.user)


if __name__ == "__main__":
    # Ensure predictable stdout even under pipes.
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    main()
