set shell := ["bash", "--norc", "-eu", "-o", "pipefail", "-c"]

substituters := "https://mirror.sjtu.edu.cn/nix-channels/store https://cache.nixos.org"

default:
  @just --list

# -------- System rebuild helpers --------
# These touch the system only. Home Manager is standalone on every host, so a
# switch never rebuilds or activates a user's home — use `just home` / `just hm`
# for that.
switch host:
  nixos-rebuild --sudo switch --flake .#"{{host}}"

darwin host:
  nix build --no-link .#darwinConfigurations."{{host}}".system
  sudo darwin-rebuild switch --flake .#"{{host}}"

# The files nix-config has in RHEL's /etc on rhel (docs/decisions.md#rhel-home), built here.
rhel host="root@rhel.tail57be15.ts.net":
  #!/usr/bin/env bash
  set -euo pipefail
  out=$(nix build --no-link --print-out-paths .#systemConfigs.rhel)
  NIX_SSHOPTS="-o StrictHostKeyChecking=accept-new" nix copy -s --to "ssh://{{host}}" "$out"
  ssh -o StrictHostKeyChecking=accept-new "{{host}}" "export PATH=/nix/var/nix/profiles/default/bin:\$PATH; $out/bin/register-profile && $out/bin/activate"

# No user in front of the ssh host: its `User root@nix-builder` names the machine.
# praxic's OrbStack Linux builder, built on itself (just orb-builder dry-activate)
orb-builder action="switch":
  #!/usr/bin/env bash
  set -euo pipefail
  for f in orbstack-defaults orbstack incus; do
    ssh orb-nix-builder cat "/etc/nixos/$f.nix" | nix fmt -- -q - 2>/dev/null \
      | diff -u "hosts/praxic/nix-builder/$f.nix" - \
      || echo "warning: OrbStack's $f.nix differs from the copy in hosts/praxic/nix-builder" >&2
  done
  nixos-rebuild "{{action}}" --flake .#nix-builder --build-host orb-nix-builder --target-host orb-nix-builder

debug host:
  nixos-rebuild --sudo switch --flake .#"{{host}}" --show-trace --verbose

# -------- Home Manager helpers --------
# `-b backup` is what `home-manager.backupFileExtension` used to do while HM was
# a NixOS module: without it the first standalone activation aborts on any
# pre-existing dotfile it wants to own.

# Activate this machine's own account, resolved as <user>@<host>.
home:
  home-manager switch -b backup --flake .#"$(whoami)@$(hostname -s)"

# Same, without touching anything — see what would change first.
home-dry:
  home-manager switch -b backup --flake .#"$(whoami)@$(hostname -s)" --dry-run

# Activate any host/user pair explicitly.
hm host user:
  home-manager switch -b backup --flake .#"hosts/{{host}}/{{user}}"

hm-dry host user:
  home-manager switch -b backup --flake .#"hosts/{{host}}/{{user}}" --dry-run

# -------- Flake & tooling --------
# Print a fleet overview (hosts, placements, users) from registry metadata.
fleet *args:
  ./scripts/fleet.py {{args}}

# Inspect one host: resolved metadata, auto-enabled flags, system & home module chains.
inspect host *args:
  ./scripts/fleet.py --host "{{host}}" {{args}}

# Evaluate every system and home (or only those of the given hosts), one nix
# process per target. Not `nix flake check`: in one process the GC makes the
# whole fleet take 25+ minutes on all cores (docs/incidents.md#flake-check-gc-thrash).
# usage: just eval [host...]      EVAL_JOBS=N for more or fewer at a time (default 4)
eval *hosts:
  EVAL_SUBSTITUTERS='{{substituters}}' ./scripts/eval.sh {{hosts}}

# Format every .nix file with the flake's alejandra.
fmt:
  nix fmt -- .

# The same checks CI runs. deadnix's -L skips unused names in `{pkgs, ...}:`
# heads; unused let bindings and lambda arguments still fail.
lint:
  nix fmt -- --check .
  nix run --inputs-from . nixpkgs#deadnix -- -L --fail .

# Verify every sops.secrets key a host declares actually exists in its
# secrets/hosts/<host>.yaml. Without this, a mismatch only surfaces during
# activation — sops-install-secrets fails after services have already been
# restarted. Needs an age key that can decrypt the files.
# usage: just check-sops [host...]   (no args = every host with a sops file)
check-sops *hosts:
  ./scripts/check-sops.sh {{hosts}}

# Regenerate .sops.yaml from flake/secrets.nix and the registry's ageKey fields;
# run `sops updatekeys <file>` for any file whose readers changed
sops-config:
  nix eval --raw .#sopsConfig > .sops.yaml

# Render the official tailnet's policy from flake/tailscale-policy.nix; pushing it
# to main applies it (.github/workflows/tailscale-policy.yml)
tailscale-policy:
  nix eval --raw .#tailscalePolicy | jq . > tailscale-policy.json

# Cross-check the xray reverse-proxy domains: gizmo is the bridge side, the
# portals are everyone else, and the reverse-*.hank.internal names have to match
# exactly. A mismatch is silent — both ends start fine, ports listen, Reality
# falls back normally — traffic just dies at the portal.
check-tunnels:
  ./scripts/check-tunnels.sh

# Hand every host's generated xray config to `xray -test`. Neither `nix eval`
# nor check-tunnels catches semantic breakage — an empty realitySettings block
# evaluates fine and renders valid JSON, then xray refuses to start with
# `empty "password"` and the node is down. sops placeholders are replaced with
# structurally valid dummies, so no decryption key is needed.
# usage: just check-xray [host...]
check-xray *hosts:
  ./scripts/check-xray.sh {{hosts}}

up:
  nix flake update

# Update specific input
# usage: just upp home-manager
upp input:
  nix flake update {{input}}

# -------- deploy-rs (push servers/routers over tailscale) --------
# 目标是每台设了 `tsName` 的 NixOS 机器(flake/builders/deploy.nix),名单以
# `nix eval .#deploy.nodes --apply builtins.attrNames` 为准。走 MagicDNS 名,
# 所以从哪台机器发起都行。
#
# **构建发生在发起方**:节点没设 remoteBuild(0645dfa 注释掉了),deploy-rs
# 默认 false。从 mac 部署 linux 主机要加 `--remote-build`,否则会尝试本地构建
# 然后失败。来龙去脉见 docs/incidents.md#deploy-remote-build。
#
# 小内存机器两种都不行:registry 里设了 `buildOn` 的 host 只在指定的构建机上编
# (docs/incidents.md#arm-boxes-oom-on-local-build)。`deploy` 只推它们的 home,
# `deploy-host` / `deploy-system` 拒绝它们,系统走 `deploy-built`。
#
# Each node carries a `system` profile plus one `home-<user>` profile per account
# (flake/builders/deploy.nix) — the users on servers do not run home-manager
# themselves, so a plain `just deploy` still has to push their homes.

# Extra args go to deploy-rs, e.g. just deploy --remote-build.
# Build + activate every node; `buildOn` hosts get only their homes
deploy *args:
  deploy --targets $(just _deploy-targets) {{args}}

# Deploy a single node, e.g. just deploy-host tank
deploy-host host *args: (_built-here host)
  deploy .#"{{host}}" {{args}}

# Only the system closure of a node — skips every home-<user> profile
deploy-system host *args: (_built-here host)
  deploy .#"{{host}}".system {{args}}

# Only one user's home on a node, e.g. just deploy-home tank hank
deploy-home host user *args:
  deploy .#"{{host}}"."home-{{user}}" {{args}}

# Deploy everything but skip the flake checks (faster)
deploy-fast:
  just deploy --skip-checks

# The builder's checkout must end up at exactly this HEAD, so push first.
# System of a `buildOn` host: built on its builder, pushed for the next boot (just deploy-built r2s)
deploy-built host:
  #!/usr/bin/env bash
  set -euo pipefail
  rev=$(git rev-parse HEAD)
  git fetch -q
  if [ -n "$(git log --oneline origin/main..HEAD)" ]; then echo "本地有没推的提交,先 push" >&2; exit 1; fi
  pair=$(nix eval --raw .#hosts --apply 'hs: let h = hs."{{host}}"; in if h.pinnedTo != null then throw "{{host}} 的系统只从 ${h.pinnedTo} 部署,用 just deploy-pinned {{host}}" else if h.buildOn == null then throw "{{host}} 没有 buildOn,用 just deploy-host" else "${hs.${h.buildOn}.tsName} ${h.tsName}"')
  builder=${pair% *} target=${pair#* }
  ssh "hank@$builder" "set -e; cd ~/.config/nix-config && git pull -q --ff-only && test \"\$(git rev-parse HEAD)\" = $rev && nixos-rebuild boot --flake .#{{host}} --target-host root@$target"

# check: build, diff-closures, dry-activate. test / switch / boot run in a unit of
# their own, so a dropped ssh doesn't stop them halfway.
# System of a `pinnedTo` host, from its branch as pushed, built on itself (just deploy-pinned h610 switch)
deploy-pinned host action="check":
  #!/usr/bin/env bash
  set -euo pipefail
  case "{{action}}" in check|test|switch|boot) ;; *) echo "action: check | test | switch | boot" >&2; exit 1 ;; esac
  info=$(nix eval --raw .#hosts --apply 'hs: let h = hs."{{host}}"; in if h.pinnedTo == null then throw "{{host}} 没有 pinnedTo" else "${h.pinnedTo} ${h.kind} ${if h.tsName == null then "-" else h.tsName}"')
  read -r branch kind target <<<"$info"
  git fetch -q origin "$branch"
  rev=$(git rev-parse "origin/$branch")
  echo "{{host}} ← $branch $(git log -1 --format='%h %s' "$rev")"
  if [ "$kind" != nixos ] || [ "$target" = - ]; then
    tool=$([ "$kind" = darwin ] && echo darwin-rebuild || echo nixos-rebuild)
    action=$([ "{{action}}" = check ] && echo build || echo "{{action}}")
    echo "在 {{host}} 上跑:sudo $tool $action --flake github:imdomestic/nix-config/$rev#{{host}}"
    exit 0
  fi
  ssh "root@$target" bash -s -- "$rev" "{{host}}" "{{action}}" <<'EOF'
  set -euo pipefail
  rev=$1 host=$2 action=$3
  new=$(nix build --no-link --print-out-paths "github:imdomestic/nix-config/$rev#nixosConfigurations.\"$host\".config.system.build.toplevel")
  echo "built $new"
  echo "running $(readlink /run/current-system)"
  nix store diff-closures /run/current-system "$new"
  if [ "$action" = check ]; then
    "$new/bin/switch-to-configuration" dry-activate 2>&1 | grep -v '^sops-install-secrets:'
    exit
  fi
  if [ "$action" != test ]; then nix-env -p /nix/var/nix/profiles/system --set "$new"; fi
  unit=deploy-pinned-$(date +%s)
  systemd-run --unit "$unit" --wait --collect --quiet -- "$new/bin/switch-to-configuration" "$action" || status=$?
  journalctl -u "$unit" -o cat --no-pager | grep -v '^sops-install-secrets:'
  systemctl --failed --no-legend --plain
  exit "${status:-0}"
  EOF

# deploy-rs targets for `deploy`: whole nodes, but only the home profiles of
# hosts that are built elsewhere or pinned to a branch.
_deploy-targets:
  @nix eval --raw .#hosts --apply 'hs: toString (builtins.concatMap (n: let h = hs.${n}; in if h.tsName == null || h.kind != "nixos" then [] else if h.buildOn == null && h.pinnedTo == null then [".#${n}"] else map (u: ".#${n}.home-${u}") (builtins.attrNames h.users)) (builtins.attrNames hs))'

_built-here host:
  #!/usr/bin/env bash
  set -euo pipefail
  p=$(nix eval --raw .#hosts."{{host}}".pinnedTo --apply 'p: if p == null then "" else p')
  if [ -n "$p" ]; then echo "{{host}} 的系统只从 $p 部署(registry pinnedTo),用 just deploy-pinned {{host}}" >&2; exit 1; fi
  b=$(nix eval --raw .#hosts."{{host}}".buildOn --apply 'b: if b == null then "" else b')
  if [ -n "$b" ]; then echo "{{host}} 的系统只在 $b 上编(registry buildOn),用 just deploy-built {{host}}" >&2; exit 1; fi

# Update all inputs, then deploy everything
update-deploy: up deploy

history:
  nix profile history --profile /nix/var/nix/profiles/system

repl:
  nix repl -f flake:nixpkgs

clean:
  # remove all generations older than 7 days
  sudo nix profile wipe-history --profile /nix/var/nix/profiles/system --older-than 7d

gc:
  # garbage collect all unused nix store entries
  sudo nix store gc --debug
  sudo nix-collect-garbage -d

push:
  git add .
  git commit -am "update"
  git push -u origin main
