# AGENTS.md

Guidance for AI agents working in this repo, and the operational reference for
it. `README.md` is the human introduction; architecture, everyday tasks,
commands, deploys and the traps all live here.

## Architecture

One flake, four evaluators: NixOS, nix-darwin, standalone Home Manager, and
system-manager. The flake itself is a flake-parts evaluation: `flake.nix` only
lists inputs and hands import-tree three sets of files — everything under
`flake/`, every `hosts/<name>/host.nix`, every `home/<account>/user.nix`.
Those are top-level (flake-parts) modules. Everything else is a plain NixOS /
nix-darwin / Home Manager / system-manager module.

Three typed top-level tables (a misspelled field fails evaluation) describe the
fleet, and `flake/builders/` turns them into configurations:

| Table | Entries | Schema |
| --- | --- | --- |
| `hosts.<name>` | `hosts/<name>/host.nix` | `flake/schema/hosts.nix` |
| `users.<account>` | `home/<account>/user.nix` | `flake/schema/users.nix` |
| `placements.<service>` | `flake/placements.nix` | `flake/schema/placements.nix` |

Start reading at `flake/schema/hosts.nix`. Why it is shaped this way:
`docs/decisions.md#flake-parts-tables` and `#system-dir`.

### Layout

```text
flake.nix               # inputs, and the import-tree roots
flake/                  # top-level (flake-parts) modules
  schema/               #   the tables: hosts, users, placements, inventory
  builders/             #   systems, homes, system-manager, deploy
  outputs/              #   packages, ciMatrix, nixidy, hosts, mcImageTag
  placements.nix        #   where fleet services run
  secrets.nix           #   who reads which sops file; renders .sops.yaml
  _lib/                 #   plain files import-tree skips: host-facts, host-options,
                        #   roles, tiers, host-modules (the my.host / my.fleet plumbing),
                        #   home-base (what every home starts with)
hosts/<name>/           # every machine: host.nix; system.nix, hardware-configuration.nix and
                        # system-manager.nix load by name; anything else is listed in host.nix
system/profiles/        # base, server, desktop, netdiag, virtualisation (picked by roles); darwin.nix
system/modules/         # NixOS and nix-darwin modules side by side
system/installers/      # the x86_64-rescue image
home/<account>/         # user.nix (table entry), default.nix, <host>.nix; profiles/ (shell,
                        # interactive, dev, gui-<platform>); modules/ for what they import
lib/                    # data and helpers modules import: nixpkgs-registry pins, wg*, model tables
pkgs/                   # local packages
secrets/                # sops files: secrets.yaml, hosts/<host>.yaml, clients/
scripts/                # check-* scripts behind the just recipes, plus model/bench tooling
docs/                   # incidents.md, decisions.md; hosts/, services/, home/, runbooks/ (docs/README.md)
Justfile                # every rebuild/deploy command
```

Which class a module under `system/` is for is what its importer says, not
the directory. Accounts share no home code: each keeps its
own copy of what it uses in `home/<account>/modules/` (its tiers'
packages, ghostty, codex, opencode, sops, nixvim's `options.nix` … exist once
per account that loads them), and a change to one copy does not reach the
others. The only home file every account loads is `flake/_lib/home-base.nix`.

### Hosts

```nix
# hosts/example/host.nix
{inputs, ...}: {
  hosts.example = {
    system = "x86_64-linux";
    kind = "nixos";                 # nixos | darwin | home
    roles = ["server" "desktop" "gui"]; # the one knob for what the machine is
    tsName = "example.tail57be15.ts.net"; # opts into tailscale, deploy, telemetry
    sshUser = "root";
    inChina = true;                 # SJTU mirror first; off by default
    ageKey = "age1…";               # the host's sops key (ssh host key via ssh-to-age)
    maxTier = "interactive";        # caps every account's home tier here
    buildOn = "r6s";                # too small to build itself (see 小内存机器)
    pinnedTo = "pin/example";       # system deployed only from this branch (see "Deploys")
    lanRoutes = ["192.168.22.0/24"]; # LAN advertised to the tailnet; must be unique

    modules = [./k3s.nix ../../system/modules/vex]; # besides system.nix / hardware-configuration.nix
    hardwareModules = [...];        # nixos-hardware modules
    externalModules = [...];        # third-party modules out of flake inputs

    systemManager = {               # optional, Linux only
      enable = true;
      modules = [../../system/modules/nix-settings.nix]; # then ./system-manager.nix, by name
      overlays = [...];             # overlays go here, NOT nixpkgs.overlays
    };

    users = {
      hank = {};                    # has an account here; its home comes from users.hank
      linwhite = {
        tier = "interactive";       # lower than its default, on this host
        extraGroups = ["wheel"];    # replaces the default groups
        nixos.uid = 501;            # merged into users.users.linwhite
        ageKey = "age1…";           # this account's sops key on this machine
      };
    };
  };
}
```

`roles` is an enum (`flake/_lib/roles.nix`) and the only thing that picks
system profiles: every host gets `base`, then `server`, `desktop`, `router`
(netdiag) and `vm-host` (virtualisation) add theirs, in that order. `gui` gives
accounts their GUI layers, `monitor` / `monitor-gateway` turn on monitoring.
`server` + `desktop` compose: the server profile leaves graphics, printing,
pipewire and NetworkManager to the desktop one, whose input method is
`my.inputMethod` (fcitx5; the GNOME/ibus hosts set `"ibus"`).

The fact fields (`name`, `system`, `kind`, `roles`, `inChina`, `tsName`, `lanRoutes`,
`gpuMonitoring`) are declared once in
`flake/_lib/host-facts.nix` and reach every evaluator as `config.my.host`,
with `users` and `usernames`. `inChina` (off by default) is the only thing that
puts the SJTU mirror in front of the substituters (and Homebrew's bottles).
Modules that need to see past their own host read
`config.my.fleet`: `hosts` (every entry's facts), `inventory` (the hosts with a
tsName) and `placements` (resolved to a tsName). Never `import` the registry
from a module. Evaluation fails if two hosts advertise the same `lanRoutes`, a
`kind` does not match its `system`, or a `buildOn` names an unusable builder.

Nothing is registered by name. `flake/builders/systems.nix` loads base, the
roles' profiles (paths in `flake/_lib/roles.nix`), then `system.nix` and
`hardware-configuration.nix` from `hosts.<name>.dir`, then the host's lists;
everything else is a plain relative path, from a host.nix or from the module
that needs it.

### Accounts and home tiers

```nix
# home/hank/user.nix — who the person is, nothing about their home
{
  users.hank = {
    tier = "dev";                   # default on every host
    sshKeys = [...];                # may log in as this account, wherever it exists
    ageKeys."1" = "age1…";          # sops keys tied to no registry machine
  };
}
```

```text
home/hank/                          what goes into a home, by file name
  default.nix                       always (the only file that must exist)
  tank.nix  praxic.nix …            on that host
  profiles/shell.nix                from that tier up
  profiles/interactive.nix
  profiles/dev.nix                  at the dev tier
  profiles/gui-darwin.nix           on hosts with the gui role, from the shell tier up
  profiles/gui-linux.nix
  modules/                          everything those files import
```

`flake/builders/homes.nix` loads `flake/_lib/home-base.nix`, then shell →
interactive → gui-<platform> → default → dev → <host>, skipping files that do
not exist; there is no registration and no list to keep in sync. A host may
not be named `user`, `default`, `modules` or `profiles` (evaluation fails). The table is
keyed by account name; an account called something else on one machine gets
its own entry pointing at the same directory (`users.a123456.dir` in
`home/fendada/user.nix`). Tiers are `minimal < shell < interactive < dev`
(`flake/_lib/tiers.nix`): an account's tier on a host is its host-level `tier`
(else its default), capped by the host's `maxTier`; a home reads its own as
`config.my.home.tier`.

Accounts share no configuration and no preferences: what one person wants goes
in `home/<account>/`, never into something shared for others to opt out
of, and never as `if config.home.username == …`. No module branches on
`config.my.host.name`; a difference between machines is a registry fact
(`kind`, `roles`, `inChina`, a placement), the account's `<host>.nix`, or its
tier (`config.my.home.tier`).

### Outputs

| Attribute | Built by |
| --- | --- |
| `nixosConfigurations.<host>`, `darwinConfigurations.<host>` | `flake/builders/systems.nix` |
| `homeConfigurations."hosts/<host>/<user>"`, also `"<user>@<host>"` | `flake/builders/homes.nix` |
| `systemConfigs.<host>` (also `.hosts.<host>`, `.<system>.<host>`) | `flake/builders/system-manager.nix` |
| `deploy.nodes.<host>` — `profiles.system` + one `profiles.home-<user>` per account | `flake/builders/deploy.nix` — NixOS hosts with a `tsName` |
| `deployChecks` | deploy-rs checks, one per node; deliberately not `checks` |
| `ciMatrix` | the CI host list, derived by rule from the registry |
| `packages` | the few local builds pushed to `imdomestic.cachix.org` |
| `sopsConfig` | the rendered `.sops.yaml` (`flake/secrets.nix`) |
| `formatter` | alejandra, for `nix fmt` / `just fmt` |
| `hosts` | the evaluated registry |

## Common tasks

Every new file has to be `git add`ed before Nix sees it — an untracked
`host.nix` or `user.nix` is a host or account that silently does not exist.

**Add a machine.**
1. Create `hosts/<name>/` with `host.nix` (`system`, `kind`, `roles`, `users`)
   and, for `nixos` / `darwin`, `system.nix` + `hardware-configuration.nix`.
   A NixOS `system.nix` sets `boot.kernelPackages` itself; no profile does.
2. A `tsName` puts it into `inventory` (monitoring targets) and `deploy.nodes`;
   import `../../system/modules/fleet-node.nix` in `host.nix` to enable
   Tailscale, node telemetry, and Rex login server (and
   `../../system/modules/home-sync.nix` if it should sync homes from main).
   The first login (`tailscale login` with the `tag:server` key in
   `secrets/clients/tailscale.yaml`) is done once on the machine; CI picks it up
   from `ciMatrix` on its own.
3. Too small to build: `buildOn`. A LAN behind it: `lanRoutes` (the tailnet
   policy, `flake/tailscale-policy.nix`, approves it from the registry).
4. Secrets: `ssh-keyscan -t ed25519 <host> | ssh-to-age` into `ageKey`,
   `just sops-config`, then create `secrets/hosts/<name>.yaml`.
5. First activation on the machine itself (`nixos-rebuild switch --flake
   .#<name>` / `darwin-rebuild`); later ones through deploy-rs or `just switch`.

**Retire a machine.** Delete `hosts/<name>/` and `secrets/hosts/<name>.yaml`,
run `just sops-config`, then `sops updatekeys` on every file it could read
(`sops rotate` to really revoke: old ciphertexts in git history still open
with its key). Remove the node from the tailnet. If the reason is not obvious,
add a `docs/decisions.md` entry.

**Add or change an account.** An existing account on another machine is
`users.<account> = {};` in that `host.nix`. A new account is a directory
`home/<account>/` with `user.nix` (`tier`, `sshKeys`, `ageKeys`) and
`default.nix`, plus whichever `profiles/` and `<host>.nix` files it wants (see
"Accounts and home tiers"); new files must be `git add`ed. A key for one
account goes in its `sshKeys`;
`system/modules/ssh/keys.nix` is for keys trusted as every account, root
included; `server-keys.nix` next to it is the same for the servers' own keys,
trusted only on hosts with the `server` role.

**Change what a machine is.** Edit its `roles`. A new role is an entry in
`flake/_lib/roles.nix` (its profiles by path); if it brings profiles, also add
it to `profileOrder` in `flake/_lib/fleet-plan.nix` (evaluation fails until
you do).

**Add or move a fleet service.** Its address lives in `flake/placements.nix`
(`host`, `port`); clients read `config.my.fleet.placements.<service>`. Moving it
is that line plus moving the server module to the new host.

**Open a port.** The module that listens declares it — tailnet-only services on
`networking.firewall.interfaces.tailscale0`. Never turn a host's firewall off
(see the firewall trap below).

**Update inputs.** `llm-agents` updates itself (see CI). Anything else:
`just upp <input>`, or `just up` for all — judge the result by
`nix store diff-closures`, not commit count; a new kernel or GPU driver means
deploying with `--boot` and rebooting.

## Rules

### Use native module options, never copy dotfiles

**Always configure programs through the native NixOS / nix-darwin /
Home Manager module options** (`programs.*`, `services.*`, etc.).
**Do not** vendor an app's original config file into the repo and ship it with
`home.file`, `xdg.configFile`, `environment.etc`, or `builtins.readFile`.

- Wrong: copying a `starship.toml` / `.tmux.conf` / `kitty.conf` into the repo
  and symlinking it into place.
- Right: `programs.starship.settings`, `programs.tmux.*`, `programs.kitty.*` —
  express the same settings as Nix attributes.
- If a module lacks an option for a specific setting, use its escape hatch
  (`extraConfig`, `settings`, `extraOptions`) for **only that fragment**, and
  keep everything else in typed options.
- Only fall back to raw files for assets that are genuinely not configuration
  (scripts, wallpapers, snippets), e.g. `home/hank/modules/claude-code/statusline.sh`.

### Neovim: nixvim in-repo (Hank uses external flake)

Hank's Neovim configuration lives in its own standalone flake
(`inputs.nvim`, `github:HCHogan/nvim`, pure Lua + `wrapNeovimUnstable` on
Neovim 0.13) and is consumed here as `packages.<system>.{default,vscode}`.

Other accounts' in-repo Neovim configs use **nixvim** (flake input, pinned to
the `nixos-26.11` branch). `home/{kenneth,linwhite,fendada}/modules/nixvim/`
are independent copies: each has its own modules and overrides, and a change in
one does not reach the others.

- **Never copy `.lua` files or a whole `nvim/` directory into this repo.**
- For in-repo nixvim accounts, declare plugins via `plugins.*`, options via
  `opts`/`globals`, keymaps via `keymaps` — all in Nix.
- Inline Lua is acceptable only for small glue that nixvim cannot express,
  via `extraConfigLua` or `plugins.<name>.settings.*.__raw`; keep it minimal.

### System and home are separate closures

Home Manager is **never** a NixOS or nix-darwin module here, not even on hosts
this repo also owns the OS of. Every account is a standalone
`homeConfigurations."hosts/<host>/<user>"`, and `flake/builders/systems.nix`
adds no home-manager module at all.

- Do not add `inputs.home-manager.{nixos,darwin}Modules.home-manager` to a system
  evaluation, and do not put `home-manager.users.*` in a system module. The whole
  point is that a home change costs no system rebuild and no root.
- **`osConfig` is unavailable** in home modules — route host facts through
  `config.my.host` / `config.my.fleet`, which all four evaluators share. There is
  no `osConfig` reference anywhere in the repo; keep it that way.
- A home change is verified with `just hm-dry <host> <user>`, **not** with
  `just switch` — a system switch does not build homes at all. Never tell the
  user a rebuild will pick up an edit under `home/`.
- On the hosts that explicitly import `system/modules/home-sync.nix` (today
  h310, h610, tank, taipan, seraph, encore, r6s, asahi, 7945hx-wsl) a push to main
  **is** the home deploy: within about an hour each builds and activates every
  account's home from main (see "Deploys").
- Conversely, a system-level change does not need a home eval to prove it works,
  and a broken home does not break its host's system eval.
- The two sides meet in exactly three places: `config.my.host`,
  `system/modules/users.nix` (which creates the accounts), and
  `system/modules/home-manager-cli.nix` (which ships the `home-manager` binary so
  a fresh machine can bootstrap its first activation).
- **Where a package goes.** `home.packages` in the asking user's
  `home/<user>/` (a file in `profiles/` if it should follow the tier).
  `environment.systemPackages` is only for things the
  machine itself needs, or that every account must have regardless of who logs
  in — it costs a system rebuild and root to change.

### Where prose goes: `docs/`, not a 40-line comment block

Comments in `.nix` files answer **「这一行为什么这么写」** and nothing else.
Investigation narratives, benchmark tables, and the paths you tried and
abandoned go in `docs/`, with a **one-line pointer** left at the code site.

| Kind of writing | Where | Test |
|---|---|---|
| 「这一行为什么这么写」 | inline comment | the question occurs to someone staring at that line |
| 「那次到底怎么回事」 — root cause, measured numbers, dead ends | `docs/incidents.md` | it is a story with a date |
| 「某样东西为什么不在」 — a deleted service, a deliberately unset option | `docs/decisions.md` | there is no line to attach it to |

Both docs are reverse-chronological, each entry carries an anchor
(`## 2026-08-16 · 标题 {#anchor}`), and code references them as
`docs/incidents.md#<anchor>`. Their dated entries keep the paths of their day.

**Rule of thumb: a comment block past ~10 lines is the signal.** Not a hard
limit — a dense table of keybindings or a module header explaining why the
module exists can be long and still belong in the file. But if those lines
contain a timeline, a measurement, or a "踩过一次", split it: the conclusion
stays, the story moves.

Why it matters: the story is the part that goes stale. A 40-line block about
one afternoon's debugging buries the one sentence a reader actually needed,
and nobody edits it when the situation changes — so it quietly becomes wrong
while still looking authoritative. In `docs/` it is dated, so a reader knows
what it is. **When you write the incident entry, also write down what
misled you** — the wrong first guess is usually more valuable than the fix.

## Build, verify, push

```sh
just eval [host...]       # evaluate systems and homes, one nix process each
just fmt                  # format every .nix file (alejandra)
just lint                 # alejandra --check + deadnix, as CI runs them
just switch <host>        # nixos-rebuild switch   — system only, no homes
just darwin <host>        # darwin-rebuild switch  — system only, no homes
just orb-builder          # praxic's OrbStack Linux builder (hosts/praxic/nix-builder)
just home / home-dry      # home-manager switch for this machine's own account
just hm <host> <user>     # home-manager switch, resolves hosts/<host>/<user>
just hm-dry <host> <user> # home-manager dry run
just up / just upp <input>            # flake update, all inputs or one
just deploy / just deploy-host <host> # deploy-rs, see "Deploys"
just deploy-system <host> / just deploy-home <host> <user>
just deploy-built <host>  # a `buildOn` host's system, via its builder
just sops-config          # regenerate .sops.yaml from flake/secrets.nix
just check-sops / check-xray [host...]; just check-tunnels
```

system-manager: `just rhel` for rhel, from here; elsewhere `sudo system-manager switch --flake .#<host>` on the host.
`just push` commits everything as "update" — don't use it; write a real
commit message. Don't switch, activate or deploy anything (`just switch` /
`darwin` / `home` / `hm` / `rhel` / `orb-builder`, any `deploy*` recipe, `system-deploy switch`) unless
the user asked for it: each one changes a running machine.

Before claiming a change works, at minimum make sure evaluation passes:
`just eval <host>...` for the hosts it touches, `just eval` for all of them,
or an `nix eval` / `--dry-run` of the affected configuration. **Never evaluate
the whole fleet in one process** — no local `nix flake check`, no single
`nix eval` mapping over every configuration. Every configuration already
evaluated stays reachable and the GC re-marks all of it each cycle, so the
fleet that takes about four minutes of CPU in separate processes runs past
25 minutes on every core and ~15 GB
(`docs/incidents.md#flake-check-gc-thrash`). `just eval` runs one process per
target, four at a time (`EVAL_JOBS`), and prints the failing ones' errors.
Before pushing, `just lint`: CI fails on an unformatted file or on code
deadnix finds unused. An argument that has to stay unused is named `_name`.
A change meant to be behaviour-neutral (a move, a refactor) is proven by
comparing the drvPath of every output against the previous commit
(`nix eval --raw "git+file://$PWD?rev=<old>#<attr>.drvPath"` vs the working
tree). `nixidyEnvs.x86_64-linux` does import-from-derivation, so on a Mac it
needs an x86_64-linux machine to build that part.

### Before any rebuild: freshness check

Before running any `switch`-style command (`just switch` / `just darwin` /
`just hm`, or the underlying `nixos-rebuild` / `darwin-rebuild` /
`home-manager`), always verify the checkout and the running system are
up to date:

1. `git fetch` and check for new remote commits:
   `git log --oneline HEAD..origin/main` (plus `git status` for local drift).
2. Check whether the running generation was built from the current HEAD.
   `configurationRevision` is **not** set in this flake, so compare store
   paths instead: `readlink /run/current-system` vs the evaluated toplevel
   `outPath` of the host's configuration (a `--dry-run` build also shows
   whether anything would change). On a host with `system-deploy` (tank),
   `system-deploy` names the commit the running system was built from, or
   says that it didn't build it.
3. If the remote has new commits, **rebase onto `origin/main` automatically**,
   preserving unrelated local changes. Summarize the incoming commits and
   diff, verify the rebased configuration, then commit and push the requested
   work without asking whether to synchronize first. This is the owner's
   standing instruction as of 2026-09-06. If the running generation differs,
   report that drift and continue the already-authorized deployment from the
   updated checkout; do not rebuild stale code. Rebase itself does not grant
   permission for a deployment that the user has not requested.

### After a change: commit and push promptly

The freshness check above only works if everyone's commits actually reach the
remote. So once a change is committed — and certainly once it is deployed —
**push it**.

**Pushing this repo is pre-authorized — do not stop to ask.** Commit with a real
message and push. (This is a standing instruction from the owner, 2026-08-15.)
Commit only the files you changed: other sessions work in the same checkout.

Push is not just `git push`: **`git fetch` first and expect the remote to have
moved** — other machines push, and so does the llm-agents bot every hour.
Rebase onto `origin/main`, then, because incoming commits are real config
changes, run `just eval` before pushing: it evaluates every system and home,
one process per target.

If the rebase conflicts in a way that is not obviously mechanical, stop and
report — a silently mis-resolved conflict in a host config is worse than an
unpushed commit.

Why it matters, in order of how much it bites:

1. **A machine running code that is not on the remote is unreproducible.** The
   next deploy from a clean checkout silently reverts it, and nobody sees a
   conflict — the change just disappears.
2. The freshness check on every *other* machine will report "up to date" while
   actually being behind, because the commit exists only in one working tree.
3. A dirty tree makes `git status` noise indistinguishable from real drift, so
   the next person skips reading it.

If a change is deployed but deliberately not committed yet (mid-investigation,
say), say so explicitly in the handoff rather than leaving it implicit — a
deployed-but-uncommitted generation is a landmine for the next rebuild.

### 小内存机器不在自己身上编译

有几台机器**不要在目标机上跑 `nixos-rebuild build`**。一次全量 input 更新足以把
它们从网络上打下来，而机器在国内、人不一定在，掉线就等于砖。每台指定一个同架构
的构建机，目标机只收闭包、跑 `switch-to-configuration`，几乎没有负载。

| 目标 | 内存 | 构建机 | 构建机地址 |
|---|---|---|---|
| `r2s` `r5s` `gizmo` `rpi4` | 1–4 GB | `r6s`（8 核 / 7.6 GB / aarch64） | `hank@r6s` |
| `tokyo` | 2 GB | `tank`（20 核 / 64 GB / x86_64） | `hank@tank` |

对应关系以 registry 的 `buildOn` 为准（表里是它的抄本加上内存数字），求值时会
校验构建机存在、同架构、有 tsName。`just deploy` 只推这几台的 home，
`just deploy-host` / `deploy-system` 拒绝它们；系统用 `just deploy-built <host>`，
它就是下面这条命令，外加先确认构建机的 checkout 快进到和本地完全相同的 HEAD：

```sh
ssh hank@<构建机> \
  'nixos-rebuild boot --flake ~/.config/nix-config#<host> --target-host root@<tsName>'
```

以 `hank` 身份跑，不是 root：仓库在 `/home/hank/.config/nix-config`，root 打不开
（libgit2 报 not owned by current user），而 `--target-host root@` 已经解决了目标
机那边的权限。构建机到目标机的 root ssh 要先通。`boot` 没有 magicRollback，
改防火墙、网络这类会断连的东西时先用 `test`，出了问题重启就回到原来的代。

踩过一次，见 `docs/incidents.md#arm-boxes-oom-on-local-build`。
用户在当前任务中明确指定构建机时按该指令执行，先核对资源并限制构建并发；
2026-09-15 的 h310、taipan、rpi4 本机构建例外与实测见
`docs/services/max-ssh-operations.md#2026-09-15-fleet-rollout`。

## Deploys

Servers and routers are deployed with deploy-rs using the MagicDNS names in
`tsName`. The initiator must be on the official tailnet to resolve them; see
`docs/services/tailscale-names.md`. `autoRollback` and `magicRollback` are enabled.
Targets are every NixOS host with a `tsName`; list them from the flake instead
of trusting a hand-written list:

```sh
nix eval --json .#deploy.nodes --apply builtins.attrNames
```

- **Builds happen on the initiator.** Nodes do not set `remoteBuild`, so
  deploying a Linux host from a Mac needs `--remote-build` (build on the
  target); `docs/incidents.md#deploy-remote-build` has the history. Never for
  the small boxes — they go through their builders (above). For hosts in
  China, even `--remote-build` stalls copying derivations from the Mac: build
  on tank or r6s instead, as `deploy-built` does
  (`docs/incidents.md#fleet-rollout-2026-10-25`).
- **System first, then each home, as separate deploys** (`deploy-system`, then
  `deploy-home`). A failing home makes deploy-rs revoke the whole node, and
  reverting the system half can fail, leaving the new system running with the
  old one as the boot default.
- **Pass `--skip-checks`.** Without it deploy-rs first runs the flake's checks,
  which takes long and a lot of memory; CI's matrix already checks each node.
- **A new kernel or GPU driver: `--boot`, then reboot.** `switch` would leave the
  new userspace driver talking to the old loaded kernel module, and GPU services
  restarted by the switch fail until the reboot. Look at
  `nix store diff-closures` of the built system first.
- Each node carries a `system` profile plus one `home-<user>` profile per
  account, activated in that order, so server accounts — whose owners never run
  `home-manager` themselves — keep being updated. They activate as the target
  user via `sudo -H -u <user>` (the `-H` keeps `$HOME` right) with
  `HOME_MANAGER_BACKUP_EXT=backup`, so a file a home takes over for the first
  time is moved to `<name>.backup` instead of failing the activation.
- **Homes on servers that import `home-sync.nix` sync themselves.** Hosts that
  explicitly list `system/modules/home-sync.nix` in `host.nix` run
  `home-sync.timer`:
  hourly, as root, it resolves main with `git ls-remote`, builds
  `github:imdomestic/nix-config/<rev>#homeConfigurations."hosts/<host>/<account>".activationPackage`
  for each account and activates it as that account, the same way the
  `home-<user>` profiles do, keeping the last 10 generations. Someone else
  switching a home by hand (`just hm`, `deploy-home` from a working tree) holds
  that account rather than being overwritten, until main builds to the same
  generation or `sudo home-sync resume <account>`. `sudo home-sync` shows
  every account's state, `home-sync run --dry-run` what a run would do; a step
  failing three runs in a row fails the unit (SystemdUnitFailed). Which hosts
  and why: `docs/decisions.md#home-sync` and `#auto-update`.
- **Hosts with `pinnedTo` run their system from that branch, not main.**
  `just deploy` pushes only their homes, and every system recipe but
  `just deploy-pinned` refuses them (`docs/decisions.md#pinned-hosts`).
- **Systems never update themselves.** No `system.autoUpgrade`, no timer
  running `nixos-rebuild`, and flake-updater only pushes to main. A system moves
  to main when someone deploys or rebuilds it
  (`docs/decisions.md#auto-update`).

### `system-deploy`: a host brings itself to a commit

tank, where Max runs, is switched with `system-deploy`, on tank itself
(`system/modules/system-deploy.nix`; any host that builds its own system gets
it by listing the module). It builds
`github:imdomestic/nix-config/<commit>` for the host it runs on, so **the
commit has to be pushed first**; without a commit it takes main's.

```sh
sudo system-deploy check [REV]   # build, and report what a switch would do; changes nothing
sudo system-deploy switch [REV]  # build, check and switch, in a unit of its own; returns at once
system-deploy wait               # follow that switch to its end and print its report
system-deploy                    # what the host runs, and the last switch's report
```

- **Read `check` before `switch`.** Its report says which commit runs and a
  compare link to the new one, the closure's difference, whether the kernel
  changes, and which units a switch stops, starts or restarts. Then one
  line per watched service. On tank that is Max (`maxx`): whether the guest
  image changes, which stops every VM, with the background commands and
  agents in it, as Max restarts; which conversations have a turn open, which
  the restart ends; and which run background units.
- **`switch` goes on without you**: it runs in `system-deploy-switch.service`,
  whatever becomes of the shell, the SSH session or the service that asked.
  Don't run `nixos-rebuild switch` on tank from one of Max's VMs: when the
  guest image changes, that VM is stopped in the middle of it.
- **It goes back by itself** when a watched unit (`maxx.service`: active, one
  process for 20 seconds, which logged `serving`) isn't up 180 seconds after
  the switch. The exception is a database migration: the Max before refuses
  a database with a migration it doesn't know, so going back wouldn't help,
  the result is `failed`, and a person has to look. A host with no watched
  unit (`my.systemDeploy.checks`) is never sent back. A switch is judged by
  the watched units of the commit it goes to, and a return by those of the
  system that ran: a commit that adds, drops or changes a check is judged
  by its own.
- **The result** is `ok`, `rolled-back` or `failed`, the report's last line;
  `/var/lib/system-deploy/history` has every switch, `switch.log` there what
  `switch-to-configuration` said. A switch that was stopped in the middle
  says where it broke off; switching to the same commit again activates it
  again, which starts the units the first left stopped.
- **It runs no tests.** A guest image change is covered by the max repo's
  own checks and by `fleetTests.x86_64-linux.maxvm-tank` here; run that
  first when the change is to how tank hosts Max.
- Not for a host with `buildOn`, and not a way to reach other hosts: those
  stay with deploy-rs.

**If you are Max, moving your own `maxx` input** (or deploying any other
change to tank), only when someone in the chat asks for it:

1. `nix flake update maxx` in your fork, a PR, and merge it. `flake.lock`
   should change only under `maxx`.
2. `ssh tank 'sudo system-deploy check'`, and tell the people who asked what
   the report says the switch interrupts.
3. In a background command: `ssh tank 'sudo system-deploy switch && system-deploy wait'`.
   The switch restarts you, and the turn that started it ends there.
4. If the guest image stays, the background command ends with the report
   and wakes you. If it changes, your VM is stopped with the others and no
   report comes: in your next turn, `ssh tank system-deploy` shows it.
   Either way, say the result in the chat.
5. On `rolled-back` or `failed`, don't switch again to the same commit:
   say what `ssh tank 'sudo journalctl -u maxx.service -n 50'` shows.

Max operates these targets through ordinary SSH as the full-sudo `max` account,
using its own Tailscale client. The bot (maxx) runs on `tank`; Max joins the tailnet
itself from a chat's VM, logged in with a `tag:max` auth key; the tailnet policy lets
that tag reach the servers and nothing else.
Configuration and the 2026-09-15 rollout record: `docs/services/max-ssh-operations.md`.

## CI

- `.github/workflows/ci.yml` runs `nix flake check`, then dry-builds one job per
  host from the flake's `ciMatrix` output: every registry host with a system
  configuration (`kind != "home"`) whose system has a runner.
  x86_64-linux runs on `ubuntu-latest`, aarch64-linux on native
  `ubuntu-24.04-arm`, darwin on `macos-latest`. A new host joins CI on its own;
  never hand-copy a host list into the workflow. It also fails if `.sops.yaml`
  drifts from `flake/secrets.nix`, or if `just lint` would.
- `.github/workflows/cachix.yml` builds the flake's `packages` output and pushes
  it to `imdomestic.cachix.org`.
- `.github/workflows/update-llm-agents.yml` bumps the `llm-agents` input every
  hour, builds the packages homes use from it on x86_64-linux and
  aarch64-darwin, evaluates a few dev homes, and commits straight to main as
  `github-actions[bot]`, with the version changes of the packages this repo
  uses in the message (`scripts/llm-agents-changes.sh`). Pushes made with `GITHUB_TOKEN` do not trigger ci.yml.
- Every other moving input is updated nightly on tank, not in Actions:
  `system/modules/flake-updater` (16:00 UTC) moves the inputs in
  `lib/flake-update-lanes.nix` one commit each, builds every changed Linux
  system and home (the aarch64 ones on r6s, tank's remote builder), runs the VM tests of the hosts that changed, and pushes the
  passing commits to main as `imdomestic-updater[bot]` (a GitHub App), which
  triggers ci.yml. The run's report is the `nightly update` check on its last
  commit (inputs moved, hosts to reboot, VM test snapshots, and the package
  versions that changed in what it built); problems go to the issue "Nightly flake update needs attention".
  The last lane is `maxx`: max's main, which max's own nightly workflow keeps
  moving, so a night's push can bring a new max and a new guest image to the
  next switch of tank (`docs/decisions.md#maxx-moves-nightly`).
  Inputs in no lane are moved by hand. Why: `docs/decisions.md#flake-updater`.
- Pulling the private flake inputs needs the `SSH_PRIVATE_KEY` repo secret (a key
  with read access to the private `imdomestic/*` and `HCHogan/*` repos). macOS
  runners need the Determinate installer: the classic one aborts on their
  pre-existing `_nixbld` users.

## Things that will bite you

- **import-tree loads every `.nix` under `flake/`** as a flake-parts module.
  Plain helpers go under `flake/_lib/` (import-tree skips any path containing
  `/_`). Under `hosts/` and `home/` only `host.nix` / `user.nix` load.
- **Two `config`s.** In `flake/`, `host.nix` and `user.nix`, `config` is the
  flake-level one (`config.hosts`, `config.users`); inside a module
  value it is that evaluation's.
- **Don't wrap modules you put in a host's lists.** The module system orders
  definitions by import depth, so an extra `imports` layer reorders
  `environment.systemPackages` / `home.packages` — and buildEnv's
  `ignoreCollisions` lets order decide which package wins a colliding file. List
  modules as plain paths, and expect moving a home's `imports` around to change
  drvPaths even when nothing else does.
- **Keep each attribute path in one place.** Don't define it twice in one
  attrset (`networking = { firewall = …; }` plus `networking.firewall.x = …`);
  older Nix rejects that (`docs/incidents.md#nix-dup-attr-ci`).
- **`.sops.yaml` is generated.** Who reads which secret is decided in
  `flake/secrets.nix`; keys live in the registry (`hosts.<name>.ageKey`,
  `hosts.<name>.users.<account>.ageKey`, `users.<account>.ageKeys`). After
  changing either, run `just sops-config`, then `sops updatekeys` on each file
  whose readers changed.
- **Every NixOS host runs the firewall**, except marble, whose network
  namespace is Android's (`docs/decisions.md#marble-no-firewall`). The backend
  is nftables where something turns it on (`system/modules/tailscale/guards.nix`
  on any host with guarded ports, vex's k3s); the rest, h310 among them, still
  run the iptables one.
  `openFirewall` is left to each module. Routers trust `br-lan` (dae / mihomo
  hand LAN connections to arbitrary ports to INPUT); hosts whose LAN NIC carries
  a public IPv6 (tank, x470, gizmo) trust only container and VM bridges and
  allow ports per interface. `checkReversePath = false` wherever policy routing
  or transparent proxying runs. Forwarding is not filtered, so a router's
  firewall does not shield the LAN behind it.
- **sshd takes keys only** (`system/modules/ssh/policy.nix`, in the base
  profile; macOS gets the same as an sshd_config.d drop-in), on tailnet
  addresses too: Tailscale SSH is off (`docs/decisions.md#official-tailscale`).
  Servers reach each other as any account, root included, from their `hank`
  account's key (`system/modules/ssh/server-keys.nix`); a new server's key has
  to be added there. Services use keys of their own, like tank's root
  (`ssh/root_ed25519` in its sops file).
- **Determinate hosts** (`praxic`, `aegis`, `kenneth`, `m1elite`) set
  `nix.enable = false`,
  which drops nix-darwin's entire nix module — `nix.settings` and `nix.registry`
  evaluate to nothing, with no error. `system/modules/nix-settings.nix` and
  `nix-registry.nix` detect this and route the same values to
  `determinateNix.customSettings` / `determinateNix.registry`. Put shared
  nix.conf values there, never on a host directly.
- **`determinateNix.customSettings` is written verbatim** into
  `nix.custom.conf`, so use the `extra-*` forms. A plain `trusted-public-keys`,
  `substituters` or `trusted-users` replaces rather than merges, dropping
  `cache.nixos.org-1`, `cache.flakehub.com` or `root` respectively.
  Determinate's own `nixosVmBasedLinuxBuilder`, which no host enables now,
  writes those plain forms itself; force them empty if one does.
- **system-manager imports only nixpkgs' `config/nix.nix`.** `nix.settings`
  exists there; `nix.registry`, `nixPath`, `channel` and `distributedBuilds` do
  not — hence `nix.nix` (full) vs `nix-settings.nix` (portable). It also cannot
  take `nixpkgs.overlays`: its pkgs comes from `makeSystemConfig`, and defining
  overlays on top recurses through `users-groups.nix`'s `pkgs.shadow`.
- **`mkIf` does not guard option existence.** A definition inside a false `mkIf`
  still counts as a definition, so platform-specific options need
  `lib.optional (options ? foo) (...)` around the whole block.
- **Registry pins live in `lib/nixpkgs-registry.nix`** and are spelled as github
  refs on purpose. The `flake = inputs.nixpkgs` shorthand resolves to
  `type = "path"`, which leaks a machine-local `path:/nix/store/...` entry into
  the flake.lock of any project whose input reads `nixpkgs.url = "nixpkgs"`.
- **One nixpkgs for every platform, and it is not `nixos-*`.** `nixpkgs` tracks
  the `nixpkgs-26.11` channel, which waits for Hydra's Linux and darwin builds
  alike but not for the NixOS tests; `nixpkgs-unstable` tracks nixpkgs-unstable
  for the same reason. There is no `nixpkgs-26.11-darwin`. Why:
  `docs/decisions.md#nixpkgs-single`.
- **A system switch does not activate any home.** Adding a package to `home/`
  and running `just switch` changes nothing. Run `just home` (or
  `just hm <host> <user>`).
- **The first standalone activation collides with existing dotfiles.** `just
  home` / `just hm` pass `-b backup`; deploy-rs profiles set the same backup
  extension.
- **An attribute set given as `postInstall = ""` still changes the derivation.**
  Platform-only build steps go in `lib.optionalAttrs` so the other platforms'
  drvPaths stay put (`pkgs/pi-math`, `pkgs/opencode-latex`).
