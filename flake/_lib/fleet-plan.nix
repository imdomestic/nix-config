# Shared resolution of system, system-manager and home module lists.
# Used by the builders (system-modules.nix, homes.nix, system-manager.nix)
# and by flake/outputs/fleet.nix so `just fleet` / `just inspect` report the
# exact module chains that get evaluated.
{lib}: let
  roles = import ./roles.nix;
  tiers = import ./tiers.nix {inherit lib;};

  # Profiles come in this order whatever order a host lists its roles in.
  # Module order is definition order for list options (systemPackages...), so it
  # is fixed here rather than taken from attrNames, which sorts.
  profileOrder = ["server" "desktop" "router" "vm-host"];

  base = {
    nixos = ../../system/profiles/base.nix;
    darwin = ../../system/profiles/darwin.nix;
  };

  syncsHomes = host:
    host.kind == "nixos" && lib.elem "server" host.roles && host.tsName != null && host.buildOn == null;

  byName = host: n: source: let
    f = host.dir + "/${n}.nix";
  in
    lib.optional (builtins.pathExists f) {
      inherit source;
      module = f;
    };

  systemEntries = {
    host,
    withHardware ? true,
  }: let
    roleCheck =
      lib.all (r: roles.${r} ? profiles -> lib.elem r profileOrder)
      (lib.attrNames roles);
    roleProfiles =
      lib.concatMap
      (r:
        map (p: {
          source = "role:${r}";
          module = p;
        }) (roles.${r}.profiles.${host.kind} or []))
      (lib.filter (r: lib.elem r host.roles) profileOrder);
  in
    lib.throwIfNot roleCheck
    "flake/_lib/fleet-plan.nix: every role with profiles must be in profileOrder"
    ([
        {
          source = "base:${host.kind}";
          module = base.${host.kind};
        }
      ]
      ++ roleProfiles
      ++ byName host "system" "by-name:system.nix"
      ++ lib.optionals withHardware (byName host "hardware-configuration" "by-name:hardware-configuration.nix")
      ++ lib.optional (syncsHomes host) {
        source = "auto:server+tsName+!buildOn";
        module = ../../system/modules/home-sync.nix;
      }
      ++ map (m: {
        source = "host.modules";
        module = m;
      })
      host.modules
      ++ lib.optionals withHardware (map (m: {
          source = "host.hardwareModules";
          module = m;
        })
        host.hardwareModules)
      ++ map (m: {
        source = "host.externalModules";
        module = m;
      })
      host.externalModules);

  systemManagerEntries = host:
    map (m: {
      source = "systemManager.modules";
      module = m;
    })
    host.systemManager.modules
    ++ byName host "system-manager" "by-name:system-manager.nix";

  effectiveTier = {
    entry,
    account,
    host,
  }:
    tiers.min (
      if account.tier != null
      then account.tier
      else entry.tier
    )
    host.maxTier;

  homeEntries = {
    hostName,
    host,
    accountName,
    entry,
    tier,
  }: let
    at = tiers.atLeast tier;
    platform =
      if lib.hasSuffix "darwin" host.system
      then "darwin"
      else "linux";
    file = n: source: let
      f = entry.dir + "/${n}.nix";
    in
      lib.optional (builtins.pathExists f) {
        inherit source;
        module = f;
      };
    default = entry.dir + "/default.nix";
  in
    lib.throwIfNot (builtins.pathExists default) "users.${accountName}: no default.nix in ${toString entry.dir}"
    ([
        {
          source = "base";
          module = ./home-base.nix;
        }
      ]
      ++ lib.optionals (at "shell") (file "profiles/shell" "tier>=shell")
      ++ lib.optionals (at "interactive") (file "profiles/interactive" "tier>=interactive")
      ++ lib.optionals (lib.elem "gui" host.roles && at "shell") (file "profiles/gui-${platform}" "role:gui+tier>=shell")
      ++ [
        {
          source = "required";
          module = default;
        }
      ]
      ++ lib.optionals (at "dev") (file "profiles/dev" "tier==dev")
      ++ file hostName "by-name:${hostName}.nix");
in {
  inherit
    syncsHomes
    systemEntries
    systemManagerEntries
    effectiveTier
    homeEntries
    ;
}
