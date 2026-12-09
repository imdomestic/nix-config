# Pure metadata summary of the fleet for `just fleet` and `just inspect`.
# Evaluates only the three registry tables without instantiating nixpkgs or any
# system/home configuration, keeping runtime around ~1s.
{
  config,
  lib,
  ...
}: let
  fleetPlan = import ../_lib/fleet-plan.nix {inherit lib;};
  repoRoot = toString ../.. + "/";

  renderPath = p: let
    s = toString p;
  in
    if lib.hasPrefix repoRoot s
    then lib.removePrefix repoRoot s
    else if lib.hasPrefix "/nix/store/" s
    then let
      parts = lib.splitString "/" s;
      entry = builtins.elemAt parts 3;
      storeName =
        if builtins.stringLength entry > 33
        then builtins.substring 33 (builtins.stringLength entry - 33) entry
        else entry;
      rest = lib.drop 4 parts;
    in
      if rest == []
      then "<${storeName}>"
      else "<${storeName}>/${lib.concatStringsSep "/" rest}"
    else s;

  renderModule = m:
    if builtins.isPath m
    then renderPath m
    else if builtins.isString m
    then m
    else if builtins.isAttrs m
    then
      if m ? _file
      then renderModule m._file
      else if m ? key
      then toString m.key
      else "<inline attrset>"
    else if builtins.isFunction m
    then "<module function>"
    else "<module>";

  renderEntry = e: {
    inherit (e) source;
    module = renderModule e.module;
  };

  servicesOn = hostName:
    lib.pipe config.resolvedPlacements [
      (lib.filterAttrs (_: p: p.host == hostName))
      (lib.mapAttrsToList (name: p: {
        inherit name;
        inherit (p) port;
      }))
    ];

  buildModeOf = h:
    if h.pinnedTo != null
    then "pinned:${h.pinnedTo}"
    else if h.buildOn != null
    then "buildOn:${h.buildOn}"
    else if h.kind == "home"
    then "home-only"
    else "self";

  summarizeHost = hostName: h: let
    hasModule = modPath: lib.any (m: renderModule m == modPath) h.modules;
    fleetNode = hasModule "system/modules/fleet-node.nix";
    usersSummary =
      lib.mapAttrs (accountName: account: let
        entry = config.users.${accountName} or (throw "hosts.${hostName}.users.${accountName}: no `users.${accountName}` entry (home/*/user.nix)");
        tier = fleetPlan.effectiveTier {
          inherit entry account;
          host = h;
        };
        entries = fleetPlan.homeEntries {
          inherit hostName accountName entry tier;
          host = h;
        };
      in {
        inherit tier;
        modules = map renderEntry entries;
      })
      h.users;
  in {
    inherit (h) name system kind roles inChina tsName lanRoutes maxTier buildOn pinnedTo builtHere;
    buildMode = buildModeOf h;
    features = {
      fleetNode = fleetNode;
      homeSync = hasModule "system/modules/home-sync.nix";
      ddns = hasModule "system/modules/ddns-go";
      deploy = h.kind == "nixos" && h.tsName != null;
      inventory = h.tsName != null;
    };
    services = servicesOn hostName;
    systemModules =
      if h.kind != "home"
      then map renderEntry (fleetPlan.systemEntries {host = h;})
      else [];
    systemManagerModules =
      if h.systemManager.enable
      then map renderEntry (fleetPlan.systemManagerEntries h)
      else [];
    users = usersSummary;
  };
in {
  flake.fleetSummary = {
    hosts = lib.mapAttrs summarizeHost config.hosts;
    placements = config.resolvedPlacements;
    users =
      lib.mapAttrs (accountName: u: {
        inherit (u) tier;
        dir = renderPath u.dir;
        hosts = builtins.attrNames (lib.filterAttrs (_: h: builtins.hasAttr accountName h.users) config.hosts);
      })
      config.users;
  };
}
