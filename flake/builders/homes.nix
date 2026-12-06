# homeConfigurations."hosts/<host>/<account>", aliased "<account>@<host>": one
# standalone Home Manager closure per account on every host, assembled from the
# files in the account's directory (`users.<account>.dir`) by name, in order:
#
#   ../_lib/home-base.nix         always: the plumbing, and my.home.tier
#   profiles/shell.nix            shell tier and up (flake/_lib/tiers.nix)
#   profiles/interactive.nix      interactive tier and up
#   profiles/gui-<platform>.nix   hosts with the gui role, shell tier and up
#   default.nix                   always; the only file that must exist
#   profiles/dev.nix              dev tier
#   <host>.nix                    on that host
#
# A missing file is skipped. Nothing is registered: the file is the entry.
{
  config,
  inputs,
  lib,
  ...
}: let
  fleetPlan = import ../_lib/fleet-plan.nix {inherit lib;};
  hostModules = import ../_lib/host-modules.nix {inherit config lib;};
  nixpkgsConfig = import ../_lib/nixpkgs-config.nix;

  # One nixpkgs / nixpkgs-unstable eval shared by every account on a host.
  mkPkgs = host: let
    args = {
      inherit (host) system;
      overlays = lib.unique (host.homeOverlays ++ [inputs.nur.overlays.default]);
      config = nixpkgsConfig;
    };
  in {
    pkgs = import inputs.nixpkgs args;
    pkgsUnstable = import inputs.nixpkgs-unstable args;
  };

  mkHome = hostName: host: pkgs: accountName: account: let
    entry = config.users.${accountName} or (throw "hosts.${hostName}.users.${accountName}: no `users.${accountName}` entry (home/*/user.nix)");
    tier = fleetPlan.effectiveTier {inherit entry account host;};
    entries = fleetPlan.homeEntries {inherit hostName host accountName entry tier;};
    resolvedModules = map (e: e.module) entries;
  in
    inputs.home-manager.lib.homeManagerConfiguration {
      inherit (pkgs) pkgs;
      modules =
        hostModules hostName
        # Single injection point for the account name; everything else reads
        # `config.home.username` / `config.home.homeDirectory`.
        ++ [{home.username = accountName;}]
        ++ [
          (builtins.head resolvedModules)
          {my.home.tier = tier;}
        ]
        ++ builtins.tail resolvedModules;
      # `inputs` and `system` stay specialArgs because they are used in
      # `imports`; host/account metadata lives in `config.my.host` / `config.home`.
      extraSpecialArgs = {
        inherit inputs;
        inherit (host) system;
        "pkgs-unstable" = pkgs.pkgsUnstable;
      };
    };
in {
  flake.homeConfigurations = lib.concatMapAttrs (hostName: host: let
    pkgs = mkPkgs host;
  in
    lib.concatMapAttrs (accountName: account: let
      cfg = mkHome hostName host pkgs accountName account;
    in {
      # Canonical name — what `just hm` and the deploy nodes resolve.
      "hosts/${hostName}/${accountName}" = cfg;
      # What the home-manager CLI looks up by itself when given a bare flake
      # reference (it tries `$USER@$(hostname)`, then `$USER`), so on the
      # machine itself no attribute path has to be spelled out.
      "${accountName}@${hostName}" = cfg;
    })
    host.users)
  (lib.filterAttrs (_: h: h.builtHere) config.hosts);
}
