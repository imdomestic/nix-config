# What a host's system evaluation is made of: its module list and specialArgs.
# flake/builders/systems.nix builds every configuration from this; the fleet
# tests (flake/outputs/fleet-tests.nix) boot the same list in a VM, minus the
# files that describe real hardware.
{
  config,
  inputs,
  lib,
}: let
  hostModules = import ./host-modules.nix {inherit config lib;};
  fleetPlan = import ./fleet-plan.nix {inherit lib;};
in
  {
    hostName,
    # false: leave out hardware-configuration.nix and hardwareModules, for a VM.
    withHardware ? true,
  }: let
    host = config.hosts.${hostName};
    entries = fleetPlan.systemEntries {inherit host withHardware;};
  in {
    modules =
      hostModules hostName
      ++ lib.unique (map (e: e.module) entries);
    # `system` and `inputs` stay specialArgs because base profiles use them
    # in `imports`, which cannot depend on config. Everything else lives in
    # `config.my.host`.
    specialArgs = {
      inherit inputs;
      inherit (host) system;
      "pkgs-unstable" = import inputs.nixpkgs-unstable {
        inherit (host) system;
        overlays = [inputs.nur.overlays.default];
        config = import ./nixpkgs-config.nix;
      };
    };
  }
