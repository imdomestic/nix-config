{
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.lidguard;
  awake = pkgs.writeShellApplication {
    name = "lidguard-awake";
    text = builtins.readFile ./awake.sh;
  };
in {
  options.services.lidguard = {
    enable = lib.mkEnableOption "macOS sleep inhibition on AC with a manual 30-minute battery override";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix {};
      defaultText = lib.literalExpression "pkgs.callPackage ./package.nix {}";
      description = "The lidguard package to run.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [awake];

    launchd.daemons.lidguard = {
      # `command` waits for the Nix volume; see docs/incidents.md#lidguard-startup.
      command = "${cfg.package}/bin/lidguard";
      serviceConfig = {
        UserName = "root";
        RunAtLoad = true;
        KeepAlive = true;
        StandardOutPath = "/var/log/lidguard.log";
        StandardErrorPath = "/var/log/lidguard.log";
      };
    };
  };
}
