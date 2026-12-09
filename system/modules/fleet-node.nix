# Standard managed-node bundle: Tailscale (with Tailscale SSH), node telemetry,
# and Rex login server. Managed hosts with a `tsName` list this module
# explicitly in `hosts/<name>/host.nix` instead of relying on `tsName` to
# enable host services implicitly.
{
  config,
  lib,
  ...
}: {
  imports = [
    ./telemetry
    ./rex-login-server.nix
  ];

  assertions = [
    {
      assertion = config.my.host.tsName != null;
      message = "system/modules/fleet-node.nix requires `tsName` on ${config.my.host.name}.";
    }
  ];

  my.tailscale = {
    enable = lib.mkDefault true;
    ssh = lib.mkDefault true;
  };
  my.telemetry.enable = lib.mkDefault true;
}
