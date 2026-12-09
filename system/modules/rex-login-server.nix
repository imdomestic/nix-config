{
  config,
  inputs,
  lib,
  ...
}: let
  # Headscale names each person <account>@imdomestic.com.
  login = account: "tailscale:${account}@imdomestic.com";
  accounts = config.my.host.usernames;
in {
  imports = [inputs.rex.nixosModules.default];

  # On tailnet servers: one Rex server per account, each started as that
  # account; every caller reaches only their own. docs/home/rex.md#login-server.
  assertions = [
    {
      assertion = config.my.host.tsName != null;
      message = "system/modules/rex-login-server.nix requires `tsName` on ${config.my.host.name}.";
    }
  ];

  services.rex.loginServer = {
    enable = true;
    accounts = lib.genAttrs accounts (account: {principals = [(login account)];});
    defaults = lib.listToAttrs (map (account: lib.nameValuePair (login account) account) accounts);
    extraListen = ["tailnet://:7297"];
  };

  # tailscaled reports ready before it has a tailnet address, so a switch that
  # restarts it used to fail this unit once. Not tailscale-online.target: its
  # wait has no timeout.
  systemd.services.rex-login-server = {
    serviceConfig.ExecStartPre = "${lib.getExe' config.services.tailscale.package "tailscale"} wait --timeout 30s";
    # As for my.tailscale.bindServices: its restarts off the tailnet must not
    # hold multi-user.target (docs/incidents.md#tailnet-units-hold-boot).
    unitConfig = {
      DefaultDependencies = false;
      # Keeps PrivateTmp= connected, as in tailscale/bind.nix.
      RequiresMountsFor = ["/tmp" "/var/tmp"];
    };
    requires = ["sysinit.target"];
    after = ["sysinit.target" "basic.target"];
    conflicts = ["shutdown.target"];
    before = ["shutdown.target"];
  };

  networking.firewall.interfaces.tailscale0.allowedTCPPorts = [7297];
}
