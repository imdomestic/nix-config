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

  # On every tailnet server: one Rex server per account, each started as that
  # account; every caller reaches only their own. docs/home/rex.md#login-server.
  config = lib.mkIf (config.my.host.tsName != null) {
    services.rex.loginServer = {
      enable = true;
      accounts = lib.genAttrs accounts (account: {principals = [(login account)];});
      defaults = lib.listToAttrs (map (account: lib.nameValuePair (login account) account) accounts);
      extraListen = ["tailnet://:7297"];
    };

    # tailscaled reports ready before it has a tailnet address, so a switch that
    # restarts it used to fail this unit once. Not tailscale-online.target: its
    # wait has no timeout. "-": a failed wait would keep the start job, and with
    # it multi-user.target, waiting through every restart on a host off the tailnet.
    systemd.services.rex-login-server.serviceConfig.ExecStartPre = "-${lib.getExe' config.services.tailscale.package "tailscale"} wait --timeout 30s";

    networking.firewall.interfaces.tailscale0.allowedTCPPorts = [7297];
  };
}
