# The two modules every evaluation of a host starts with: the `my.host` /
# `my.fleet` schema, and this host's values for it out of the registry.
{
  config,
  lib,
}: let
  facts = h: {
    inherit (h) name system kind roles tsName sshUser lanRoutes gpuMonitoring usernames;
  };
  fleet = {
    hosts = lib.mapAttrs (_: facts) config.hosts;
    inherit (config) inventory;
    placements = config.resolvedPlacements;
  };
in
  hostName: let
    h = config.hosts.${hostName};
  in [
    ./host-options.nix
    {
      my.host = {
        inherit (h) name system kind roles inChina operators tsName lanRoutes gpuMonitoring usernames;
        # The account table's ssh keys and tailnet logins travel with each account
        # (system/modules/users.nix turns the keys into authorized keys,
        # rex-login-server.nix admits the logins).
        users = lib.mapAttrs (a: acct: let
          keys = config.users.${a}.sshKeys or [];
          logins = config.users.${a}.tailscaleLogins or [];
        in
          acct
          // lib.optionalAttrs (keys != []) {sshKeys = keys;}
          // lib.optionalAttrs (logins != []) {tailscaleLogins = logins;})
        h.users;
      };
      my.fleet = fleet;
    }
  ]
