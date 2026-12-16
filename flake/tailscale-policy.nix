# The official tailnet's policy, from the registry. `just tailscale-policy`
# renders it into tailscale-policy.json, CI checks the two agree, and
# .github/workflows/tailscale-policy.yml applies the file on main.
# docs/decisions.md#official-tailscale.
{
  config,
  lib,
  ...
}: let
  # Every LAN a host advertises: approved for the servers that advertise them,
  # and reachable like the tailnet itself.
  lanRoutes = lib.unique (lib.concatMap (h: h.lanRoutes) (lib.attrValues config.hosts));
  admins = ["autogroup:admin"];
  everyone = ["autogroup:member" "tag:server"];
in {
  flake.tailscalePolicy = builtins.toJSON {
    tagOwners = {
      "tag:server" = admins;
      "tag:max" = admins;
      "tag:gaoji" = admins;
    };

    grants = [
      # People's devices and the servers reach each other, and the LANs behind them.
      {
        src = everyone;
        dst = everyone ++ lanRoutes;
        ip = ["*"];
      }
      # Exit nodes.
      {
        src = ["autogroup:member"];
        dst = ["autogroup:internet"];
        ip = ["*"];
      }
      # The bots operate the servers and nothing else.
      {
        src = ["tag:max" "tag:gaoji"];
        dst = ["tag:server"];
        ip = ["*"];
      }
    ];

    autoApprovers = {
      routes = lib.genAttrs lanRoutes (_: ["tag:server"]);
      exitNode = ["tag:server"];
    };
  };
}
