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
      # Exit nodes. `everyone`, not just members: autogroup:member excludes
      # tagged devices, so with member only the servers themselves could not
      # pick an exit node (gizmo, r5s, r6s all advertise, but a tag:server
      # client saw none of them). tag:max too: Max's per-chat VMs are tagged
      # devices as well, and without this grant the control plane hid every
      # exit node from them. Exit traffic still leaves via the exit node's
      # own WAN, so this only lets the client pick one.
      {
        src = everyone ++ ["tag:max"];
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
