# The official tailnet, and what the move from headscale needs while both exist
# (docs/decisions.md#official-tailscale).
{
  domain = "tail57be15.ts.net";
  loginServer = "https://controlplane.tailscale.com";
  legacyDomain = "inner.imdomestic.com";

  # Temporary: the servers' addresses on headscale, which each keeps on the
  # official tailnet (set by hand in the admin console). Every Tailscale node
  # maps both names of each to it in /etc/hosts, so a name resolves the same
  # on either tailnet while the fleet moves. Delete once every node is across.
  transitionAddresses = {
    # encore and seraph joined before the console gave them their headscale
    # addresses back: these are the ones the official tailnet assigned. Back to
    # 100.64.0.43 / 100.64.0.44 once it does (docs/decisions.md#official-tailscale).
    encore = "100.86.95.108";
    gizmo = "100.64.0.16";
    h310 = "100.64.0.30";
    h610 = "100.64.0.3";
    r2s = "100.64.0.11";
    r5s = "100.64.0.6";
    r6s = "100.64.0.5";
    rpi4 = "100.64.0.7";
    seraph = "100.90.120.42";
    taipan = "100.64.0.33";
    tank = "100.64.0.4";
  };
}
