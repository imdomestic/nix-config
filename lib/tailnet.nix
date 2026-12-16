# The official tailnet, and what the move from headscale needs while both exist
# (docs/decisions.md#official-tailscale).
{
  domain = "tail57be15.ts.net";
  loginServer = "https://controlplane.tailscale.com";
  legacyDomain = "inner.imdomestic.com";
  # Names with a certificate (Cloudflare DNS-01) stay on our own domain: MagicDNS
  # answers only its own suffix, so these are A records in Cloudflare's public
  # DNS, pointing at the fixed addresses below.
  httpsName = host: "${host}.inner.imdomestic.com";

  # Temporary: the servers' addresses on headscale, which each keeps on the
  # official tailnet (set by hand in the admin console). Every Tailscale node
  # maps both names of each to it in /etc/hosts, so a name resolves the same
  # on either tailnet while the fleet moves. Delete once every node is across.
  transitionAddresses = {
    encore = "100.64.0.43";
    gizmo = "100.64.0.16";
    h310 = "100.64.0.30";
    h610 = "100.64.0.3";
    r2s = "100.64.0.11";
    r5s = "100.64.0.6";
    r6s = "100.64.0.5";
    rpi4 = "100.64.0.7";
    seraph = "100.64.0.44";
    taipan = "100.64.0.33";
    tank = "100.64.0.4";
  };
}
