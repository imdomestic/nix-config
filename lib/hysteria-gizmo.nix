# What gizmo's Hysteria2 server and its clients have to agree on.
{
  domain = "gizmo.imdomestic.com";
  # Port hopping: gizmo redirects these to 443. Below the ephemeral range
  # (32768-) and clear of Tailscale's 41641 and the peer relay's 40000.
  hopPorts = {
    from = 20000;
    to = 29999;
  };
}
