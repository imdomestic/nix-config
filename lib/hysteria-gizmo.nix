# What gizmo's Hysteria2 server and its clients have to agree on.
{
  domain = "gizmo.imdomestic.com";
  # Port hopping: gizmo redirects these to 443. Below the ephemeral range
  # (32768-) and clear of Tailscale's 41641 and the peer relay's 40000.
  hopPorts = {
    from = 20000;
    to = 29999;
  };
  # Hysteria Realms: a second server that punches through linwhite's NAT for
  # IPv4-only clients (docs/services/proxy.md#gizmo-hysteria2). The realm name,
  # `hysteria/realm`, is a secret: whoever knows it can look up gizmo's address.
  realm = {
    rendezvous = "realm.hy2.io";
    token = "public";
    port = 30443;
    # For mihomo, which has no default. IPv4-only names: it waits for an IPv6
    # socket's STUN to time out (6.5 s) on an IPv4-only network unless no
    # server has an AAAA record. Several, so it can predict a symmetric NAT.
    stunServers = [
      "stun.sip.us:3478"
      "global.stun.twilio.com:3478"
      "stun.voip.blackberry.com:3478"
    ];
  };
}
