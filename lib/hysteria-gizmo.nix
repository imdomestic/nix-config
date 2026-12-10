# What gizmo's Hysteria2 server and its clients have to agree on.
{
  domain = "gizmo.imdomestic.com";
  # Port hopping: gizmo redirects these to 443. Below the ephemeral range
  # (32768-) and clear of Tailscale's 41641 and the peer relay's 40000.
  hopPorts = {
    from = 20000;
    to = 29999;
  };
  # Hysteria Realms: servers that punch through linwhite's NAT for IPv4-only
  # clients, one per rendezvous (docs/services/proxy.md#gizmo-hysteria2). The
  # realm name, `hysteria/realm`, is a secret: whoever knows it can look up
  # gizmo's address. `port` fixes each one's punched socket.
  realms = {
    # The Hysteria project's.
    public = {
      rendezvous = "realm.hy2.io";
      token = "public";
      port = 30443;
    };
    # Ours (hosts/h610/hysteria-realm.nix), for when China blocks the public one.
    h610 = {
      rendezvous = "realm.imdomestic.com:8443";
      tokenSecret = "hysteria/realm_token";
      port = 30444;
    };
  };
  # A relay on h610 (hosts/h610/hysteria-relay.nix), for IPv4-only clients
  # behind a NAT no realm punches. Two Hysteria2 legs: the client's to h610,
  # with its own certificate and port hopping, and h610's to gizmo over IPv6.
  relay = {
    host = "h610.imdomestic.com";
    port = 30445;
    # Below the ephemeral range (32768-), clear of every port h610 listens on.
    hopPorts = {
      from = 31000;
      to = 31999;
    };
    # h610's uplink measures ~45 Mbps.
    upCapMbps = 50;
    outDownMbps = 100;
  };
  # For mihomo, which has no default. IPv4-only names: it waits for an IPv6
  # socket's STUN to time out (6.5 s) on an IPv4-only network unless no
  # server has an AAAA record. Several, so it can predict a symmetric NAT.
  stunServers = [
    "stun.sip.us:3478"
    "global.stun.twilio.com:3478"
    "stun.voip.blackberry.com:3478"
  ];
}
