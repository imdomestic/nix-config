# gizmo's Hysteria2 for IPv4-only clients the realms can't reach: a symmetric
# NAT on their side, as on Chinese campus networks. nginx forwards their UDP
# to gizmo's IPv6 untouched (docs/services/proxy.md#gizmo-hysteria2).
_: let
  gizmo = import ../../lib/hysteria-gizmo.nix;
in {
  # nftables can't NAT IPv4 to IPv6, so a userspace relay. `resolve` follows
  # gizmo's address when its prefix changes. reuseport keeps each client on one
  # worker, so on one upstream socket: QUIC breaks if its source port moves.
  services.nginx.streamConfig = ''
    resolver 127.0.0.53 ipv4=off valid=300s;
    upstream gizmo-hysteria {
      zone gizmo-hysteria 64k;
      server ${gizmo.domain}:443 resolve;
    }
    server {
      listen 0.0.0.0:${toString gizmo.relay.port} udp reuseport;
      proxy_pass gizmo-hysteria;
      proxy_timeout 2m;
    }
  '';

  networking.firewall.interfaces.ppp0.allowedUDPPorts = [gizmo.relay.port];
}
