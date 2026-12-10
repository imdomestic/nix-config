# gizmo's Hysteria2 for IPv4-only clients the realms can't reach: a symmetric
# NAT on their side, as on Chinese campus networks. Two legs, each a Hysteria2
# connection of its own, so the client's lossy leg recovers over its own short
# RTT (docs/services/proxy.md#gizmo-hysteria2).
{
  config,
  lib,
  pkgs,
  ...
}: let
  gizmo = import ../../lib/hysteria-gizmo.nix;
  inherit (gizmo) relay;
  socks = "127.0.0.1:10818";
  certDir = "/var/lib/acme/${relay.host}";
  p = config.sops.placeholder;

  hardening = {
    DynamicUser = true;
    NoNewPrivileges = true;
    ProtectSystem = "strict";
    ProtectHome = true;
  };

  # To gizmo's 443 without hopping: each hop is a flow dae has not seen.
  clientStart = pkgs.writeShellScript "hysteria-relay-out-start" ''
    set -eu
    # Resolve on each start, gizmo's prefix can move; global-unicast AAAA only.
    addr=$(${pkgs.getent}/bin/getent ahostsv6 ${gizmo.domain} | ${lib.getExe pkgs.gawk} '$1 ~ /^[23][[:xdigit:]]*:/ && $2 == "DGRAM" { print $1; exit }')
    if [ -z "$addr" ]; then
      echo 'No public IPv6 address for ${gizmo.domain}' >&2
      exit 1
    fi
    umask 077
    ${lib.getExe pkgs.jq} --arg server "[$addr]:443" '.server = $server' "$CREDENTIALS_DIRECTORY/config.json" > "$RUNTIME_DIRECTORY/config.json"
    exec ${lib.getExe pkgs.hysteria} --disable-update-check -c "$RUNTIME_DIRECTORY/config.json" client
  '';
in {
  sops.secrets."hysteria/auth".sopsFile = ../../secrets/clients/hysteria-gizmo.yaml;

  sops.templates."hysteria-relay-out.json" = {
    restartUnits = ["hysteria-relay-out.service"];
    content = builtins.toJSON {
      auth = p."hysteria/auth";
      tls.sni = gizmo.domain;
      quic.sockopts.bindInterface = "ppp0";
      # Brutal on the long leg too, for the evening peak; h610's downlink has room.
      bandwidth.down = "${toString relay.outDownMbps} mbps";
      socks5.listen = socks;
    };
  };

  sops.templates."hysteria-relay-in.json" = {
    restartUnits = ["hysteria-relay-in.service"];
    content = builtins.toJSON {
      listen = "0.0.0.0:${toString relay.port}";
      tls = {
        cert = "/run/credentials/hysteria-relay-in.service/cert.pem";
        key = "/run/credentials/hysteria-relay-in.service/key.pem";
      };
      auth = {
        type = "password";
        password = p."hysteria/auth";
      };
      # Caps the Brutal rate a client declares: h610's uplink is ~45 Mbps, and
      # headscale and DERP share it.
      bandwidth.up = "${toString relay.upCapMbps} mbps";
      # Everything leaves through gizmo, whose ACL keeps clients off its LAN.
      outbounds = [
        {
          name = "gizmo";
          type = "socks5";
          socks5.addr = socks;
        }
      ];
      masquerade = {
        type = "string";
        string = {
          content = "404 page not found";
          statusCode = 404;
        };
      };
    };
  };

  systemd.services.hysteria-relay-out = {
    description = "Hysteria2 client to gizmo, the relay's outbound";
    wantedBy = ["multi-user.target"];
    wants = ["network-online.target"];
    after = ["network-online.target" "pppd-telecom.service" "systemd-resolved.service"];
    startLimitIntervalSec = 0;
    serviceConfig =
      hardening
      // {
        RuntimeDirectory = "hysteria-relay-out";
        RuntimeDirectoryMode = "0700";
        LoadCredential = ["config.json:${config.sops.templates."hysteria-relay-out.json".path}"];
        ExecStart = clientStart;
        Restart = "always";
        RestartSec = "10s";
      };
  };

  systemd.services.hysteria-relay-in = {
    description = "Hysteria2 server for IPv4-only clients, relayed to gizmo";
    wantedBy = ["multi-user.target"];
    wants = ["network-online.target" "hysteria-relay-out.service"];
    after = ["network-online.target" "hysteria-relay-out.service"];
    startLimitIntervalSec = 0;
    serviceConfig =
      hardening
      // {
        LoadCredential = [
          "config.json:${config.sops.templates."hysteria-relay-in.json".path}"
          "cert.pem:${certDir}/fullchain.pem"
          "key.pem:${certDir}/key.pem"
        ];
        ExecStart = "${lib.getExe pkgs.hysteria} --disable-update-check -c %d/config.json server";
        # GSO batches through the hop redirect's NAT held it to 1 Mbps.
        Environment = ["QUIC_GO_DISABLE_GSO=true"];
        Restart = "always";
        RestartSec = "10s";
      };
  };

  # The credentials are copies, so a renewed certificate needs a restart.
  security.acme.certs.${relay.host}.reloadServices = ["hysteria-relay-in.service"];

  # Both legs' QUIC, by process: dae can sniff only a connection's first packets.
  my.dae.directProcesses = ["hysteria"];

  networking.firewall.interfaces.ppp0.allowedUDPPorts = [relay.port];
  # Port hopping on the client's leg. The input rule sees the redirected port.
  networking.nftables.tables.hysteria-relay-hop = {
    family = "ip";
    content = ''
      chain prerouting {
        type nat hook prerouting priority dstnat;
        iifname "ppp0" udp dport ${toString relay.hopPorts.from}-${toString relay.hopPorts.to} redirect to :${toString relay.port}
      }
    '';
  };
}
