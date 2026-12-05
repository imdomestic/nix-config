{
  config,
  lib,
  pkgs,
  ...
}: let
  domain = "gizmo.imdomestic.com";
  unit = "hysteria-server.service";
  order = "acme-order-renew-${domain}.service";
  certDir = "/var/lib/acme/${domain}";
in {
  users.groups.hysteria = {};
  security.acme.certs.${domain} = {
    dnsProvider = "cloudflare";
    dnsResolver = "1.1.1.1:53";
    environmentFile = config.sops.templates."hysteria-acme.env".path;
    group = "hysteria";
    reloadServices = [unit];
  };

  sops.secrets."hysteria/auth".sopsFile = ../../secrets/clients/hysteria-gizmo.yaml;
  sops.templates = {
    "hysteria-acme.env" = {
      content = ''
        CF_DNS_API_TOKEN=${config.sops.placeholder."ddns/cloudflare_token"}
      '';
      restartUnits = [order];
    };
    "hysteria-server.json" = {
      restartUnits = [unit];
      content = builtins.toJSON {
        listen = "[::]:443";
        tls = {
          cert = "${certDir}/fullchain.pem";
          key = "${certDir}/key.pem";
        };
        auth = {
          type = "password";
          password = config.sops.placeholder."hysteria/auth";
        };
        # This is an internet exit, not an entry to the LAN or Tailnet.
        acl.inline = map (cidr: "reject(${cidr})") [
          "0.0.0.0/8"
          "10.0.0.0/8"
          "100.64.0.0/10"
          "127.0.0.0/8"
          "169.254.0.0/16"
          "172.16.0.0/12"
          "192.168.0.0/16"
          "::/128"
          "::1/128"
          "fc00::/7"
          "fe80::/10"
        ];
        # Per client: caps whatever Brutal rate a client declares, so the
        # clients together stay well under the home line's ~595 Mbps uplink.
        bandwidth.up = "250 mbps";
      };
    };
  };

  # br-lan is the public uplink, despite its name. Do not open TCP or IPv4.
  networking.firewall.extraInputRules = ''
    iifname "br-lan" meta nfproto ipv6 udp dport 443 accept
  '';

  systemd.services.hysteria-server = {
    description = "Hysteria2 server";
    wantedBy = ["multi-user.target"];
    wants = ["network-online.target" order];
    after = ["network-online.target" order];
    startLimitIntervalSec = 0;
    serviceConfig = {
      DynamicUser = true;
      SupplementaryGroups = ["hysteria"];
      AmbientCapabilities = ["CAP_NET_BIND_SERVICE"];
      CapabilityBoundingSet = ["CAP_NET_BIND_SERVICE"];
      NoNewPrivileges = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      LoadCredential = ["config.json:${config.sops.templates."hysteria-server.json".path}"];
      # ACME generates a temporary self-signed certificate before the first order.
      ExecStartPre = "${lib.getExe pkgs.openssl} verify -CAfile ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt -verify_hostname ${domain} -untrusted ${certDir}/chain.pem ${certDir}/cert.pem";
      ExecStart = "${lib.getExe pkgs.hysteria} --disable-update-check -c %d/config.json server";
      Restart = "on-failure";
      RestartSec = "15s";
    };
  };
}
