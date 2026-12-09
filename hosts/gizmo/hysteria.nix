{
  config,
  lib,
  pkgs,
  ...
}: let
  inherit (import ../../lib/hysteria-gizmo.nix) domain hopPorts realms;
  realmUnit = name: "hysteria-realm-${name}";
  units = ["hysteria-server.service"] ++ map (n: "${realmUnit n}.service") (lib.attrNames realms);
  realmPorts = lib.mapAttrsToList (_: r: toString r.port) realms;
  order = "acme-order-renew-${domain}.service";
  certDir = "/var/lib/acme/${domain}";
  p = config.sops.placeholder;

  settings = {
    tls = {
      cert = "${certDir}/fullchain.pem";
      key = "${certDir}/key.pem";
    };
    auth = {
      type = "password";
      password = p."hysteria/auth";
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
    # Caps the Brutal rate a client declares (sent at up to 1.25x under
    # loss) against the home line's ~595 Mbps uplink; BBR clients are not capped.
    bandwidth.up = "400 mbps";
    # What a prober that is not a client sees over HTTP/3.
    masquerade = {
      type = "proxy";
      proxy = {
        url = "https://www.yahoo.co.jp/";
        rewriteHost = true;
      };
    };
  };

  # A realm listener replaces the normal one, so it is a server of its own.
  server = description: template: {
    inherit description;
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
      LoadCredential = ["config.json:${config.sops.templates.${template}.path}"];
      # ACME generates a temporary self-signed certificate before the first order.
      ExecStartPre = "${lib.getExe pkgs.openssl} verify -CAfile ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt -verify_hostname ${domain} -untrusted ${certDir}/chain.pem ${certDir}/cert.pem";
      ExecStart = "${lib.getExe pkgs.hysteria} --disable-update-check -c %d/config.json server";
      Restart = "on-failure";
      RestartSec = "15s";
    };
  };
in {
  users.groups.hysteria = {};
  security.acme.certs.${domain} = {
    dnsProvider = "cloudflare";
    dnsResolver = "1.1.1.1:53";
    environmentFile = config.sops.templates."hysteria-acme.env".path;
    group = "hysteria";
    reloadServices = units;
  };

  sops.secrets = {
    "hysteria/auth".sopsFile = ../../secrets/clients/hysteria-gizmo.yaml;
    "hysteria/realm".sopsFile = ../../secrets/clients/hysteria-gizmo.yaml;
    "hysteria/realm_token".sopsFile = ../../secrets/clients/hysteria-gizmo.yaml;
  };
  sops.templates =
    {
      "hysteria-acme.env" = {
        content = ''
          CF_DNS_API_TOKEN=${config.sops.placeholder."ddns/cloudflare_token"}
        '';
        restartUnits = [order];
      };
      "hysteria-server.json" = {
        restartUnits = ["hysteria-server.service"];
        content = builtins.toJSON (settings // {listen = "[::]:443";});
      };
    }
    # lport fixes the punched socket's port, for the firewall and the shaper.
    // lib.mapAttrs' (name: r:
      lib.nameValuePair "${realmUnit name}.json" {
        restartUnits = ["${realmUnit name}.service"];
        content = builtins.toJSON (settings
          // {
            listen = "realm://${r.token or p.${r.tokenSecret}}@${r.rendezvous}/${p."hysteria/realm"}?lport=${toString r.port}";
          });
      })
    realms;

  # br-lan is the public uplink, despite its name. Do not open TCP. IPv4
  # reaches gizmo only through the hole the realm server punches in the NAT.
  networking.firewall.extraInputRules = ''
    iifname "br-lan" meta nfproto ipv6 udp dport 443 accept
    iifname "br-lan" udp dport { ${lib.concatStringsSep ", " realmPorts} } accept
  '';
  # Port hopping. The input rule above sees the redirected port, 443.
  networking.nftables.tables.hysteria-hop = {
    family = "ip6";
    content = ''
      chain prerouting {
        type nat hook prerouting priority dstnat;
        iifname "br-lan" udp dport ${toString hopPorts.from}-${toString hopPorts.to} redirect to :443
      }
    '';
  };

  # All of what the server sends its clients, together: Brutal ignores loss,
  # so two clients at 300 Mbps would send up to 750 of the home line's ~595
  # Mbps uplink. Hopped replies leave with their 2xxxx source port restored.
  systemd.services =
    {
      hysteria-shaper = let
        dev = "br-lan";
        device = "sys-subsystem-net-devices-br\\x2dlan.device";
        tc = "${pkgs.iproute2}/bin/tc";
        realmFilters = lib.concatImapStringsSep "\n" (i: port: let
          prio = n: toString (n + 2 * i);
        in ''
          ${tc} filter add dev ${dev} parent 1: protocol ipv6 prio ${prio 1} flower ip_proto udp src_port ${port} classid 1:20
          ${tc} filter add dev ${dev} parent 1: protocol ip prio ${prio 2} flower ip_proto udp src_port ${port} classid 1:20'')
        realmPorts;
      in {
        description = "Cap Hysteria2's egress to its clients at 450 Mbps";
        wantedBy = [device "multi-user.target"];
        bindsTo = [device];
        after = [device];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStop = "-${tc} qdisc del dev ${dev} root";
        };
        script = ''
          ${tc} qdisc del dev ${dev} root 2>/dev/null || true
          ${tc} qdisc add dev ${dev} root handle 1: htb default 10
          ${tc} class add dev ${dev} parent 1: classid 1:10 htb rate 10gbit
          ${tc} class add dev ${dev} parent 1: classid 1:20 htb rate 450mbit ceil 450mbit
          ${tc} qdisc add dev ${dev} parent 1:10 fq_codel
          ${tc} qdisc add dev ${dev} parent 1:20 fq_codel
          ${tc} filter add dev ${dev} parent 1: protocol ipv6 prio 1 flower ip_proto udp src_port 443 classid 1:20
          ${tc} filter add dev ${dev} parent 1: protocol ipv6 prio 2 flower ip_proto udp src_port ${toString hopPorts.from}-${toString hopPorts.to} classid 1:20
          ${realmFilters}
        '';
      };

      hysteria-server = server "Hysteria2 server" "hysteria-server.json";
    }
    // lib.mapAttrs' (name: r:
      lib.nameValuePair (realmUnit name)
      (server "Hysteria2 server for IPv4 clients, via the ${r.rendezvous} rendezvous" "${realmUnit name}.json"))
    realms;
}
