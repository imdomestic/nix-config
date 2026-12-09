# A Hysteria Realms rendezvous for gizmo's realm server, in case China blocks
# the public realm.hy2.io (docs/services/proxy.md#gizmo-hysteria2). It only
# trades addresses; no traffic goes through it.
{
  config,
  lib,
  pkgs,
  ...
}: let
  domain = "realm.imdomestic.com";
  port = 8089;
  package = pkgs.callPackage ../../pkgs/hysteria-realm-server {};
in {
  sops.secrets."hysteria/realm_token".sopsFile = ../../secrets/clients/hysteria-gizmo.yaml;
  sops.templates."hysteria-realm-server.env" = {
    content = ''
      HYSTERIA_REALM_TOKEN=${config.sops.placeholder."hysteria/realm_token"}
    '';
    restartUnits = ["hysteria-realm-server.service"];
  };

  systemd.services.hysteria-realm-server = {
    description = "Hysteria Realms rendezvous";
    wantedBy = ["multi-user.target"];
    after = ["network.target"];
    serviceConfig = {
      DynamicUser = true;
      EnvironmentFile = config.sops.templates."hysteria-realm-server.env".path;
      # nginx in front: without the header every realm counts against 127.0.0.1.
      ExecStart = "${lib.getExe package} --listen 127.0.0.1:${toString port} --trusted-proxy-header X-Real-IP";
      Restart = "always";
      RestartSec = "5s";
    };
  };

  security.acme.certs.${domain} = {
    dnsProvider = "cloudflare";
    environmentFile = config.sops.secrets."acme/cloudflare_env".path;
    group = "nginx";
  };

  # On 8443 with headscale and the subscriptions, split by SNI: China Telecom
  # drops 80/443 inbound. ddns-go keeps the name on this host (system.nix).
  services.nginx.virtualHosts.${domain} = {
    serverName = domain;
    useACMEHost = domain;
    forceSSL = true;
    http2 = true;
    listen = [
      {
        addr = "0.0.0.0";
        port = 8443;
        ssl = true;
      }
      {
        addr = "[::]";
        port = 8443;
        ssl = true;
      }
    ];
    locations."/v1/" = {
      proxyPass = "http://127.0.0.1:${toString port}";
      # A registered server holds an SSE stream open for the punch requests.
      extraConfig = ''
        proxy_http_version 1.1;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_buffering off;
        proxy_read_timeout 1h;
      '';
    };
    locations."/".return = "404";
  };
}
