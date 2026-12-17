{
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.agy-proxy;
  # Accounts kept out of the pool for one client, each an instance of its own
  # on its own port, reached over Chat Completions only:
  # docs/agy-proxy.md#dedicated.
  dedicated = {"3208" = 8320;};
  dedicatedUnit = label: port: let
    dir = "/var/lib/agy-proxy-${label}";
  in {
    description = "agy-proxy for the ${label} account alone";
    wantedBy = ["multi-user.target"];
    after = ["network-online.target"];
    wants = ["network-online.target"];
    environment.SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
    # The pool's unit, sandbox and credentials included, minus its
    # single-account adoption.
    serviceConfig =
      removeAttrs config.systemd.services.agy-proxy.serviceConfig ["ExecStartPre"]
      // {
        StateDirectory = ["agy-proxy-${label}" "agy-proxy-${label}/accounts"];
        WorkingDirectory = dir;
        ExecStart = lib.escapeShellArgs [
          (lib.getExe cfg.package)
          "--listen"
          "127.0.0.1:${toString port}"
          "--client-key-file"
          "%d/client-key"
          "--credential-dir"
          "${dir}/accounts"
          "--upstream-header-timeout"
          "${toString cfg.upstreamHeaderTimeoutSeconds}s"
          "--oauth-client-file"
          "%d/oauth-client"
          "--refresh-credentials"
          "--openai-compat"
        ];
      };
  };
  chatProxy = ''
    client_max_body_size 64m;
    access_log off;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    # The client's address for the access log (docs/agy-proxy.md#access-log).
    proxy_set_header X-Real-IP $remote_addr;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    proxy_connect_timeout 10s;
    gzip off;
  '';
in {
  services.agy-proxy = {
    enable = true;
    openaiCompat = true;
    clientKeyFile = config.sops.secrets."agy-proxy/api_key".path;
    oauthClientFile = config.sops.secrets."agy-proxy/oauth_client".path;
  };
  sops.secrets."agy-proxy/api_key" = {
    sopsFile = ../../secrets/clients/agy-proxy.yaml;
    restartUnits = ["agy-proxy.service"] ++ map (label: "agy-proxy-${label}.service") (lib.attrNames dedicated);
  };
  sops.secrets."agy-proxy/oauth_client".restartUnits = ["agy-proxy.service"] ++ map (label: "agy-proxy-${label}.service") (lib.attrNames dedicated);

  systemd.services = lib.mapAttrs' (label: port: lib.nameValuePair "agy-proxy-${label}" (dedicatedUnit label port)) dedicated;

  # Native OAuth/control endpoints stay private; see docs/agy-proxy.md.
  services.nginx.virtualHosts.${(import ../../lib/tailnet.nix).httpsName config.networking.hostName}.locations =
    {
      "^~ /agy/v1beta/" = {
        proxyPass = "http://127.0.0.1:${toString cfg.port}/v1beta/";
        extraConfig = ''
          client_max_body_size 64m;
          access_log off;
          proxy_http_version 1.1;
          proxy_set_header Connection "";
          # The client's address for the access log (docs/agy-proxy.md#access-log).
          proxy_set_header X-Real-IP $remote_addr;
          proxy_set_header Authorization $http_authorization;
          proxy_set_header X-Goog-Api-Key $http_x_goog_api_key;
          proxy_set_header X-Agy-Session-Id $http_x_agy_session_id;
          proxy_set_header X-Agy-Request-Id $http_x_agy_request_id;
          proxy_buffering off;
          proxy_request_buffering off;
          proxy_read_timeout 3600s;
          proxy_send_timeout 3600s;
          proxy_connect_timeout 10s;
          gzip off;
        '';
      };
      "^~ /agy/v1/" = lib.mkIf cfg.openaiCompat {
        proxyPass = "http://127.0.0.1:${toString cfg.port}/v1/";
        extraConfig = chatProxy;
      };
    }
    // lib.mapAttrs' (label: port:
      lib.nameValuePair "= /agy-${label}/v1/chat/completions" {
        proxyPass = "http://127.0.0.1:${toString port}/v1/chat/completions";
        extraConfig = chatProxy;
      })
    dedicated;
}
