# tank reaches taipan only through DERP (1–10 s a request); both reach gizmo
# directly, so Max's model requests to taipan go through here:
# docs/incidents.md#gizmo-peer-relay.
{config, ...}: let
  port = 8100;
  # The Qwen llama-swap gateway: services.qwen38Ninfer.gatewayPort on taipan.
  taipan = "${config.my.fleet.hosts.taipan.tsName}:8000";
in {
  my.tailscale.bindServices = ["nginx"];
  networking.firewall.interfaces.tailscale0.allowedTCPPorts = [port];

  services.nginx = {
    # Saves the 220 ms handshake to taipan on every request.
    upstreams.taipan-qwen = {
      servers.${taipan} = {};
      extraConfig = "keepalive 8;";
    };
    virtualHosts.taipan-qwen = {
      listen = [
        {
          addr = config.my.host.tsName;
          inherit port;
        }
      ];
      locations."/" = {
        proxyPass = "http://taipan-qwen";
        extraConfig = ''
          proxy_http_version 1.1;
          proxy_set_header Connection "";
          proxy_buffering off;
          proxy_request_buffering off;
          proxy_read_timeout 3600s;
          proxy_send_timeout 3600s;
          proxy_connect_timeout 10s;
          # Images arrive inline; NInfer's own limit is 384 MiB.
          client_max_body_size 384m;
          gzip off;
        '';
      };
    };
  };
}
