{
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.my.hysteriaClient;
  inherit (import ../../lib/hysteria-gizmo.nix) domain hopPorts;
  unit = "hysteria-client.service";
  port = 10808;
  start = pkgs.writeShellScript "hysteria-client-start" ''
    set -eu
    # Resolve on each start for DDNS; accept only a global-unicast AAAA, never A.
    addr=$(${pkgs.getent}/bin/getent ahostsv6 ${domain} | ${lib.getExe pkgs.gawk} '$1 ~ /^[23][[:xdigit:]]*:/ && $2 == "DGRAM" { print $1; exit }')
    if [ -z "$addr" ]; then
      echo 'No public IPv6 address for ${domain}' >&2
      exit 1
    fi
    umask 077
    ${lib.getExe pkgs.jq} --arg server "[$addr]:${toString hopPorts.from}-${toString hopPorts.to}" '.server = $server' "$CREDENTIALS_DIRECTORY/config.json" > "$RUNTIME_DIRECTORY/config.json"
    exec ${lib.getExe pkgs.hysteria} --disable-update-check -c "$RUNTIME_DIRECTORY/config.json" client
  '';
in {
  options.my.hysteriaClient.downMbps = lib.mkOption {
    type = lib.types.nullOr lib.types.ints.positive;
    default = null;
    description = ''
      Brutal rate gizmo sends this client at, whatever the loss; null leaves
      it to BBR. Uploads stay on BBR. Measurements: docs/services/proxy.md#arm-net-tuning.
    '';
  };

  config = {
    my.dae.preferredSocks = {
      inherit port;
      processName = "hysteria";
    };

    sops.secrets."hysteria/auth".sopsFile = ../../secrets/clients/hysteria-gizmo.yaml;
    sops.templates."hysteria-client.json" = {
      restartUnits = [unit];
      content = builtins.toJSON ({
          auth = config.sops.placeholder."hysteria/auth";
          tls.sni = domain;
          quic = {
            sockopts.bindInterface = "ppp0";
            # quic-go's 8 / 20 MiB flow-control windows held r6s near 230 Mbps once
            # the loaded RTT to gizmo grew; 3x those gained ~30%, more gained nothing.
            initStreamReceiveWindow = 26843545;
            maxStreamReceiveWindow = 26843545;
            initConnReceiveWindow = 67108864;
            maxConnReceiveWindow = 67108864;
          };
          socks5.listen = "127.0.0.1:${toString port}";
        }
        // lib.optionalAttrs (cfg.downMbps != null) {
          bandwidth.down = "${toString cfg.downMbps} mbps";
        });
    };

    systemd.services.hysteria-client = {
      description = "Hysteria2 client to gizmo over public IPv6";
      wantedBy = ["multi-user.target"];
      wants = ["network-online.target"];
      after = ["network-online.target" "pppd-telecom.service" "systemd-resolved.service"];
      startLimitIntervalSec = 0;
      serviceConfig = {
        DynamicUser = true;
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        RuntimeDirectory = "hysteria-client";
        RuntimeDirectoryMode = "0700";
        LoadCredential = ["config.json:${config.sops.templates."hysteria-client.json".path}"];
        ExecStart = start;
        Restart = "always";
        RestartSec = "10s";
      };
    };
  };
}
