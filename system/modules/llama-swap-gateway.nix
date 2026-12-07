# llama-swap and its tailnet OpenAI gateway. Models add themselves to
# services.llama-swap.settings.models; llama-swap's default grouping loads
# one at a time, since each needs the whole GPU.
{
  config,
  inputs,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.llamaSwapGateway;
  llamaSwapPort = 8001;
  sessionsDirectory = "/var/lib/llama-swap-proxy";

  llamaSwapConfig = (pkgs.formats.yaml {}).generate "llama-swap.yaml" config.services.llama-swap.settings;
  llamaSwapProxy = (pkgs.callPackage inputs.llama-swap-proxy {}).overrideAttrs (old: {
    patches = (old.patches or []) ++ [../../hosts/wsl/llama-swap-proxy-backend-timings.patch];
    vendorHash = "sha256-LS+PBnNbtSr3cibu8Nb6DEkko78EVO2l+1hxgsj5Iiw=";
  });

  gatewayRunner = pkgs.writeShellApplication {
    name = "run-llama-swap-tailnet-gateway";
    runtimeInputs = [pkgs.coreutils pkgs.tailscale];
    text = ''
      tailnet_address="$(${lib.getExe pkgs.tailscale} ip -4 | head -n 1)"
      if [[ -z "$tailnet_address" ]]; then
        echo "Tailscale has no IPv4 address yet" >&2
        exit 1
      fi

      exec ${lib.getExe llamaSwapProxy} \
        --listen "$tailnet_address:${toString cfg.port}" \
        --upstream http://127.0.0.1:${toString llamaSwapPort} \
        --config ${llamaSwapConfig} \
        --disable-return-progress-injection \
        --sessions-dir ${sessionsDirectory} \
        --default-user hank \
        --opencode-hostname "$tailnet_address:${toString cfg.port}"
    '';
  };
in {
  options.services.llamaSwapGateway = {
    enable = lib.mkEnableOption "llama-swap behind a tailnet OpenAI gateway";
    port = lib.mkOption {
      type = lib.types.port;
      default = 8000;
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = config.services.tailscale.enable;
        message = "services.llamaSwapGateway requires Tailscale because its gateway binds to the Tailnet address.";
      }
    ];

    hardware.nvidia-container-toolkit.enable = true;
    virtualisation = {
      podman.enable = true;
      oci-containers.backend = "podman";
    };

    systemd.services = {
      # The model runners start and stop their podman units.
      llama-swap.serviceConfig = {
        DynamicUser = lib.mkForce false;
        User = "root";
        Group = "root";
        PrivateUsers = lib.mkForce false;
        ProtectProc = lib.mkForce "default";
        ProcSubset = lib.mkForce "all";
      };
      llama-swap-proxy = {
        description = "Tailnet OpenAI gateway for llama-swap";
        wantedBy = ["multi-user.target"];
        wants = ["network-online.target" "tailscaled.service"];
        requires = ["llama-swap.service"];
        after = ["network-online.target" "tailscaled.service" "llama-swap.service"];
        serviceConfig = {
          Type = "simple";
          User = "llama-swap-proxy";
          Group = "llama-swap-proxy";
          ExecStart = lib.getExe gatewayRunner;
          Restart = "on-failure";
          RestartSec = 5;
          StateDirectory = baseNameOf sessionsDirectory;
          StateDirectoryMode = "0750";
          NoNewPrivileges = true;
          PrivateTmp = true;
          ProtectHome = true;
          ProtectSystem = "strict";
        };
      };
    };

    services.llama-swap = {
      enable = true;
      # 224 has no -validate, which 26.11's module runs on the config.
      validateConfigFile = false;
      package = (pkgs.callPackage ../../pkgs/llama-swap-224/package.nix {}).overrideAttrs (old: {
        patches =
          (old.patches or [])
          ++ [
            ../../scripts/patches/llama-swap-parameter-defaults.patch
            ../../scripts/patches/llama-swap-responses-system-messages.patch
          ];
      });
      listenAddress = "127.0.0.1";
      port = llamaSwapPort;
      settings = {
        healthCheckTimeout = 300;
        logLevel = "info";
      };
    };

    users = {
      groups.llama-swap-proxy = {};
      users.llama-swap-proxy = {
        isSystemUser = true;
        group = "llama-swap-proxy";
      };
    };

    networking.firewall.interfaces.tailscale0.allowedTCPPorts = [cfg.port];
  };
}
