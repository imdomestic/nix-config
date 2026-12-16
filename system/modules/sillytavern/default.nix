{
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.services.sillytavern;
  cliArguments = lib.filterAttrs (_: value: value != null) {
    inherit (cfg) port listenAddressIPv4 listenAddressIPv6;
    listen =
      if cfg.listen == null
      then null
      else lib.boolToString cfg.listen;
    whitelist =
      if cfg.whitelist == null
      then null
      else lib.boolToString cfg.whitelist;
  };
  placements = config.my.fleet.placements;
  placement = placements.sillytavern;
  domain = config.my.host.tsName;
  loginUser = lib.head config.my.host.usernames;
  bonsai = import ../../../lib/bonsai-models.nix;
  cliproxy = import ../../../lib/cliproxy-models.nix {placement = placements.cliproxy;};
  endpoint = service: "http://${service.tsName}:${toString service.port}/v1";
  credentialsDirectory = "/run/credentials/sillytavern-bootstrap.service";
  modelProxyPort = 8002;
  modelProxy = "http://127.0.0.1:${toString modelProxyPort}";
  cloud = {
    url = "${modelProxy}/cliproxy/v1";
    context = 131072;
    maxTokens = 4096;
  };
  agy = {
    url = "${modelProxy}/agy/v1";
    context = 131072;
    maxTokens = 4096;
  };
  localBonsai = {
    url = "${modelProxy}/bonsai/v1";
    inherit (bonsai) context;
    maxTokens = 4096;
  };
  localQwen = {
    url = endpoint placements.qwen-ninfer;
    context = 262144;
    maxTokens = 4096;
  };
  localOllama = {
    url = endpoint placements.ollama;
    context = 4096;
    maxTokens = 1024;
  };
  manifest = pkgs.writeText "sillytavern-bootstrap.json" (builtins.toJSON {
    endpoint = "http://127.0.0.1:${toString cfg.port}";
    username = loginUser;
    passwordFile = "${credentialsDirectory}/password";
    credentials = {};
    defaultProfile = "fleet-bonsai-hikari";
    profiles = [
      (localBonsai
        // {
          id = "fleet-bonsai-hikari";
          name = "Bonsai Hikari · seraph 本机";
          model = "bonsai-hikari";
          reasoningEffort = bonsai.models.bonsai-hikari.reasoningEffort;
        })
      (localBonsai
        // {
          id = "fleet-bonsai-main";
          name = "Bonsai 2 · seraph 本机";
          model = "bonsai-main";
          reasoningEffort = bonsai.models.bonsai-main.reasoningEffort;
        })
      (localBonsai
        // {
          id = "fleet-seraph-blitz-fp4";
          name = "Blitz FP4 · seraph 本机";
          model = "blitz-fp4";
          context = 65536;
        })
      (localBonsai
        // {
          id = "fleet-seraph-prose-f451";
          name = "Prose F451 · seraph 本机";
          model = "prose-f451";
          context = 49152;
        })
      (localBonsai
        // {
          id = "fleet-seraph-sage-12b";
          name = "Sage 12B · seraph 本机";
          model = "sage-12b";
          context = 49152;
        })
      (localQwen
        // {
          # The Qwen3.8 profile's ID, so bootstrap moves an unedited profile to Qwen4.
          id = "fleet-qwen-swift";
          name = "Qwen4 35B-A3B · taipan";
          model = "qwen4-35b-a3b";
        })
      (localQwen
        // {
          id = "fleet-qwen4-uncensored";
          name = "Qwen4 35B-A3B Uncensored · taipan";
          model = "qwen4-35b-a3b-uncensored";
        })
      (agy
        // {
          id = "fleet-agy";
          name = "agy · Gemini 3.8 Flash";
          model = "gemini-3.8-flash-tiered";
        })
      (cloud
        // {
          id = "fleet-cliproxy";
          name = "CLIProxy · 全部模型";
          model = "gpt-6.1-sol";
        })
      (cloud
        // {
          id = "fleet-gpt";
          name = "CLIProxy · GPT 6.1 Sol";
          model = "gpt-6.1-sol";
          context = 262144;
          maxTokens = 8192;
          reasoningEffort = "low";
        })
      (cloud
        // {
          id = "fleet-claude";
          name = "CLIProxy · Claude Opus 4.6 Thinking";
          model = "claude-opus-4-6-thinking";
        })
      {
        id = "fleet-small-qwen";
        name = "Qwen3.5 4B · h610";
        url = endpoint placements.small-qwen;
        model = "qwen3.5-4b-q4_k_m";
        context = 32768;
        maxTokens = 2048;
      }
      (localOllama
        // {
          id = "fleet-ollama-qwen";
          name = "Ollama · Qwen3 8B · tank";
          model = "qwen3:8b";
        })
      (localOllama
        // {
          id = "fleet-ollama-gemma";
          name = "Ollama · Gemma 4 E4B · tank";
          model = "gemma4:e4b-it-q4_K_M";
        })
    ];
  });
in {
  imports = [./charites.nix];

  assertions = [
    {
      assertion = config.services.tailscale.enable && domain != null && placement.host == config.my.host.name;
      message = "SillyTavern must run on its registered Tailnet host.";
    }
    {
      assertion = cfg.package.version == "1.18.0";
      message = "Validate SillyTavern's bootstrap REST schemas before upgrading from 1.18.0.";
    }
  ];

  sops.secrets = {
    "sillytavern/password" = {};
    "cliproxy/api_key" = {
      sopsFile = ../../../secrets/clients/cliproxy.yaml;
      restartUnits = ["nginx.service"];
    };
    "agy-proxy/api_key" = {
      sopsFile = ../../../secrets/clients/agy-proxy.yaml;
      restartUnits = ["nginx.service"];
    };
    "bonsai/api_key".restartUnits = ["nginx.service"];
  };
  sops.templates."sillytavern-agy-header" = {
    owner = config.services.nginx.user;
    restartUnits = ["nginx.service"];
    content = ''
      proxy_set_header Authorization "Bearer ${config.sops.placeholder."agy-proxy/api_key"}";
    '';
  };
  # Bind real credentials to upstreams, not mutable browser profiles; see docs/services/sillytavern.md.
  sops.templates."sillytavern-cliproxy-header" = {
    owner = config.services.nginx.user;
    restartUnits = ["nginx.service"];
    content = ''
      proxy_set_header Authorization "Bearer ${config.sops.placeholder."cliproxy/api_key"}";
    '';
  };
  sops.templates."sillytavern-bonsai-header" = {
    owner = config.services.nginx.user;
    restartUnits = ["nginx.service"];
    content = ''
      proxy_set_header Authorization "Bearer ${config.sops.placeholder."bonsai/api_key"}";
    '';
  };
  # The native module has no settings option; only its missing settings go here.
  sops.templates."sillytavern-config" = {
    owner = cfg.user;
    restartUnits = ["sillytavern.service"];
    content = builtins.toJSON {
      basicAuthMode = true;
      basicAuthUser = {
        username = loginUser;
        password = config.sops.placeholder."sillytavern/password";
      };
      browserLaunch.enabled = false;
      enableForwardedWhitelist = false;
      whitelistDockerHosts = false;
      hostWhitelist = {
        enabled = true;
        hosts = [domain config.my.host.name];
      };
      privateAddressWhitelist = {
        enabled = true;
        allowedRanges = ["127.0.0.0/8" "::1/128" "100.64.0.0/10" "fd7a:115c:a1e0::/48"];
      };
      logging.minLogLevel = 1;
      openai.excludedModelPrefixes = ["rewind/" "rewind2/" "rewind3/" "rewind4/"];
    };
  };

  services.sillytavern = {
    enable = true;
    # Keep conditional-use providers out of discovery and hand-entered generation.
    # Pinned to 1.18.0 (26.05's) until the bootstrap REST schemas are checked
    # against a newer one; see the assertion above.
    package = pkgs.sillytavern.overrideAttrs (final: old: {
      version = "1.18.0";
      src = pkgs.fetchFromGitHub {
        owner = "SillyTavern";
        repo = "SillyTavern";
        tag = final.version;
        hash = "sha256-1FDqbV+t9JF93aTgy7Hnwe4lCJZHooHw0J3zOsCZWDA=";
      };
      npmDeps = pkgs.fetchNpmDeps {
        name = "sillytavern-${final.version}-npm-deps";
        inherit (final) src;
        hash = "sha256-jDySPn354gh1gFI8I2apGmXDxOz4d4STfJX+iFVFhdg=";
      };
      patches = (old.patches or []) ++ [./exclude-conditional-models.patch];
    });
    port = 8001;
    listen = true;
    listenAddressIPv4 = "127.0.0.1";
    listenAddressIPv6 = "::1";
    whitelist = true;
    configFile = "/var/lib/SillyTavern/server-config.yaml";
  };
  systemd.services.sillytavern = {
    # SillyTavern adds missing defaults at startup, so its fragment must be writable.
    preStart = ''
      ${pkgs.coreutils}/bin/install -m 0600 ${config.sops.templates."sillytavern-config".path} ${cfg.configFile}
    '';
    serviceConfig = {
      # Native "--listen=1" disables auth in yargs; docs/incidents.md#sillytavern-native-flags.
      ExecStart = lib.mkForce (lib.escapeShellArgs ([(lib.getExe cfg.package)] ++ lib.cli.toCommandLineGNU {} cliArguments));
      StateDirectoryMode = "0700";
      UMask = "0077";
    };
  };
  systemd.services.sillytavern-bootstrap = {
    description = "Provision SillyTavern fleet model connections without exposing API keys";
    wantedBy = ["multi-user.target"];
    requires = ["sillytavern.service"];
    after = ["sillytavern.service"];
    partOf = ["sillytavern.service"];
    script = ''
      exec ${pkgs.python3}/bin/python3 ${./bootstrap.py} ${manifest}
    '';
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      TimeoutStartSec = 180;
      User = cfg.user;
      Group = cfg.group;
      LoadCredential = ["password:${config.sops.secrets."sillytavern/password".path}"];
      UMask = "0077";
      NoNewPrivileges = true;
      CapabilityBoundingSet = "";
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
      PrivateDevices = true;
      RestrictAddressFamilies = ["AF_UNIX" "AF_INET" "AF_INET6"];
      IPAddressDeny = "any";
      IPAddressAllow = "localhost";
    };
  };

  services.nginx = {
    enable = true;
    recommendedProxySettings = true;
    clientMaxBodySize = "100m";
    virtualHosts = {
      ${domain} = {
        serverAliases = [config.my.host.name];
        listen = [
          {
            addr = domain;
            inherit (placement) port;
          }
        ];
        locations."/" = {
          proxyPass = "http://127.0.0.1:${toString cfg.port}";
          proxyWebsockets = true;
          extraConfig = ''
            proxy_buffering off;
            proxy_request_buffering off;
            proxy_read_timeout 3600s;
            proxy_send_timeout 3600s;
            gzip off;
          '';
        };
      };
      sillytavern-models = {
        listen = [
          {
            addr = "127.0.0.1";
            port = modelProxyPort;
          }
        ];
        locations = {
          "/".return = "404";
          "^~ /cliproxy/v1/" = {
            proxyPass = "${cliproxy.baseUrl}/";
            extraConfig = ''
              include ${config.sops.templates."sillytavern-cliproxy-header".path};
              proxy_buffering off;
              proxy_request_buffering off;
              proxy_read_timeout 3600s;
              proxy_send_timeout 3600s;
              gzip off;
            '';
          };
          # Gemini, on agy-proxy's Chat entry (docs/agy-proxy.md).
          "^~ /agy/v1/" = {
            proxyPass = "https://${placements.agy-proxy.httpsName}/agy/v1/";
            extraConfig = ''
              include ${config.sops.templates."sillytavern-agy-header".path};
              proxy_ssl_server_name on;
              proxy_buffering off;
              proxy_request_buffering off;
              proxy_read_timeout 3600s;
              proxy_send_timeout 3600s;
              gzip off;
            '';
          };
          "^~ /bonsai/v1/" = {
            proxyPass = "http://${placements.bonsai-ninfer.tsName}:${toString bonsai.port}/v1/";
            extraConfig = ''
              include ${config.sops.templates."sillytavern-bonsai-header".path};
              proxy_buffering off;
              proxy_request_buffering off;
              proxy_read_timeout 3600s;
              proxy_send_timeout 3600s;
              gzip off;
            '';
          };
        };
      };
    };
  };
  my.tailscale = {
    bindServices = ["nginx"];
    guardedTCPServices.nginx = [placement.port];
  };
  networking.firewall.interfaces.tailscale0.allowedTCPPorts = [placement.port];
}
