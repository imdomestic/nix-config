# Option declarations for the facts a registry entry carries. Declared once,
# used twice: as part of the top-level `hosts.<name>` schema
# (flake/schema/hosts.nix) and as `config.my.host` inside every evaluation
# (./host-options.nix).
{lib}: {
  name = lib.mkOption {
    type = lib.types.str;
    description = "Host name (attribute name in the host registry).";
  };

  system = lib.mkOption {
    type = lib.types.str;
    example = "x86_64-linux";
    description = "Platform double of the host.";
  };

  kind = lib.mkOption {
    type = lib.types.enum ["nixos" "darwin" "home"];
    description = "Which system configuration this host gets; `home` means none, only homes.";
  };

  roles = lib.mkOption {
    type = lib.types.listOf (lib.types.enum (builtins.attrNames (import ./roles.nix)));
    default = [];
    description = "What this host is; the vocabulary and what each role does are in flake/_lib/roles.nix.";
  };

  inChina = lib.mkOption {
    type = lib.types.bool;
    default = false;
    description = "The machine is in mainland China: Nix (and Homebrew on macOS) go through the SJTU mirror first.";
  };

  operators = lib.mkOption {
    type = lib.types.bool;
    defaultText = lib.literalExpression ''lib.elem "server" roles'';
    description = "Create the `max` and `gaoji` fleet operator accounts (passwordless sudo). On by default only for servers; bots have no business on a desktop or a laptop.";
  };

  lanRoutes = lib.mkOption {
    type = lib.types.listOf lib.types.str;
    default = [];
    example = ["192.168.22.0/24"];
    description = ''
      这台机器背后的局域网网段,会由 `system/modules/tailscale` 向 tailnet
      广播,让别处的设备直接用局域网 IP 访问那边**没装 tailscale**的主机。

      放在 registry 而不是各自的 system.nix,是因为它有**两个**消费方:
      广播那一端在 tailscale 模块,批准和放行那一端在 h610 的 headscale
      policy。policy 直接遍历整份 registry 生成 ACL 和 autoApprovers,
      所以加一台路由只要在这里写一行,不用记得再去改 h610。

      **网段在整个 tailnet 里必须唯一。** tailscale 按目的地前缀路由,两台
      广播同一段时只会命中一台,静默,不报错 —— 所以 flake/schema/hosts.nix
      在求值时检查重复。rpi4 和 r5s 原来都是 192.168.20.0/24,这个撞车让人
      把"tank 的网关是谁"整个判断错 —— 见 docs/incidents.md#r5s-dae-vless-panic。
    '';
  };

  tsName = lib.mkOption {
    type = lib.types.nullOr (lib.types.strMatching "[a-z0-9-]+([.][a-z0-9-]+)+");
    default = null;
    example = "h610.inner.imdomestic.com";
    description = ''
      Fully qualified MagicDNS name. A non-null name opts this host into
      Tailscale, deployment and telemetry. Connections use this name; listeners
      resolve it at startup. No allocated Tailscale IP belongs in the registry.
      See docs/services/tailscale-names.md for DNS readiness and IP-only applications.
    '';
  };

  gpuMonitoring = {
    enable = lib.mkEnableOption "NVIDIA GPU telemetry, dashboards and alerts";
    uuids = lib.mkOption {
      type = lib.types.listOf (lib.types.strMatching "GPU-[0-9a-fA-F-]+");
      default = [];
      example = ["GPU-d8ec4dea-3771-68e6-9f8b-11811e47ac9d"];
      description = "GPU UUID allowlist; empty discovers all GPUs. Explicit UUIDs also detect a missing card.";
    };
  };

  clusterControl = {
    enable = lib.mkEnableOption "Gaoji cluster control inventory for this host";
    manageableUnits = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = "Exact services permitted for typed start/stop/restart/reload jobs.";
    };
    readableUnits = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [];
      description = "Additional exact units to observe, including when they are not loaded.";
    };
  };

  homeOverlays = lib.mkOption {
    type = lib.types.listOf lib.types.raw;
    default = [];
    description = "Extra nixpkgs overlays for the home-manager package sets.";
  };
}
