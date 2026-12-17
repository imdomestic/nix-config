{
  inputs,
  pkgs,
  config,
  lib,
  ...
}: let
  cliproxy = import ../../lib/cliproxy-models.nix {placement = config.my.fleet.placements.cliproxy;};
  codex62 = import ../../lib/codex-6.2.nix;
  modelCatalog = import ../../lib/cliproxy-catalog.nix {
    inherit pkgs;
    extraModels = lib.genAttrs ["codex-plus" "codex-pro" "codex-team"] (_: codex62.catalog);
  };
in {
  imports = [
    ../../system/modules/keyd
    ../../system/modules/net-tuning.nix
    ../../system/modules/vlmcsd
    ../../system/modules/cliproxy
    inputs.agy-proxy.nixosModules.agy-proxy
  ];

  # 上游请求本来就从这台出境;放在这里,国内的调用方只跨一次境,海外的不再绕进
  # 国内。见 docs/decisions.md#cliproxy-on-gizmo。只绑 tailscale 地址,理由见
  # 模块里 bindAddress 的说明。
  services.cliproxy = {
    enable = true;
    bindAddress = config.my.host.tsName;
    settings.models.catalog = toString modelCatalog;
    settings.openai-compatibility = [
      {
        name = "opencode-go";
        prefix = "opencode";
        base-url = cliproxy.opencode.baseUrl;
        api-key-entries = [{api-key = config.sops.placeholder."cliproxy/opencode_api_key";}];
        headers = {
          User-Agent = "CLIProxyAPI-OpenCode-Go/1.0";
          # Derive a conversation ID when clients omit one; never share a fixed session.
          x-opencode-session = "$CPA-SESSION-ID";
        };
        models = lib.mapAttrsToList (id: model:
          {
            name = id;
            alias = id;
            display-name = model.name;
            max-context-length = cliproxy.opencode.context;
            input-modalities = model.modalities;
            output-modalities = ["text"];
          }
          // lib.optionalAttrs (model ? efforts) {thinking.levels = model.efforts;})
        cliproxy.opencode.models;
      }
      {
        name = "farm";
        prefix = "farm";
        base-url = cliproxy.farm.baseUrl;
        api-key-entries = [{api-key = config.sops.placeholder."cliproxy/farm_api_key";}];
        models =
          lib.mapAttrsToList (id: displayName: {
            name = id;
            alias = id;
            display-name = displayName;
            max-context-length = cliproxy.farm.context;
            input-modalities = ["text" "image"];
            output-modalities = ["text"];
          })
          cliproxy.farm.models;
      }
      {
        name = "linwhite";
        prefix = "linwhite";
        base-url = cliproxy.linwhite.baseUrl;
        api-key-entries = [{api-key = config.sops.placeholder."cliproxy/linwhite_api_key";}];
        models =
          lib.mapAttrsToList (id: displayName: {
            name = id;
            alias = id;
            display-name = displayName;
            max-context-length = cliproxy.linwhite.context;
            input-modalities = ["text" "image"];
            output-modalities = ["text"];
          })
          cliproxy.linwhite.models;
      }
    ];
    rewind = {
      enable = true;
      balance.enable = true;
      apiKeyFile = config.sops.secrets."rewind/api_key".path;
      extraCredentials = {
        rewind2.apiKeyFile = config.sops.secrets."rewind2/api_key".path;
        rewind3.apiKeyFile = config.sops.secrets."rewind3/api_key".path;
        rewind4.apiKeyFile = config.sops.secrets."rewind4/api_key".path;
      };
    };
  };
  # Retired routes must not reappear when an old runtime auth file is restored.
  # Gemini (Antigravity) moved to agy-proxy: docs/agy-proxy.md#accounts.
  systemd.services.cliproxy.preStart = lib.mkAfter (lib.concatMapStrings (kind: ''
    install -d -m700 /var/lib/cli-proxy-api/retired-${kind}
    retired=""
    for credential in /var/lib/cli-proxy-api/auths/${kind}-*.json; do
      [ -f "$credential" ] || continue
      if [ -z "$retired" ]; then
        retired=$(mktemp -d /var/lib/cli-proxy-api/retired-${kind}/retired.XXXXXX)
      fi
      mv -- "$credential" "$retired/"
    done
  '') ["vertex" "antigravity"]);
  my.tailscale.bindServices = ["cliproxy"];
  my.tailscale.exitNode = true;
  sops.secrets."cliproxy/opencode_api_key" = {
    owner = "cliproxy";
    restartUnits = ["cliproxy.service"];
  };
  sops.secrets."cliproxy/farm_api_key" = {
    owner = "cliproxy";
    restartUnits = ["cliproxy.service"];
  };
  sops.secrets."cliproxy/linwhite_api_key" = {
    owner = "cliproxy";
    restartUnits = ["cliproxy.service"];
  };
  sops.secrets."rewind/api_key" = {
    owner = "cliproxy";
    restartUnits = ["cliproxy.service"];
  };
  sops.secrets."rewind2/api_key" = {
    owner = "cliproxy";
    restartUnits = ["cliproxy.service"];
  };
  sops.secrets."rewind3/api_key" = {
    owner = "cliproxy";
    restartUnits = ["cliproxy.service"];
  };
  sops.secrets."rewind4/api_key" = {
    owner = "cliproxy";
    restartUnits = ["cliproxy.service"];
  };

  security.acme = {
    acceptTerms = true;
    defaults.email = "hankchogan@gmail.com";
  };

  fileSystems = {
    "/" = {
      device = "/dev/disk/by-label/NIXOS";
      fsType = "ext4";
      options = ["noatime" "commit=60"];
    };
  };

  # 保护 eMMC 颗粒 + 本地重启诊断：本地 eMMC 只持久化 notice/warning/err，5 分钟批量落盘一次，
  # 再经 systemd-journal-upload 推到 tank。上传读的是落盘的 journal，所以 info 及以下哪儿都不留。
  services.journald.settings.Journal = {
    Storage = "persistent";
    MaxLevelStore = "notice";
    SyncIntervalSec = "5m";
    SystemMaxUse = "100M";
  };

  services.journald.upload = {
    enable = true;
    settings.Upload = {
      URL = "http://tank:19532";
      NetworkTimeoutSec = "30s";
    };
  };
  systemd.services.systemd-journal-upload = {
    after = ["tailscaled.service"];
    wants = ["tailscaled.service"];
    # 非正常关机会丢掉最后几分钟没落盘(SyncIntervalSec)却已经上传的条目，序号随之倒回去；
    # 状态文件里的游标在 journal 里就找不到了，上传会一直等序号追上来，什么都不发。
    # 启动前查一下，找不到就删掉状态从头传(tank 上多几条重复)。docs/incidents.md#gizmo-journal-upload-stuck
    serviceConfig.ExecStartPre = "+${pkgs.writeShellScript "journal-upload-check-cursor" ''
      state=/var/lib/systemd/journal-upload/state
      [ -e "$state" ] || exit 0
      cursor=$(${pkgs.gnused}/bin/sed -n 's/^LAST_CURSOR=//p' "$state")
      if [ -z "$cursor" ] || [ -z "$(${pkgs.systemd}/bin/journalctl -c "$cursor" -q -o cat --no-pager 2>/dev/null | ${pkgs.coreutils}/bin/head -c 1)" ]; then
        echo "<4>journal-upload: cursor $cursor is not in the journal; uploading from the start"
        ${pkgs.coreutils}/bin/rm -f "$state"
      fi
    ''}";
  };

  # 心跳：本地只存 notice 以上，一天才两百来条，有的小时一条都没有。每 10 分钟写一条 notice，
  # tank 上 JournalUploadStalled 才分得清"安静"和"断了"。
  systemd.services.journal-heartbeat = {
    serviceConfig = {
      Type = "oneshot";
      ExecStart = "${pkgs.coreutils}/bin/echo journal heartbeat";
      SyslogLevel = "notice";
      DynamicUser = true;
    };
  };
  systemd.timers.journal-heartbeat = {
    wantedBy = ["timers.target"];
    timerConfig = {
      OnBootSec = "2m";
      OnUnitActiveSec = "10m";
    };
  };

  # 启用 systemd-pstore 自动归档内核崩溃堆栈
  systemd.services.systemd-pstore.enable = true;

  # 抑制高频计时任务在 journal 中反复刷 session scope 启停审计
  systemd.services.tailscale-path-metrics.serviceConfig.LogLevelMax = "warning";
  systemd.services.tailscale-device-rtt.serviceConfig.LogLevelMax = "warning";

  hardware.firmware = [
    pkgs.linux-firmware
  ];
  hardware.deviceTree.name = "rockchip/rk3568-nanopi-r5s.dtb";

  boot = {
    loader = {
      grub.enable = false;
      generic-extlinux-compatible = {
        enable = true;
        useGenerationDeviceTree = true;
      };
      timeout = 1;
    };
    tmp.useTmpfs = true;
    growPartition = true;
    initrd.availableKernelModules = [
      "sdhci_of_dwcmshc"
      "dw_mmc_rockchip"
      "analogix_dp"
      "io-domain"
      "rockchip_saradc"
      "rockchip_thermal"
      "rockchipdrm"
      "rockchip-rga"
      "pcie_rockchip_host"
      "phy-rockchip-pcie"
      "phy_rockchip_snps_pcie3"
      "phy_rockchip_naneng_combphy"
      "phy_rockchip_inno_usb2"
      "dwmac_rk"
      "dw_wdt"
      "dw_hdmi"
      "dw_hdmi_cec"
      "dw_hdmi_i2s_audio"
      "dw_mipi_dsi"
    ];
    kernelParams = [
      "console=tty0"
      "earlycon=uart8250,mmio32,0xfe660000"
      "pcie_aspm=off"
      "panic=10" # Panic 时保留现场 10 秒供日志和网络处理，随后自动重启
    ];
    kernel.sysctl = {
      "kernel.panic_on_oops" = 1;
      "kernel.panic" = 10;
      "net.ipv4.ip_forward" = 1;
      "net.ipv6.conf.all.forwarding" = 1;
      "net.core.default_qdisc" = "fq";
      "net.ipv4.tcp_congestion_control" = "bbr";

      # 增加 TCP 缓冲区大小 (针对千兆/2.5G网络)
      "net.ipv4.tcp_rmem" = "4096 87380 16777216";
      "net.ipv4.tcp_wmem" = "4096 16384 16777216";

      # 增加连接跟踪表大小 (防止大量连接导致丢包)
      "net.netfilter.nf_conntrack_max" = 65536;
      "net.netfilter.nf_conntrack_tcp_timeout_established" = 7440;

      # ARP 缓存调整 (防止局域网设备多时 ARP 表溢出)
      "net.ipv4.neigh.default.gc_thresh1" = 1024;
      "net.ipv4.neigh.default.gc_thresh2" = 2048;
      "net.ipv4.neigh.default.gc_thresh3" = 4096;

      # 纯交换机核心优化：禁止桥接流量被 netfilter (防火墙) 处理
      "net.bridge.bridge-nf-call-iptables" = 0;
      "net.bridge.bridge-nf-call-ip6tables" = 0;
      "net.bridge.bridge-nf-call-arptables" = 0;
    };
  };

  time.timeZone = "Asia/Hong_Kong";
  services.displayManager.gdm.enable = false;
  services.desktopManager.gnome.enable = false;

  powerManagement.cpuFreqGovernor = "performance";

  security.sudo.wheelNeedsPassword = false;
  # Delta only: this option merges definitions, so root arrives from nixpkgs'
  # nix module and the host's usernames from system/modules/nix-settings.nix.
  nix.settings.trusted-users = ["@wheel"];

  users.users.nix = {
    isNormalUser = true;
    description = "nix";
    extraGroups = [
      "wheel"
    ];
    password = "nix";
  };

  users.users.hank = {
    isNormalUser = true;
    description = "hank";
    extraGroups = [
      "wheel"
      "podman"
    ];
  };

  virtualisation = {
    containers.enable = true;
    podman = {
      enable = true;
      dockerCompat = true;
      defaultNetwork.settings.dns_enabled = true; # Required for containers under podman-compose to be able to talk to each other.
    };
  };

  i18n.defaultLocale = "en_US.UTF-8";

  networking = {
    firewall = {
      enable = true;
      # 这台不是网关,br-lan 是上行口(带公网 IPv6),不信任任何网卡;要放的
      # 端口由各模块自己声明(vlmcsd、ddns-go、telemetry)。
      # tailscale 子网路由和 xray 桥接走策略路由,rpfilter 会误杀。
      checkReversePath = false;
    };
    networkmanager.enable = false;
    useNetworkd = true;
    nftables = {
      enable = true;
      checkRuleset = true;
      tables.google-v4-only = {
        family = "ip6";
        content = ''
          chain output {
            type filter hook output priority 0; policy accept;

            # google
            ip6 daddr 2404:6800::/32 reject with icmpv6 type addr-unreachable
            ip6 daddr 2607:f8b0::/32 reject with icmpv6 type addr-unreachable
            ip6 daddr 2a00:1450::/32 reject with icmpv6 type addr-unreachable
            ip6 daddr 2800:3f0::/32  reject with icmpv6 type addr-unreachable
            ip6 daddr 2c0f:fb50::/32 reject with icmpv6 type addr-unreachable

            # github
            # ip6 daddr 2a0a:a440::/29 reject with icmpv6 type addr-unreachable
          }
        '';
      };
    };
  };
  systemd.network = {
    enable = true;
    links = {
      "10-wan0" = {
        matchConfig = {
          Path = "platform-fe2a0000.ethernet";
        };
        linkConfig = {
          Name = "wan0";
        };
      };
    };

    netdevs."10-br-lan" = {
      netdevConfig = {
        Kind = "bridge";
        Name = "br-lan";
      };
    };

    networks."20-lan1-uplink" = {
      matchConfig.Name = "enp1s0";
      networkConfig.Bridge = "br-lan";
      linkConfig.RequiredForOnline = "enslaved";
    };

    networks."20-lan2-uplink" = {
      matchConfig.Name = "enP1p17s0";
      networkConfig.Bridge = "br-lan";
      linkConfig.RequiredForOnline = "enslaved";
    };

    networks."20-wan-uplink" = {
      matchConfig.Name = "wan0";
      networkConfig.Bridge = "br-lan";
      linkConfig.RequiredForOnline = "enslaved";
    };

    networks."30-br-lan" = {
      matchConfig.Name = "br-lan";
      networkConfig = {
        DHCP = "yes";
        IPv6AcceptRA = true;
      };
      linkConfig = {
        RequiredForOnline = "routable";
      };
    };
  };

  # br-lan is the uplink and enP1p17s0 carries it. One IRQ per core; RPS
  # leaves out the IRQ's own core.
  my.netTuning.interfaces = {
    enP1p17s0 = {
      irqCpus = "1";
      rpsCpus = "d";
      udpGroForwarding = true;
    };
    enp1s0 = {
      irqCpus = "2";
      rpsCpus = "b";
      udpGroForwarding = true;
    };
    wan0 = {
      irqCpus = "3";
      rpsCpus = "7";
    };
  };

  services.dnsmasq.enable = false;
  services.resolved = {
    enable = true;
    settings.Resolve = {
      FallbackDNS = ["223.5.5.5"];
      DNSStubListener = "yes";
      DNSStubListenerExtra = ["::"];
    };
  };
  services.openssh = {
    enable = true;
    ports = [22 2200];
  };

  services.nginx = {
    enable = true;
    clientMaxBodySize = "50m";
  };

  # Xray 的凭据全部走 sops。内联到 `settings` 会把每个 portal 的 UUID 写进这个
  # 公开仓库和 world-readable 的 nix store,所以整份 config 改由 sops.templates
  # 渲染,再用 settingsFile 交给 xray。
  sops.secrets."xray/peers/h610/uuid" = {};
  sops.secrets."xray/peers/h610/public_key" = {};
  sops.secrets."xray/peers/h610/short_id" = {};
  sops.secrets."xray/peers/tokyo/uuid" = {};
  sops.secrets."xray/peers/tokyo/public_key" = {};
  sops.secrets."xray/peers/tokyo/short_id" = {};
  sops.secrets."xray/peers/r5s/uuid" = {};
  sops.secrets."xray/peers/r5s/public_key" = {};
  sops.secrets."xray/peers/r5s/short_id" = {};
  sops.secrets."xray/peers/r6s/uuid" = {};
  sops.secrets."xray/peers/r6s/public_key" = {};
  sops.secrets."xray/peers/r6s/short_id" = {};
  sops.secrets."xray/peers/r2s/uuid" = {};
  sops.secrets."xray/peers/r2s/public_key" = {};
  sops.secrets."xray/peers/r2s/short_id" = {};

  services.xray.enable = true;
  services.xray.settingsFile = config.sops.templates."xray-config.json".path;

  sops.templates."xray-config.json" = {
    restartUnits = ["xray.service"];
    content = let
      s = config.sops.placeholder;

      # 每个 portal 一条 outbound:gizmo 主动拨过去,把反向隧道建起来。
      # dest 和客户端 sni 必须同时变,没有只加不改的路径。先拿 rpi4 做过金丝雀
      # (30/30 建连成功、零握手错误)才推平其余几台。
      aliyun = "www.aliyun.com";

      # VLESS reverse 只接受简化写法(id/flow 写在 settings 顶层),写进 vnext 会被拒。
      # 从 portal 经这条连接回来的请求,以 reverseTag 为 inbound tag 进本机路由。
      interconn = tag: address: port: serverName: uuid: publicKey: shortId: reverseTag: {
        inherit tag;
        protocol = "vless";
        settings = {
          inherit address port;
          id = uuid;
          flow = "xtls-rprx-vision";
          encryption = "none";
          reverse.tag = reverseTag;
        };
        streamSettings = {
          network = "tcp";
          security = "reality";
          realitySettings = {
            inherit serverName;
            fingerprint = "chrome";
            inherit publicKey shortId;
          };
        };
      };

      peer = host: address: port: serverName:
        interconn "interconn-${host}" address port serverName
        s."xray/peers/${host}/uuid"
        s."xray/peers/${host}/public_key"
        s."xray/peers/${host}/short_id"
        "bridge-${host}";

      # rpi4 不在这里 —— 2026-09-01 它从 portal 改成了第二个 bridge(悉尼
      # 出口),不再有公网入口可拨。理由见 docs/decisions.md#rpi4-portal-to-bridge。
      hosts = ["h610" "tokyo" "r5s" "r6s" "r2s"];
    in
      builtins.toJSON {
        log = {
          loglevel = "warning";
          access = "none";
        };

        outbounds = [
          (peer "h610" "h610.imdomestic.com" 1444 aliyun)
          (peer "tokyo" "tokyo.imdomestic.com" 3444 aliyun)
          (peer "r5s" "r5s.imdomestic.com" 2444 aliyun)
          (peer "r6s" "r6s.imdomestic.com" 2444 aliyun)
          (peer "r2s" "r2s.imdomestic.com" 2444 aliyun)
          {
            tag = "out";
            protocol = "freedom";
            # freedom 对 VLESS reverse 进来的流量默认全挡。这里就是出口,所以放行
            # 公网,本机所在的内网照旧不让 portal 那边碰。
            settings.finalRules = [
              {
                action = "block";
                ip = ["geoip:private"];
              }
              {action = "allow";}
            ];
          }
        ];

        # 经隧道进来的流量一律从本机直出 —— 这就是日本出口
        routing.rules = [
          {
            type = "field";
            inboundTag = map (h: "bridge-${h}") hosts;
            outboundTag = "out";
          }
        ];
      };
  };

  my.ddns = {
    enable = true;
    zones = [
      {
        ipv4.interface = "br-lan";
        ipv6.interface = "br-lan";
      }
    ];
  };

  programs.zsh.enable = true;

  nixpkgs.hostPlatform = "aarch64-linux";
  system.stateVersion = "26.05";
}
