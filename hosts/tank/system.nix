{
  config,
  pkgs,
  pkgs-unstable,
  lib,
  inputs,
  ...
}: {
  imports = [
    ./hardware-configuration.nix
    # ../../system/modules/mihomo
    ../../system/modules/tuigreet
    ../../system/modules/keyd
    ../../system/modules/monitoring
    ../../system/modules/qq-bot-postgres-ha.nix
    # ../../system/modules/dae
  ];

  # 监控的第一份。**开关不在这里** —— my.monitoring.enable 默认读 registry 里
  # 的 roles(见 ./host.nix 的 "monitor")。在这儿再写一遍是冗余的,而只写
  # 这儿不加 roles 会被模块里的断言拦下(对端就不认识这一份了)。
  #   Prometheus    http://tank:9009
  #   Alertmanager  http://tank:9093
  #   Grafana       http://tank:3000
  # 全都只绑 tailscale 地址。另一份在 h610(100.64.0.3),统一入口在
  # tokyo(http://100.64.0.13:3000)。看板要自己导一次:Grafana 里
  # Import → 1860(Node Exporter Full)。没有把那份 JSON vendor 进仓库,
  # 它 200KB 且每次上游更新都要重新 pin,不值得。

  sops.secrets."qq_bot/postgres_password" = {
    sopsFile = ../../secrets/secrets.yaml;
    owner = "postgres";
    group = "postgres";
    mode = "0400";
    restartUnits = ["qq-bot-postgres-bootstrap.service"];
  };
  sops.secrets."qq_bot/ha_password" = {
    sopsFile = ../../secrets/secrets.yaml;
    owner = "postgres";
    group = "postgres";
    mode = "0400";
    restartUnits = [
      "qq-bot-postgres-node.service"
      "qq-bot-postgres-bootstrap.service"
    ];
  };

  # 从 GRUB 换成 systemd-boot：GRUB 读不了 bcachefs，根搬过去后就找不到内核了。
  # 代价是 Windows 在 sdb1 自己的 ESP 上，不会出现在启动菜单里，要走固件 F11/F12。
  boot.loader.systemd-boot = {
    enable = true;
    # ESP 只有 1G，systemd initrd + bcachefs-tools 的 initrd 不小，别留太多代。
  };
  boot.loader.efi.canTouchEfiVariables = true;

  # tank 用 LTS 内核，不像别的主机用 linuxPackages_latest。12-18 是为了 Bad page map
  # 换过来的，后来的证据指向 CPU 满频高温时算错，跟内核无关
  # （docs/incidents.md#tank-cpu-mapcount）；确认之前先不动。
  boot.kernelPackages = pkgs.linuxPackages;

  boot.initrd.kernelModules = [
    "dm-snapshot"
    "dm-raid"
    "dm-cache-default"
  ];
  boot.supportedFilesystems = ["xfs" "bcachefs" "ntfs"];
  # aarch64 的构建交给 r6s 原生跑，不在这里用 binfmt 模拟：qemu-user 下要起很多
  # 进程的构建慢 28 倍（docs/decisions.md#flake-updater）。r6s 是网关，内存 7.6 GB，
  # 所以同时只给两个。
  # tank 的 root 出门用的 ssh 密钥：r6s 的远程构建和 h610 上的 maxx 备份。
  sops.secrets."ssh/root_ed25519" = {};
  nix.buildMachines = [
    {
      hostName = config.my.fleet.hosts.r6s.tsName;
      sshUser = "root";
      protocol = "ssh-ng";
      system = "aarch64-linux";
      maxJobs = 2;
      supportedFeatures = ["big-parallel"];
      # tank 的 root 密钥；r6s 只让它跑 nix-daemon（hosts/r6s/system.nix）。
      sshKey = config.sops.secrets."ssh/root_ed25519".path;
      # r6s 的 /etc/ssh/ssh_host_ed25519_key.pub。
      publicHostKey = "c3NoLWVkMjU1MTkgQUFBQUMzTnphQzFsWkRJMU5URTVBQUFBSU1GTE9ZdEo3Tm5OV1BnYkJuZ0ViamlDeHMvUmNkRlZaQXNHOUhaRWs5Ymggcm9vdEBuaXhvcwo=";
    }
  ];
  # 让 r6s 自己从镜像拉依赖，不经 tank 中转。
  nix.settings.builders-use-substitutes = true;

  # 限制同时构建的 derivation 数量；单个构建使用 Nix 默认的全部逻辑核。
  nix.settings.max-jobs = 6;

  # 脏页的上限。默认按内存比例算，夜间构建时能攒到 4.8 GB，机械盘要写好几分钟；
  # Max 的 VM 里一 sync，virtiofsd 就对整个 bcachefs 调 syncfs，要等它们全部写完
  # （docs/incidents.md#tank-syncfs-vms）。盘用 mq-deadline，IOWeight 不起作用。
  boot.kernel.sysctl = {
    "vm.dirty_bytes" = 512 * 1024 * 1024;
    "vm.dirty_background_bytes" = 128 * 1024 * 1024;
  };

  boot.initrd.supportedFilesystems = ["bcachefs"];

  # 救援用的 initrd sshd。tank 没有 IPMI，而 `ssh tank` 走的是 tailscale——
  # 根挂不上的话 tailscale 起不来，就彻底进不去了。
  #
  # **这个 LAN 的网关是 r5s（192.168.20.1），不是 rpi4。** 原来这里写的是
  # rpi4，那是错的：rpi4 在悉尼，只是它那边的局域网恰好也编号成
  # 192.168.20.0/24。这处笔误在 2026-09-13 真的把人带进沟里过，见
  # docs/incidents.md#r5s-dae-vless-panic；rpi4 已经改到 192.168.2.0/24。
  #
  # 现在 r5s 会把 192.168.20.0/24 广播进 tailnet（registry 里的 lanRoutes），
  # 所以任何开了 accept-routes 的设备可以直连：
  #     ssh -p 2222 root@192.168.20.50
  # 路由没生效时退回跳板：
  #     ssh -J r5s -p 2222 root@192.168.20.50
  #
  # 192.168.20.50 是静态的，选在 r5s 的 DHCP 池 (100-199) 之外。
  # initrd 里直接用物理口，不要重建 br-lan。
  boot.initrd.network = {
    enable = true;
    ssh = {
      enable = true;
      port = 2222;
      # 专用 key，不要复用系统 host key：走 boot.initrd.secrets，systemd-boot
      # 会在装引导器时把它追加进 ESP 上的 initrd（不进 nix store，但明文躺在
      # sdd1 那个 vfat 分区上）。必须在 nixos-rebuild boot 之前先生成：
      #   ssh-keygen -t ed25519 -N "" -f /etc/secrets/initrd/ssh_host_ed25519_key
      hostKeys = ["/etc/secrets/initrd/ssh_host_ed25519_key"];
      # 默认值是 users.users.root.openssh.authorizedKeys.keys，本仓库是空的
      # ——key 是通过 /etc/ssh/authorized_keys.d/master 发的，而那个文件在
      # 还没挂上的根文件系统里。所以必须显式给。
      authorizedKeys = import ../../system/modules/ssh/keys.nix;
    };
  };

  boot.initrd.systemd.network = {
    enable = true;
    networks."10-initrd-lan" = {
      matchConfig.Name = "enp5s0";
      networkConfig = {
        Address = "192.168.20.50/24";
        Gateway = "192.168.20.1";
      };
      linkConfig.RequiredForOnline = "no";
    };
  };

  # 根现在也在 bcachefs 上了，月度 scrub 校验一遍 checksum。
  services.bcachefs.autoScrub.enable = true;

  # bcachefs 不支持 swapfile，swap 放在旧系统盘（ESP 那块 SSD）的分区上。
  # zram 优先级 5，先用；这块是 zram 满了之后、OOM 之前的最后一道。
  # 分区后面的约 220G 留给 bcachefs 的 ssd.fast 组。
  swapDevices = [
    {
      device = "/dev/disk/by-uuid/c718fe90-ea9a-4a61-9598-d6c1953932fc";
      priority = 1;
      discardPolicy = "both";
    }
  ];
  zramSwap = {
    enable = true;
    memoryPercent = 25;
  };

  # /data 不再是独立挂载点：bcachefs 文件系统根本身就是 /，
  # 原来 /data 下的内容搬到了它的 data/ 子目录，所有 /data/... 路径原样保留。

  # rdma
  # boot.kernelModules = [
  #   "ib_core" # RDMA 核心
  #   "ib_uverbs" # 用户态接口
  #   "rdma_ucm" # 用户空间连接管理
  #   "mlx4_ib" # Mellanox CX3 的 RDMA 驱动 (关键！)
  #   "rpcrdma" # NFS 客户端 RDMA 模块
  #   "svcrdma" # NFS 服务端 RDMA 模块
  # ];

  systemd = {
    tmpfiles.rules = [
      "d     /data/builds     0777 root  root  -"
      "d     /data/rdma       0777 root  root  -"
      "d     /data/srv        0777 root  root  -"
      "d     /data/lib/ollama 0777 root  root  -"
      "d     /data/services   0755 root  root  -"
      "d     /data/services/kennethbot-archive 0750 kenneth users -"
      "d     /data/nas        0755 hank  users -"
      "d     /data/nas/public 0775 hank  users -"
      "d     /data/backup/postgresql 0700 postgres postgres 30d"
      "d     /var/lib/secrets/matrix-synapse 0700 matrix-synapse matrix-synapse -"
      "d     /data/services/matrix-synapse 0700 matrix-synapse matrix-synapse -"
      # 关睿频：BIOS 的全核解锁满载 3.48 GHz、91°C 时 CPU 会算错
      # （docs/incidents.md#tank-cpu-mapcount），封顶在 2.9 GHz 基频。
      "w     /sys/devices/system/cpu/intel_pstate/no_turbo - - - - 1"
    ];
    services.nix-daemon.environment.TMPDIR = "/data/builds";
  };

  # NFS 的 2049 放行写在下面 networking.firewall 里,不在这儿另起一个
  # networking.* —— 见那边的说明。
  services.nfs.server = {
    enable = true;
    exports = ''
      /data/rdma 192.168.1.7(rw,sync,no_subtree_check,no_root_squash,insecure)
      /data/services/kennethbot-archive ${config.my.fleet.hosts.h610.tsName}(rw,sync,no_subtree_check,all_squash,anonuid=1004,anongid=100)
    '';
  };

  systemd.services.nfs-server = {
    after = ["tailscaled.service" "tailscaled-set.service"];
    wants = ["tailscaled.service" "tailscaled-set.service"];
    # The vendor unit ignores exportfs failures; retry after MagicDNS is ready.
    preStart = lib.mkAfter ''
      for attempt in $(${pkgs.coreutils}/bin/seq 1 30); do
        if ${pkgs.getent}/bin/getent ahostsv4 ${config.my.fleet.hosts.h610.tsName} >/dev/null; then
          exec ${pkgs.nfs-utils}/bin/exportfs -r
        fi
        ${pkgs.coreutils}/bin/sleep 2
      done
      echo "MagicDNS client for the archive export is unavailable" >&2
      exit 1
    '';
  };

  services.filebrowser = {
    enable = true;
    user = "hank";
    group = "users";
    openFirewall = true;
    settings = {
      address = "0.0.0.0";
      port = 8080;
      root = "/data/nas";
      database = "/var/lib/filebrowser/filebrowser.db";
      log = "/var/log/filebrowser.log";
    };
  };

  services.samba = {
    enable = true;
    openFirewall = true;

    settings = {
      global = {
        "workgroup" = "WORKGROUP";
        "server string" = "NixOS NAS";
        "netbios name" = "nixos-nas";
        "security" = "user";
        "min protocol" = "SMB2_10";

        "fruit:metadata" = "stream";
        "fruit:model" = "MacSamba";
        "fruit:posix_rename" = "yes";
        "fruit:veto_appledouble" = "no";
        "fruit:nfs_aces" = "no";
        "fruit:wipe_intentionally_left_blank_rfork" = "yes";
        "fruit:delete_empty_adfiles" = "yes";
      };

      public = {
        "path" = "/data/nas/public";
        "browseable" = "yes";
        "read only" = "no";
        "guest ok" = "yes";
        "create mask" = "0664";
        "directory mask" = "0775";
        "force user" = "hank";
        "force group" = "users";
      };

      home_hank = {
        "path" = "/data/nas";
        "browseable" = "yes";
        "read only" = "no";
        "guest ok" = "no";
        "valid users" = "hank";
        "create mask" = "0644";
        "directory mask" = "0755";
        "force user" = "hank";
        "force group" = "users";
      };
    };
  };

  services.samba-wsdd = {
    enable = true;
    openFirewall = true;
  };

  services.nginx = {
    # dav_ext_methods(下面 /public/、/private/ 的 PROPFIND)不再默认编进 nginx。
    additionalModules = [pkgs.nginxModules.dav];
    enable = true;

    recommendedGzipSettings = true;
    recommendedOptimisation = true;
    recommendedProxySettings = true;

    clientMaxBodySize = "0"; # 0 代表不限制大小

    virtualHosts."tank.local" = {
      default = true;
      listen = [
        {
          addr = "0.0.0.0";
          port = 80;
        }
      ];

      # --- 公共目录 (对应原来的 public) ---
      locations."/public/" = {
        alias = "/data/nas/public/"; # 注意末尾的斜杠

        # 开启 WebDAV 方法
        extraConfig = ''
          dav_methods PUT DELETE MKCOL COPY MOVE;
          dav_ext_methods PROPFIND OPTIONS;
          dav_access user:rw group:rw all:r;

          # 允许列出目录文件
          autoindex on;

          # 解决 macOS Finder 甚至 Windows 的一些兼容性问题
          create_full_put_path on;
        '';
      };

      # --- 个人目录 (对应原来的 home_hank) ---
      locations."/hank/" = {
        alias = "/data/nas/"; # 这里映射整个 /data/nas

        extraConfig = ''
          dav_methods PUT DELETE MKCOL COPY MOVE;
          dav_ext_methods PROPFIND OPTIONS;
          dav_access user:rw group:rw all:rw;

          autoindex on;
          create_full_put_path on;
        '';

        basicAuthFile = "/etc/nixos/webdav.htpasswd";
      };
    };
  };

  networking = {
    networkmanager.enable = false;
    useDHCP = false;
    useNetworkd = true;
    nftables.enable = true;
    # **firewall 的所有设置都写在这一个块里。** 别在文件别处再写
    # `networking.firewall.xxx = ...` —— 那样就有了两个 networking 定义,
    # 新版 Nix 会静默合并,但 CI 用的 install-nix-action@v27 那个旧 Nix 会报
    # `attribute 'firewall' already defined` 直接失败。本地绿、CI 红,而且
    # 本地怎么试都复现不出来。
    firewall = {
      enable = true;
      # 只信任本机的容器 / 虚拟机网卡:k3s(cni0、flannel.1)、libvirt(virbr0)。
      # br-lan 上有公网 IPv6,按端口放。
      trustedInterfaces = ["cni0" "flannel.1" "virbr0"];
      checkReversePath = false;
      interfaces = {
        # 局域网文件目录(nginx 的 tank.local)。
        br-lan.allowedTCPPorts = [80];
        # tank.local、NFS(exports 给的是 tailnet 地址)、k3s API、
        # matrix(h610 的 nginx 经 tailnet 反代)、ollama、
        # gaoji bot(h610 的 napcat 来连)、journal-remote 接收端、
        # tokyo 经 tailnet 转过来的 cs2。murmur 自己 openFirewall。
        tailscale0 = {
          allowedTCPPorts = [80 2049 6443 8008 11434 18080 19532 27015];
          allowedUDPPorts = [27015];
        };
      };
      # nspawn 容器(ve-gaoji-web、vb-debian-guest)。
      extraInputRules = ''
        iifname "ve-*" accept
        iifname "vb-*" accept
      '';
    };
  };

  systemd.network = {
    enable = true;
    netdevs."10-br-lan" = {
      netdevConfig = {
        Kind = "bridge";
        Name = "br-lan";
      };
    };

    networks."20-lan1-uplink" = {
      matchConfig.Name = "enp5s0";
      networkConfig.Bridge = "br-lan";
      linkConfig.RequiredForOnline = "enslaved";
    };

    networks."20-lan2-uplink" = {
      matchConfig.Name = "ens6";
      networkConfig.Bridge = "br-lan";
      linkConfig.RequiredForOnline = "enslaved";
    };

    networks."30-br-lan" = {
      matchConfig.Name = "br-lan";
      networkConfig = {
        DHCP = "yes";
        IPv6AcceptRA = true;
      };
      # Tailscale (--accept-routes) puts r5s's advertised 192.168.20.0/24 into
      # table 52 at rule priority 5270, hijacking local LAN/gateway traffic
      # (including k3s CoreDNS -> 192.168.20.1) into tailscale0. Keep local
      # subnet lookups on main ahead of table 52.
      routingPolicyRules = [
        {
          To = "192.168.20.0/24";
          Table = "main";
          Priority = 5200;
        }
      ];
      linkConfig = {
        RequiredForOnline = "routable";
      };
    };

    # networks."30-10g-backend" = {
    #   matchConfig.Name = "ens6d1";
    #   networkConfig = {
    #     Address = "192.168.254.1/30";
    #   };
    #   linkConfig = {
    #     RequiredForOnline = "no";
    #   };
    # };
  };

  time.timeZone = "Asia/Hong_Kong";

  services.xserver.enable = true;
  # services.xserver.videoDrivers = ["nvidia"];
  # nixpkgs.config.cudaSupport = true;
  hardware.graphics.enable = true;

  services.displayManager.gdm.enable = true;
  services.desktopManager.gnome.enable = true;
  # No desktop role here, but hank's Clapper is a per-user Flatpak.
  services.flatpak.enable = true;

  services.sunshine = {
    enable = true;
    autoStart = true;
    capSysAdmin = true;
    openFirewall = true;
  };

  xdg.portal.enable = true;

  services.gnome.gnome-remote-desktop.enable = true;
  services.xrdp = {
    enable = true;
    openFirewall = true;
    defaultWindowManager = "${pkgs.gnome-session}/bin/gnome-session";
  };

  services.displayManager.autoLogin.enable = false;
  services.getty.autologinUser = null;

  # services.jellyfin = {
  #   enable = true;
  #   openFirewall = true;
  # };

  # services.avahi = {
  #   publish.enable = true;
  #   publish.userServices = true;
  #   # ^^ Needed to allow samba to automatically register mDNS records (without the need for an `extraServiceFile`
  #   nssmdns4 = true;
  #   # ^^ Not one hundred percent sure if this is needed- if it aint broke, don't fix it
  #   enable = true;
  #   openFirewall = true;
  # };

  # for the cs2 dedicated server
  services.mysql = {
    package = pkgs.mariadb;
    enable = true;
    ensureDatabases = ["cs2"];
    ensureUsers = [
      {
        name = "cs2";
        ensurePermissions = {
          "*.*" = "ALL PRIVILEGES";
        };
      }
    ];
    settings = {
      mysqld = {
        bind-address = "0.0.0.0";
      };
    };
  };

  services.postgresql = {
    enable = true;
    dataDir = "/data/lib/postgresql/${config.services.postgresql.package.psqlSchema}";
    ensureDatabases = ["matrix-synapse"];
    enableTCPIP = true;
    settings.password_encryption = "scram-sha-256";
    ensureUsers = [
      {
        name = "matrix-synapse";
        ensureDBOwnership = true;
      }
    ];
    authentication = pkgs.lib.mkForce ''
      # TYPE  DATABASE        USER            ADDRESS                 METHOD
      local   all             all                                     trust
    '';
  };

  # Dedicated physical-replication node for the QQ bot. The existing 5432
  # cluster remains independent for Matrix.
  services.qq-bot-postgres-ha = {
    enable = true;
    failoverMode = "manual";
    access.applicationClientAddresses = ["100.64.0.3/32" "100.64.0.4/32"];
    passwordFile = config.sops.secrets."qq_bot/postgres_password".path;
    haPasswordFile = config.sops.secrets."qq_bot/ha_password".path;
    node = {
      enable = true;
      name = "tank";
      hostname = config.my.host.tsName;
      stateDir = "/data/lib/qq-bot-postgres-ha/control";
      dataDir = "/data/lib/qq-bot-postgres-ha/17";
      candidatePriority = 100;
      maximumBackupRate = "250M";
      walKeepSize = "2GB";
      maxSlotWalKeepSize = "32GB";
      maxWalSize = "8GB";
      minWalSize = "2GB";
    };
    backup = {
      directory = "/data/backup/postgresql/qq-bot-ha";
      retentionDays = 30;
      retentionCount = 30;
      minimumFreeBytes = 200 * 1024 * 1024 * 1024;
      onCalendar = "*-*-* 03:50:00";
      restoreCheck.onCalendar = "Sun *-*-* 05:20:00";
    };
  };
  services.matrix-synapse = {
    enable = true;
    dataDir = "/data/services/matrix-synapse";
    extraConfigFiles = [
      # turn shared secret (was hand-placed at /var/lib/secrets/matrix-synapse/turn.yaml)
      config.sops.secrets."matrix/turn_yaml".path
      # registration_shared_secret, rendered from sops
      config.sops.templates."matrix-registration.yaml".path
    ];
    settings = {
      server_name = "imdomestic.com";
      public_baseurl = "https://matrix.imdomestic.com:8448";
      sliding_sync.enabled = true;
      turn_uris = [
        "turn:rtc.imdomestic.com:3478?transport=udp"
        "turn:rtc.imdomestic.com:3478?transport=tcp"
        "turns:rtc.imdomestic.com:5349?transport=tcp"
      ];
      turn_user_lifetime = "24h";

      listeners = [
        {
          port = 8008;
          bind_addresses = ["0.0.0.0"];
          type = "http";
          tls = false;
          x_forwarded = true;
          resources = [
            {
              names = ["client" "federation"];
              compress = false;
            }
          ];
        }
      ];

      database = {
        name = "psycopg2";
        args = {
          user = "matrix-synapse";
          database = "matrix-synapse";
          host = "/run/postgresql";
        };
        allow_unsafe_locale = true;
      };

      enable_registration = false;
      max_upload_size = "50M";
    };
  };

  services.murmur = {
    enable = true;
    registerName = "imdomestic";
    # substituted from environmentFile (murmur.env sops template)
    password = "$MURMURD_PASSWORD";
    environmentFile = config.sops.templates."murmur.env".path;
    port = 64738;
    openFirewall = true;
    bandwidth = 128000;
  };

  systemd.nspawn."debian-guest" = {
    enable = true;
    settings = {
      Exec.Boot = true;
      Network.Bridge = "br-lan";
    };
  };

  systemd.services."systemd-nspawn@debian-guest" = {
    enable = true;
    wantedBy = ["machines.target"];
    overrideStrategy = "asDropin";
  };

  programs.zsh = {
    enable = true;
  };

  programs.nix-index-database.comma.enable = true;
  programs.nix-index = {
    enableBashIntegration = false;
    enableFishIntegration = false;
    enableZshIntegration = false;
  };
  programs.command-not-found.enable = false;

  programs = {
    # thunar.enable = true;
    virt-manager.enable = true;
    xwayland.enable = true;
  };

  services.spice-vdagentd.enable = true;

  services.ollama = {
    package = pkgs-unstable.ollama-rocm;
    enable = true;
    # acceleration = "";
    host = "0.0.0.0";
    home = "/data/lib/ollama";
    environmentVariables = {
      OLLAMA_KEEP_ALIVE = "-1";
    };
    # loadModels = [
    #   "qwen3:8b"
    # ];
    # syncModels = true;
  };

  environment = {
    variables = {
      EDITOR = "nvim";
      LIBVIRT_DEFAULT_URI = "qemu:///system";
    };
  };

  environment.sessionVariables.NIXOS_OZONE_WL = "1";

  services.printing.enable = true;

  services.pipewire = {
    enable = true;
    pulse.enable = true;
  };

  # 这里只留 tank 这台机器自己需要的。
  # vim 留着:系统坏掉时是以 root 身份进来修的,那时候 home 的 PATH 帮不上忙。
  environment.systemPackages = with pkgs; [
    rdma-core
    # infiniband-diags
    # libibverbs

    # pkgs-unstable.llama-cpp-rocm

    # 造 chroot 用,要 root 跑,所以留在 system。
    debootstrap
    vim
    # gcc / gnumake 没搬。这台上有 hank / linwhite / kenneth / fendada / genisys
    # 五个账户,只有 hank 和 linwhite 引了 dev profile,而 pip / npm / cargo 会
    # 隐式去找 cc 和 make。按 AGENTS.md 的说法这属于
    # "every account must have regardless of who logs in"。
    gcc
    gnumake
    wqy_microhei
    ntfs3g
    mihomo
    xfsprogs
    adwaita-icon-theme

    # pkgsCross.riscv64.gcc14

    steam-run
    steamcmd
  ];

  programs.steam = {
    enable = true;
    remotePlay.openFirewall = true;
    dedicatedServer.openFirewall = true;
  };

  services.openssh.enable = true;

  services.iperf3 = {
    enable = true;
    openFirewall = true;
  };

  sops.secrets."matrix/registration_shared_secret" = {};
  sops.secrets."murmur/password" = {};
  sops.secrets."matrix/turn_yaml".owner = "matrix-synapse";

  my.ddns = {
    enable = true;
    user = "genisys";
    passwordSecret = "ddns/web_password_bcrypt";
    zones = [
      {
        name = "sanuki";
        tokenSecret = "ddns/cloudflare_token_sanuki";
        ipv4.interface = "br0";
        ipv6 = {
          interface = "br-lan";
          regex = "@2";
          domains = ["tank.sanuki.cn"];
        };
      }
      {
        name = "imdomestic";
        tokenSecret = "ddns/cloudflare_token_imdomestic";
        ipv6.interface = "br-lan";
      }
    ];
  };
  sops.templates."matrix-registration.yaml" = {
    content = ''registration_shared_secret: "${config.sops.placeholder."matrix/registration_shared_secret"}"'';
    owner = "matrix-synapse";
    restartUnits = ["matrix-synapse.service"];
  };
  sops.templates."murmur.env" = {
    content = ''MURMURD_PASSWORD=${config.sops.placeholder."murmur/password"}'';
    restartUnits = ["murmur.service"];
  };

  systemd.services.systemd-vconsole-setup = {
    overrideStrategy = "asDropin";
    serviceConfig.TimeoutStartSec = "15s";
  };

  systemd.settings.Manager.RebootWatchdogSec = 60;
  systemd.settings.Manager.RuntimeWatchdogSec = 60;

  # 接收来自全 fleet(如 gizmo 等低功耗单板)的远程 systemd journal 日志，按主机归档在 14T 存储上
  services.journald.remote = {
    enable = true;
    port = 19532;
    settings.Remote.SplitMode = "host";
  };

  # 每个来源(SplitMode=host 下就是对端地址)最后一次写进来的时间，给 JournalUploadStalled 用。
  systemd.services.journal-remote-metrics = {
    path = [pkgs.coreutils pkgs.gawk];
    script = ''
      dir=${lib.escapeShellArg config.my.telemetry.textfileDir}
      tmp="$(mktemp "$dir/.journal_remote.XXXXXX")"
      trap 'rm -f "$tmp"' EXIT
      {
        echo '# HELP journal_remote_last_write_timestamp_seconds Newest write to the journal files of each source on this receiver.'
        echo '# TYPE journal_remote_last_write_timestamp_seconds gauge'
        for f in /var/log/journal/remote/remote-*.journal*; do
          [ -e "$f" ] && stat -c '%Y %n' "$f"
        done | awk '{ n = $2; sub(/.*\/remote-/, "", n); sub(/@.*/, "", n); sub(/\.journal~?$/, "", n);
                      if ($1 > last[n]) last[n] = $1 }
                    END { for (n in last) printf "journal_remote_last_write_timestamp_seconds{source=\"%s\"} %d\n", n, last[n] }'
      } > "$tmp"
      chmod 0644 "$tmp"
      mv "$tmp" "$dir/journal_remote.prom"
    '';
    serviceConfig = {
      Type = "oneshot";
      ReadWritePaths = [config.my.telemetry.textfileDir];
      ProtectSystem = "strict";
      ProtectHome = true;
      PrivateTmp = true;
      NoNewPrivileges = true;
    };
  };
  systemd.timers.journal-remote-metrics = {
    wantedBy = ["timers.target"];
    timerConfig = {
      OnBootSec = "2m";
      OnUnitActiveSec = "5m";
    };
  };

  system.stateVersion = "24.11";
}
