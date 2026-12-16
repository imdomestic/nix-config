# tailscale,每台的开关和广播集中在这里。
#
# Tailscale SSH 默认关:tailnet 地址上的 22 端口交给 sshd,和局域网地址一样
# 只收密钥(system/modules/ssh)。官方免费版的 Tailscale SSH 只给 5 台主机,
# 换控制面时一并退回 sshd,见 docs/decisions.md#official-tailscale。
{
  config,
  lib,
  ...
}: let
  cfg = config.my.tailscale;
in {
  imports = [./bind.nix ./guards.nix ./transition.nix];

  options.my.tailscale = {
    enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        是否在本机启用 Tailscale 客户端。默认关闭，由 `system/modules/fleet-node.nix`
        或主机自己的 `my.tailscale.enable = true` 显式打开。
      '';
    };

    advertiseRoutes = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = config.my.host.lanRoutes;
      defaultText = lib.literalExpression "config.my.host.lanRoutes";
      example = ["192.168.22.0/24"];
      description = ''
        这台机器要向 tailnet 广播的局域网网段,让 tailnet 里的设备能直接用
        局域网 IP 访问那边**没装 tailscale**的主机。

        默认跟着 registry 里的 `lanRoutes` 走 —— 和 h610 的 headscale policy
        同源,那边遍历同一份 registry 生成 ACL 和 autoApprovers。加一台路由
        只要在 `hosts/<name>/host.nix` 写一行 `lanRoutes`,广播、
        批准、放行三样一起生效,不会出现"广播了但策略没放行"的半吊子状态。

        **网段在整个 tailnet 里必须唯一。** tailscale 按目的地前缀路由,两台
        广播同一个网段时它只会命中其中一台,而且是静默的,不报错也不告警。
        rpi4(悉尼)和 r5s(国内)原来都是 192.168.20.0/24,这个撞车一度让人
        把"tank 的网关是谁"整个判断错 —— 经过见
        docs/incidents.md#r5s-dae-vless-panic。rpi4 因此改到 192.168.2.0/24。

        **不必是那个网段的网关。** 只要人在网段里就行:tailscale 默认开
        `--snat-subnet-routes`,会把进来的流量伪装成自己的局域网地址,对端
        因此不需要知道 100.64.0.0/10 怎么走。gizmo 走的正是这条路 —— 它在
        日本只是 10.1.2.0/24 上的一个 DHCP 客户端,网关是别人的设备。

        **广播 ≠ 可用**,还有两步在机器之外:headscale 要批准这条路由
        (h610 的 policy 里有 autoApprovers,新机器自动过),ACL 的 dst 要
        包含这个网段。客户端那边 macOS / iOS 默认接受子网路由,Linux 要
        `tailscale set --accept-routes`。
      '';
    };

    exitNode = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        向 tailnet 广播自己是 exit node。批准和出网放行已在 h610 的 headscale
        policy 里(autoApprovers.exitNode、dst autogroup:internet),这里只管广播。

        exit 流量从 tailscale0 进来再转发,本机的 dae 不把 tailscale0 列进
        `my.dae.lanInterfaces` 就看不到它,会直接从 WAN 出去。
      '';
    };

    ssh = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        启用 Tailscale SSH:tailnet 来源的 22 端口由 tailscaled 接管,能不能
        连由控制面的 SSH 策略决定,带密钥也没用。默认关,22 端口走 sshd。
      '';
    };
  };

  config = lib.mkMerge [
    {
      assertions = [
        {
          assertion = config.my.host.tsName != null -> cfg.enable;
          message = "${config.my.host.name} sets tsName (in deploy/inventory), so Tailscale must be enabled (import system/modules/fleet-node.nix or set my.tailscale.enable = true).";
        }
      ];
    }
    (lib.mkIf cfg.enable {
      # 广播子网或当 exit node 都得让内核转发起来;不设的话 ip_forward 之类
      # 不会被打开,广播了也转不动。
      services.tailscale.useRoutingFeatures = lib.mkIf (cfg.advertiseRoutes != [] || cfg.exitNode) "server";

      services.tailscale = {
        enable = true;
        # UDP 41641:没有它也能经 DERP 中继连上,但打不通直连。
        openFirewall = true;

        # 用 extraSetFlags 不用 extraUpFlags:后者在 nixpkgs 的模块里**只有设了
        # authKeyFile 才会被应用**,这些机器都没设,写 extraUpFlags 会被静默忽略。
        # extraSetFlags 走的是独立的 tailscaled-set.service,跑 `tailscale set`。
        extraSetFlags =
          ["--accept-dns=true"]
          # 显式写 false:`tailscale set` 只改给出的项,少了 --ssh 不会把开着的关掉。
          ++ [
            (
              if cfg.ssh
              then "--ssh"
              else "--ssh=false"
            )
          ]
          ++ lib.optional (cfg.advertiseRoutes != []) "--advertise-routes=${lib.concatStringsSep "," cfg.advertiseRoutes}"
          ++ lib.optional cfg.exitNode "--advertise-exit-node";
      };
    })
  ];
}
