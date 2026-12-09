# 采集端:每台被纳管的机器上跑一个 node_exporter。
#
# 由 `system/modules/fleet-node.nix`（或主机自己）显式启用。tank/h610 上的
# Prometheus 抓取目标来自 `my.host.tsName`（`my.fleet.inventory`）。
{
  config,
  lib,
  ...
}: let
  cfg = config.my.telemetry;
in {
  imports = [./mesh.nix ./nix-builds.nix ./gpu.nix];

  options.my.telemetry = {
    enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        是否在本机启用 node_exporter 采集。由 `fleet-node.nix` 或主机显式开启；
        若已填 `my.host.tsName`，Prometheus 会按它抓取，关闭这边会导致目标抓不到。
      '';
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 9100;
      description = "node_exporter 端口。9100 是约定俗成,全 fleet 统一。";
    };

    collectors = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = ["systemd" "netdev" "netstat" "processes"];
      description = ''
        默认之外额外启用的 collector。

        `systemd` 是这里面最重要的一个:它导出 `node_systemd_unit_state`,
        也就是"服务运行状态"。可直接从 Prometheus 查询失败服务，
        再通过 SSH 检查相关日志。

        `processes` 给进程数和状态分布,判断 fork 炸弹/僵尸堆积用得上,
        开销很小。
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    my.tailscale.bindServices = ["prometheus-node-exporter"];

    # 这条断言是 fail-closed 的关键。没有它,tsName 忘了填时 listenAddress
    # 会拿到 null,而 nixpkgs 那边的默认是 "0.0.0.0"。
    # 宁可求值失败也不要静默降级成公开监听。
    assertions = [
      {
        assertion = config.my.host.tsName != null;
        message = ''
          my.telemetry.enable 为 true,但 ${config.my.host.name} 没有设
          my.host.tsName。node_exporter 必须绑定一个确定的 tailscale 地址,
          不能回落到 0.0.0.0。在 hosts/${config.my.host.name}/host.nix
          里补上 tsName,或者把 my.telemetry.enable 显式设成 false。
        '';
      }
    ];

    services.prometheus.exporters.node = {
      enable = true;

      # **只绑 tailscale 地址。**
      # 别小看这个 exporter 的信息量:开了 systemd collector 之后它会导出
      # 全部 unit 名字和状态。对跑着 xray/mihomo/wireguard 的这几台机器来说,
      # 那是一份完整的服务清单,不该落到 tailnet 之外。
      listenAddress = config.my.host.tsName;
      port = cfg.port;

      # 只在下面的 tailscale0 放行,不让 openFirewall 把端口开到其他网卡。
      # 见 docs/incidents.md#maxops-b650-exporter-firewall。
      openFirewall = false;

      enabledCollectors = cfg.collectors;
      extraFlags = ["--collector.textfile.directory=${cfg.textfileDir}"];
    };

    systemd.tmpfiles.rules = ["d ${cfg.textfileDir} 0755 root root -"];

    networking.firewall.interfaces.tailscale0.allowedTCPPorts = [cfg.port];

    systemd.services.prometheus-node-exporter = {
      # 绑的是 tailscale 地址,tailscaled 没起来的话这个地址还不存在,
      # bind 会直接失败。同 modules/cliproxy。
      after = ["network-online.target" "tailscaled.service"];
      wants = ["network-online.target" "tailscaled.service"];

      # tailscaled 起来 ≠ 地址已经配好,中间有个窗口。nixpkgs 那边给的是
      # Restart = mkDefault "always" 但没设 RestartSec,默认 100ms 会在这个
      # 窗口里空转几十次。10s 退避,拿一点点启动延迟换干净的日志。
      serviceConfig.RestartSec = "10s";
    };
  };
}
