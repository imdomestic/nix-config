# 根从 ext4 搬到 bcachefs 期间的临时配置，搬完删掉。
# 步骤、分区布局和回退方式见 docs/runbooks/seraph-bcachefs-root.md。
{lib, ...}: {
  # 从还在 ext4 上的系统里格式化、挂载新根。
  boot.supportedFilesystems = ["bcachefs"];

  # 根挂不上时 tailscale 起不来；LAN 上的 initrd sshd 是唯一的远程入口。
  # 10.1.2.0/24 由 gizmo 广播进 tailnet，路由没生效时用 ssh -J hank@gizmo。
  boot.initrd = {
    availableKernelModules = ["r8169"];
    network = {
      enable = true;
      # 不清掉的话 NetworkManager 把 initrd 的静态地址当外部配置接管，不跑 DHCP，
      # 系统里没有 DNS（12-08 缩 ext4 那次启动，smbd 的 tailscale-bind-ready 因此超时）。
      flushBeforeStage2 = true;
      ssh = {
        enable = true;
        port = 2222;
        # 专用 key，走 boot.initrd.secrets：nixos-rebuild boot 之前先在 seraph 上生成。
        hostKeys = ["/etc/secrets/initrd/ssh_host_ed25519_key"];
        authorizedKeys = import ../../system/modules/ssh/keys.nix;
      };
    };
    systemd.network = {
      enable = true;
      networks."10-initrd-lan" = {
        matchConfig.MACAddress = "34:5a:60:4a:c2:40";
        networkConfig = {
          Address = "10.1.2.194/24";
          Gateway = "10.1.2.1";
        };
        linkConfig.RequiredForOnline = "no";
      };
    };
  };

  # 新根：用 bootctl set-oneshot 试启动，默认项仍是 ext4 那一代。
  specialisation.bcachefs-root.configuration = {
    system.nixos.tags = ["bcachefs-root"];
    boot.kernelParams = ["panic=10"];
    fileSystems."/" = lib.mkForce {
      device = "UUID=a97d74ba-17f1-4cb3-b182-00734ea591be";
      fsType = "bcachefs";
      options = ["noatime"];
    };
    # 挂不上根时留 10 分钟从 initrd sshd 排查（touch /run/seraph-stay 留住），
    # 然后重启，oneshot 已用掉，回到默认的 ext4 那一代。
    boot.initrd.systemd.services.seraph-emergency-reboot = {
      wantedBy = ["emergency.target"];
      unitConfig.DefaultDependencies = false;
      script = ''
        echo "root did not mount; rebooting to the default entry in 10 min unless /run/seraph-stay exists"
        sleep 600
        [ -e /run/seraph-stay ] || systemctl --force reboot
      '';
    };
  };
}
