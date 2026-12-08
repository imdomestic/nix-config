# 根从 ext4 搬到 bcachefs 期间的临时配置，第 4 步（合成一个分区）做完后删掉。
# 步骤、分区布局和回退方式见 docs/runbooks/seraph-bcachefs-root.md。
{...}: {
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
}
