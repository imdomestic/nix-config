{...}: {
  # 完整词嵌入的独立解码校验需要超过 32 GiB 主机内存。bcachefs 不支持
  # swapfile，所以是根后面单独的 64 GiB 分区（docs/hosts/seraph.md#磁盘与启动）。
  swapDevices = [
    {
      device = "/dev/disk/by-partlabel/seraph-swap";
      options = ["nofail"];
    }
  ];
  systemd.tmpfiles.rules = ["d /var/lib/bonsai-ninfer 0755 root root -"];
}
