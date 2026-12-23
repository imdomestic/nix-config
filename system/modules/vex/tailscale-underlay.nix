# tailscaled 把本机所有地址都报成端点，flannel.1 的 Pod 网段地址也在内，对端会经
# VXLAN “直连”过来。两个方向都丢掉，直连只走局域网：
# docs/incidents.md#seraph-nic-tx-timeout。
{config, ...}: let
  port = toString config.services.tailscale.port;
in {
  networking.nftables.tables.tailscale-underlay = {
    family = "inet";
    content = ''
      chain input {
        type filter hook input priority -10; policy accept;
        iifname "flannel.1" udp dport ${port} counter drop
      }
      chain output {
        type filter hook output priority -10; policy accept;
        oifname "flannel.1" udp sport ${port} counter drop
      }
    '';
  };
}
