# marble 的 Rex server 自带 tailnet 节点(marble-rex):容器和 Android 共用网络
# 命名空间,本机 tailscaled 出不了网,fleet 那套 login server 用不了。
# docs/home/rex.md#marble
{inputs, ...}: {
  imports = [inputs.rex.homeManagerModules.default];

  # 这台的 ~/.ssh/config 不归 Home Manager 管,guard 装不上。
  programs.rex.sshGuard = false;

  services.rex = {
    enable = true;
    # 默认只放行登记这个节点的 Tailscale 账户。
    tailscale = {
      enable = true;
      hostname = "marble-rex";
    };
  };
}
