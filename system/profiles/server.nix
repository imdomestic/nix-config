{
  config,
  lib,
  ...
}: let
  # 服务器兼桌面(encore、taipan、x470)上图形相关的默认值让 desktop profile 说了算,
  # 两边都用 mkDefault,同时生效会冲突。
  headless = !(lib.elem "desktop" config.my.host.roles);
in {
  imports = [
    ../modules/ssh
    ../modules/ssh/server-keys.nix
  ];

  services = {
    xserver.enable = lib.mkIf headless (lib.mkDefault false);
    printing.enable = lib.mkIf headless (lib.mkDefault false);
  };

  # 服务器上没人开浏览器看 NixOS 手册。实测 r6s 的闭包里 nixos-manual-html
  # 28 MiB、nix-manual 23 MiB、nix-doc 23 MiB —— 而这几台连桌面都没有,那个
  # HTML 手册连打开的方式都没有。
  #
  # **man page 故意留着**(documentation.man 不动):ssh 进去查 `man 5
  # systemd.network` 是这几台上真会发生的事,而它才几 MiB。
  documentation = {
    nixos.enable = lib.mkDefault false;
    doc.enable = lib.mkDefault false;
    info.enable = lib.mkDefault false;
  };

  # cockpit 删了(2026-08-12):大半页面在 NixOS 上没有后端,users 页还会静默
  # 回滚用户改动,而且它是"服务只绑 tailscale"这条规矩的唯一例外。
  # 完整理由和实测见 docs/decisions.md#drop-cockpit。

  services.pipewire.enable = lib.mkIf headless (lib.mkDefault false);

  # Servers often rely on predictable networking
  networking.networkmanager.enable = lib.mkIf headless (lib.mkDefault false);
}
