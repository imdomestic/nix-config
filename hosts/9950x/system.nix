{
  inputs,
  pkgs,
  ...
}: {
  imports = [
    inputs.nixos-wsl.nixosModules.wsl
    # linwhite 的 ghostty / wezterm 用 RecMonoSmCasual Nerd Font Mono。
    ../../system/modules/nerdfonts
  ];

  fonts.packages = with pkgs; [
    noto-fonts-cjk-sans
    noto-fonts-cjk-serif
  ];

  boot.kernelPackages = pkgs.linuxPackages_latest;

  wsl = {
    enable = true;
    defaultUser = "linwhite";
    useWindowsDriver = true;
    wslConf = {
      network.generateResolvConf = false;
      network.generateHosts = false;
    };
  };

  hardware.graphics.extraPackages = [
    (pkgs.runCommand "wsl-nvidia-symlink" {} ''
      mkdir -p $out/lib
      ln -s /usr/lib/wsl/lib/libnvidia-ml.so.1 $out/lib/libnvidia-ml.so
    '')
  ];

  # WSLg has the gui role without the desktop profile that normally enables this.
  services.flatpak.enable = true;
  xdg.portal = {
    enable = true;
    extraPortals = [pkgs.xdg-desktop-portal-gtk];
    config.common.default = ["gtk"];
  };
  programs.nix-ld.enable = true;
  environment.variables = {
    LD_LIBRARY_PATH = "/run/opengl-driver/lib:/usr/lib/wsl/lib";
  };

  networking.proxy.default = "http://127.0.0.1:7897";
  networking.proxy.noProxy = "127.0.0.1,localhost,internal.domain";
  services.resolved = {
    enable = true;
    settings.Resolve.FallbackDNS = ["223.5.5.5"];
  };

  # Required so Home Manager (useUserPackages) xdg-desktop-portal definitions
  # are linked into the system environment.
  environment.pathsToLink = ["/share/applications" "/share/xdg-desktop-portal"];

  time.timeZone = "Asia/Hong_Kong";

  users.users.linwhite = {
    isNormalUser = true;
    extraGroups = ["wheel"];
    packages = with pkgs; [
      tree
    ];
  };

  security.sudo.wheelNeedsPassword = false;
  programs.zsh.enable = true;
  programs.nix-index-database.comma.enable = true;

  # WSL 通过 Windows 节点连接，显式启用 Tailscale。
  my.tailscale.enable = true;

  services.openssh = {
    enable = true;
    ports = [2222];
  };

  system.stateVersion = "25.11";
}
