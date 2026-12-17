{
  inputs,
  pkgs,
  config,
  ...
}: {
  imports = [
    ../../system/modules/nerdfonts
    ../../system/modules/linwhite-smb/darwin.nix
    ../../system/modules/lidguard
  ];
  system.stateVersion = 5;

  fonts.packages = with pkgs; [
    noto-fonts-cjk-sans
    noto-fonts-cjk-serif
  ];

  services.lidguard.enable = true;

  system.defaults = {
    dock.autohide = false;
    dock.mru-spaces = false;
    dock.wvous-tl-corner = 5;
    dock.wvous-bl-corner = 14;
    dock.orientation = "bottom";
    dock.magnification = false;
    dock.scroll-to-open = true;
    dock.tilesize = 48;
    finder.AppleShowAllExtensions = true;
    finder.FXPreferredViewStyle = "clmv";
    screencapture.location = "~/Pictures/screenshots";
    screensaver.askForPasswordDelay = 10;
  };

  nixpkgs.hostPlatform = "aarch64-darwin";

  networking.computerName = config.my.host.name;
  networking.localHostName = config.my.host.name;
  system.primaryUser = "linwhite";

  homebrew = {
    enable = true;
    caskArgs.no_quarantine = true;
    global.brewfile = true;
    taps = ["teddychan/tap"];
    casks = [
      "moonlight"
      "aldente"
      # Ice 本体在 macOS 27 上找不到菜单栏图标；ice-2 是为 27 重写的分支。
      "teddychan/tap/ice-2"
    ];
  };

  security.pam.services.sudo_local = {
    touchIdAuth = true;
    reattach = true; # 在 tmux/screen 里也能用 Touch ID
  };

  # Nix here is Determinate's, so nix-darwin must not manage it. Without the
  # module below that left nix.conf and the flake registry unmanaged entirely:
  # `nix.enable = false` drops every `nix.settings` definition on the floor and
  # nothing else was picking them up.
  nix.enable = false;

  determinateNix.enable = true;
}
