{config, ...}: {
  imports = [
    ../../system/modules/nerdfonts
    ./vault-backup.nix
  ];
  my.fonts.cascadiaItalic = true;
  system.stateVersion = 5;

  system.defaults = {
    dock.autohide = true;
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

  nix.enable = false;
  nixpkgs.hostPlatform = "aarch64-darwin";

  networking.computerName = config.my.host.name;
  networking.localHostName = config.my.host.name;
  system.defaults.smb.NetBIOSName = config.my.host.name;
  system.primaryUser = "hank";

  homebrew = {
    enable = true;
    global.brewfile = true;
    casks = [
      "orbstack"
      # "cherry-studio"
      "equinox"
    ];
  };

  programs.nix-index-database.comma.enable = true;

  security.pam.services.sudo_local = {
    touchIdAuth = true;
    reattach = true; # 在 tmux/screen 里也能用 Touch ID
  };

  determinateNix = {
    enable = true;

    # Linux builds go to a NixOS machine in OrbStack, not to the Native Linux
    # Builder's 1-vCPU VM per derivation (docs/decisions.md#praxic-orbstack-builder).
    # OrbStack has to be running; the machine starts when something connects.
    determinateNixd.builder.state = "disabled";
    distributedBuilds = true;
    buildMachines = [
      {
        hostName = "orb-nix-builder"; # the ssh_config host below
        protocol = "ssh-ng";
        systems = ["aarch64-linux" "x86_64-linux"];
        supportedFeatures = ["benchmark" "big-parallel"]; # no /dev/kvm in OrbStack
        maxJobs = 8; # the machine's CPUs
      }
    ];

    # The registry pins and the nix.conf settings both arrive from
    # system/modules/nix-settings.nix, which routes them here rather than to
    # `nix.registry` / `nix.settings` once Determinate is in charge. Only what is
    # genuinely specific to this machine belongs below.
    customSettings = {
      cores = 0;
      eval-cores = 0;
      builders-use-substitutes = true;

      # /nix is an explicitly case-sensitive APFS volume. Leaving Darwin's
      # default case hack enabled rewrites colliding Linux paths such as
      # ncurses' terminfo/l to l~nix~case~hack~1. Determinate's external Linux
      # builder then sees the rewritten store and cannot assemble an initrd
      # that references the real terminfo/l path.
      use-case-hack = false;
    };
  };

  # OrbStack's own SSH server, which runs as hank; the daemon connects as root.
  environment.etc."ssh/ssh_config.d/100-orb-nix-builder.conf".text = ''
    Host orb-nix-builder
      HostName 127.0.0.1
      Port 32222
      User root@nix-builder
      IdentityFile /Users/hank/.orbstack/ssh/id_ed25519
      IdentitiesOnly yes
      HostKeyAlias orb-nix-builder
      StrictHostKeyChecking accept-new
  '';
}
