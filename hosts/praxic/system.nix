{
  config,
  pkgs,
  ...
}: {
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

    # Linux builds go to one long-lived VM over ssh-ng, not to the Native Linux
    # Builder's 1-vCPU VM per derivation, set up one at a time
    # (docs/decisions.md#praxic-linux-builder). Enabling it also turns the
    # native builder off and sets builders-use-substitutes.
    nixosVmBasedLinuxBuilder = {
      enable = true;
      # Virtualization.framework instead of QEMU: x86_64-linux through Rosetta,
      # and the only way to a guest /dev/kvm.
      package = pkgs.darwin.linux-builder-vz;
      systems = ["aarch64-linux" "x86_64-linux"];
      supportedFeatures = ["kvm" "nixos-test" "benchmark" "big-parallel"];
      config = {config, ...}: {
        virtualisation = {
          cores = 8; # also the builder's maxJobs
          darwin-builder = {
            memorySize = 16 * 1024; # MiB
            diskSize = 100 * 1024; # MiB
          };
          # Guest at EL2 for a real /dev/kvm, so NixOS tests run on it (M3+).
          vz.nestedVirtualization = true;
        };

        # The builder's own system is in a read-only image that a switch
        # replaces, while the Nix database is on the data disk and keeps the
        # old image's paths as valid: a build that needs one fails with
        # "getting attributes of path … No such file". So before the daemon
        # is up, forget those and what refers to them; the Mac's store and
        # the caches have them (docs/decisions.md#praxic-builder-stale-paths).
        systemd.services.register-nix-paths.postStart = let
          nix = "${config.nix.package}/bin";
        in ''
          stale=$(${nix}/nix --extra-experimental-features nix-command path-info --all |
            while read -r path; do
              [ -e "$path" ] || [ -L "$path" ] || echo "$path"
            done)
          [ -n "$stale" ] || exit 0
          echo "forgetting $(wc -l <<< "$stale") store paths that a former image had"
          ${nix}/nix-store --delete $(${nix}/nix-store --query --referrers-closure $stale | sort -u)
        '';
      };
    };

    # The registry pins and the nix.conf settings both arrive from
    # system/modules/nix-settings.nix, which routes them here rather than to
    # `nix.registry` / `nix.settings` once Determinate is in charge. Only what is
    # genuinely specific to this machine belongs below.
    customSettings = {
      cores = 0;
      eval-cores = 0;

      # /nix is an explicitly case-sensitive APFS volume. Leaving Darwin's
      # default case hack enabled rewrites colliding Linux paths such as
      # ncurses' terminfo/l to l~nix~case~hack~1. Determinate's external Linux
      # builder then sees the rewritten store and cannot assemble an initrd
      # that references the real terminfo/l path.
      use-case-hack = false;
    };
  };
}
