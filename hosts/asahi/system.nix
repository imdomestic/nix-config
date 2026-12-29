{
  inputs,
  lib,
  pkgs,
  ...
}: {
  hardware.asahi = {
    enable = true;
    # Kernel, m1n1 and U-Boot from the nixpkgs nixos-apple-silicon pins: with ours
    # the hashes differ from the cached builds and this machine compiles the kernel.
    # boot.kernelPatches does the same. docs/decisions.md#asahi
    pkgs = lib.mkForce (import inputs.nixos-apple-silicon.inputs.nixpkgs {
      system = "aarch64-linux";
      overlays = [inputs.nixos-apple-silicon.overlays.default];
    });
    overlay = null;
    setupAsahiSound = false;
    avd.enable = false;
  };
  hardware.sensor.iio.enable = false;

  boot.loader = {
    systemd-boot = {
      enable = true;
      # The ESP is 1 GB (./installer.nix), a kernel with its initrd 100 MB.
      configurationLimit = 5;
    };
    efi.canTouchEfiVariables = false;
  };

  networking = {
    useNetworkd = true;
    # iwd: wpa_supplicant cannot do WPA3 on Apple's Broadcom chips.
    wireless.iwd.enable = true;
  };
  systemd.network = {
    wait-online.anyInterface = true;
    networks = {
      "10-wired" = {
        matchConfig = {
          Type = "ether";
          Kind = "!*";
        };
        networkConfig.DHCP = "yes";
        dhcpV4Config.RouteMetric = 100;
      };
      "20-wifi" = {
        matchConfig.Type = "wlan";
        networkConfig.DHCP = "yes";
        dhcpV4Config.RouteMetric = 600;
      };
    };
  };

  # A laptop that stays plugged in with the lid shut.
  services.logind.settings.Login = {
    HandleLidSwitch = "ignore";
    HandleLidSwitchExternalPower = "ignore";
    HandleLidSwitchDocked = "ignore";
  };
  systemd.sleep.settings.Sleep = {
    AllowSuspend = false;
    AllowHibernation = false;
    AllowHybridSleep = false;
    AllowSuspendThenHibernate = false;
  };
  services.udev.extraRules = ''
    SUBSYSTEM=="power_supply", KERNEL=="macsmc-battery", ATTR{charge_control_end_threshold}="80"
  '';

  # The console on the built-in screen.
  hardware.graphics.enable = true;
  services.kmscon = {
    enable = true;
    config = {
      hwaccel = true;
      font-name = "RecMonoSmCasual Nerd Font Mono";
      font-size = 32; # pixels; the panel is 3024x1890
      sb-size = 10000;
    };
  };
  fonts.packages = [
    (pkgs.callPackage ../../pkgs/recursive-mono-cascadia-italic {})
    pkgs.noto-fonts-cjk-sans
  ];

  security.sudo.wheelNeedsPassword = false;
  programs.zsh.enable = true;
  zramSwap.enable = true;
  time.timeZone = "Australia/Sydney";
  system.stateVersion = "26.11";
}
