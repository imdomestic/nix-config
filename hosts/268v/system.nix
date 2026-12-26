{
  config,
  pkgs,
  ...
}: {
  boot = {
    kernelPackages = pkgs.linuxPackages_latest;
    # Intel hybrid EAS requires passive intel_pstate with schedutil.
    kernelParams = ["intel_pstate=passive"];
    loader = {
      efi = {
        canTouchEfiVariables = true;
        efiSysMountPoint = "/efi";
      };
      # Keep kernels on XBOOTLDR; the Windows ESP is only 300 MiB.
      systemd-boot = {
        enable = true;
        # The native-resolution firmware console is unreadably small on the HiDPI panel.
        consoleMode = "0";
        xbootldrMountPoint = "/boot";
      };
    };
  };

  networking.networkmanager.enable = true;
  hardware = {
    enableRedistributableFirmware = true;
    graphics.enable = true;
    bluetooth.enable = true;
  };
  services = {
    fstrim.enable = true;
    # BIOS and other firmware updates come from LVFS.
    fwupd.enable = true;
  };
  zramSwap.enable = true;
  powerManagement = {
    enable = true;
    cpuFreqGovernor = "schedutil";
  };

  security.sudo-rs = {
    enable = true;
    # Preserve the shared max operator rule when replacing sudo.
    extraRules = config.security.sudo.extraRules;
  };

  programs = {
    zsh.enable = true;
    nix-index-database.comma.enable = true;
  };
  environment.systemPackages = with pkgs; [git pciutils usbutils vim];
  time.timeZone = "Asia/Shanghai";
  i18n.defaultLocale = "en_US.UTF-8";

  my = {
    tailscale.enable = true;
  };
  system.stateVersion = "26.05";
}
