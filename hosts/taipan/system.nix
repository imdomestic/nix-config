{
  config,
  pkgs,
  ...
}: {
  imports = [
    ../../system/modules/llama-swap-gateway.nix
    ../../system/modules/qwen4-ninfer.nix
    ../../system/modules/gemma4-ninfer-all.nix
    ../../system/modules/muse-glimmer
    ../../system/modules/muse-glimmer-ninfer-all.nix
  ];

  boot = {
    kernelPackages = pkgs.linuxPackages_latest;
    loader = {
      systemd-boot = {
        enable = true;
        xbootldrMountPoint = "/boot";
      };
      efi = {
        # WSL cannot write firmware variables; the disk-local fallback loader
        # also keeps this installation independent from Windows Boot Manager.
        canTouchEfiVariables = false;
        efiSysMountPoint = "/efi";
      };
    };
  };

  # Compressed RAM first, then disk. The inference engines' pinned host
  # memory stays resident either way; this is for everything else.
  zramSwap = {
    enable = true;
    memoryPercent = 25;
    priority = 100;
  };
  swapDevices = [
    {
      device = "/var/lib/swapfile";
      size = 16 * 1024;
      priority = 10;
    }
  ];

  networking = {
    networkmanager.enable = false;
    useDHCP = false;
    useNetworkd = true;
    nftables.enable = true;
  };
  systemd.network = {
    enable = true;
    networks."10-wired" = {
      matchConfig.Type = "ether";
      networkConfig = {
        DHCP = "yes";
        IPv6AcceptRA = true;
      };
      linkConfig.RequiredForOnline = "routable";
    };
  };

  hardware = {
    graphics.enable = true;
    nvidia = {
      modesetting.enable = true;
      powerManagement.enable = false;
      open = true;
      nvidiaSettings = false;
      nvidiaPersistenced = true;
    };
    nvidia-container-toolkit.enable = true;
  };
  services.xserver.videoDrivers = ["nvidia"];
  nixpkgs.config.allowUnfree = true;

  services.llamaSwapGateway.enable = true;

  # The native node receives its own Tailscale identity on first boot. The
  # inference gateway discovers that address at runtime and binds only to it.
  services.tailscale.extraSetFlags = ["--hostname=${config.networking.hostName}"];

  services.openssh.enable = true;
  security.sudo.wheelNeedsPassword = false;
  programs = {
    zsh.enable = true;
    nix-index-database.comma.enable = true;
  };

  environment.systemPackages = with pkgs; [
    pciutils
    nvtopPackages.nvidia
    btop-cuda
  ];

  time.timeZone = "Asia/Hong_Kong";
  system.stateVersion = "26.05";
}
