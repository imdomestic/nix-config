{
  config,
  lib,
  modulesPath,
  ...
}: {
  imports = [
    (modulesPath + "/installer/scan/not-detected.nix")
  ];

  boot.initrd.availableKernelModules = ["xhci_pci" "thunderbolt" "nvme" "usbhid" "usb_storage" "sd_mod" "rtsx_pci_sdmmc"];
  boot.initrd.kernelModules = [];
  boot.kernelModules = ["kvm-intel"];
  boot.extraModulePackages = [];

  # 根在 nvme0n1p5 的单 target bcachefs 上(由 ext4 原位重建)。
  # 必须写 UUID= 形式:mount.bcachefs 靠它扫成员设备(tank/h310 同模式)。
  # UUID 是占位符,mkfs.bcachefs 之后回填真实值。
  fileSystems."/" = {
    device = "UUID=00000000-0000-0000-0000-000000000000";
    fsType = "bcachefs";
    options = ["noatime"];
  };

  fileSystems."/boot" = {
    device = "/dev/disk/by-uuid/4519-E12D";
    fsType = "vfat";
    options = ["fmask=0077" "dmask=0077"];
  };

  swapDevices = [];

  fileSystems."/efi" = {
    device = "/dev/disk/by-uuid/6219-21FA";
    fsType = "vfat";
    options = ["fmask=0077" "dmask=0077"];
  };

  nixpkgs.hostPlatform = lib.mkDefault "x86_64-linux";
  hardware.cpu.intel.updateMicrocode = lib.mkDefault config.hardware.enableRedistributableFirmware;
}
