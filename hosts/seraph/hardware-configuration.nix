{
  config,
  lib,
  modulesPath,
  ...
}: {
  imports = [(modulesPath + "/installer/scan/not-detected.nix")];

  boot.initrd.availableKernelModules = ["nvme" "xhci_pci" "ahci" "usb_storage" "usbhid" "sd_mod"];
  boot.kernelModules = ["kvm-amd"];

  # 必须写 UUID= 形式：mount.bcachefs 靠它扫成员设备（tank、h310、encore 同）。
  fileSystems."/" = {
    device = "UUID=a97d74ba-17f1-4cb3-b182-00734ea591be";
    fsType = "bcachefs";
    options = ["noatime"];
  };
  fileSystems."/boot" = {
    device = "/dev/disk/by-uuid/8DC1-C232";
    fsType = "vfat";
    options = ["fmask=0077" "dmask=0077"];
  };
  fileSystems."/windows-efi" = {
    device = "/dev/disk/by-uuid/8C8A-383D";
    fsType = "vfat";
    options = ["fmask=0077" "dmask=0077"];
  };
  swapDevices = [];

  nixpkgs.hostPlatform = lib.mkDefault "x86_64-linux";
  hardware.cpu.amd.updateMicrocode = lib.mkDefault config.hardware.enableRedistributableFirmware;
}
