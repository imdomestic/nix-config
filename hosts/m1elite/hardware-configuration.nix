{
  # Labels given by hand at install time, not by nixos-generate-config.
  fileSystems."/" = {
    device = "/dev/disk/by-label/nixos";
    fsType = "ext4";
  };
  # The ESP the Asahi installer made for this OS; m1n1 finds it by PARTUUID.
  fileSystems."/boot" = {
    device = "/dev/disk/by-label/ASAHIBOOT";
    fsType = "vfat";
    options = ["fmask=0077" "dmask=0077"];
  };
}
