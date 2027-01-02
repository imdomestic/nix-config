let
  # One btrfs that RHEL (hosts/rhel) has its own subvolumes in: the free space is shared,
  # and so is /nix, as only one of the two runs at a time. docs/decisions.md#asahi-btrfs
  subvolume = name: {
    device = "/dev/disk/by-label/linux";
    fsType = "btrfs";
    options = ["subvol=${name}" "compress=zstd:1"];
  };
in {
  fileSystems."/" = subvolume "@nixos";
  fileSystems."/home" = subvolume "@nixos-home";
  fileSystems."/nix" = subvolume "@nix";
  # The ESP the Asahi installer made for this OS; m1n1 finds it by PARTUUID.
  fileSystems."/boot" = {
    device = "/dev/disk/by-label/ASAHI-NIXOS";
    fsType = "vfat";
    options = ["fmask=0077" "dmask=0077"];
  };
}
