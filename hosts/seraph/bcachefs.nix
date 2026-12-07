{pkgs, ...}: let
  # Latest kernel + its matching bcachefs module (keeps them version-aligned for the
  # in-place root migration and booting from bcachefs).
  kpkgs = pkgs.linuxPackages_latest;
in {
  # bcachefs support: needed for the in-place root migration (ext4 -> bcachefs) and
  # for booting from a bcachefs root. The out-of-tree module + initrd support let the
  # system mount/create bcachefs filesystems.
  boot.kernelPackages = kpkgs;
  boot.extraModulePackages = [kpkgs.bcachefs];
  boot.initrd.supportedFilesystems = ["bcachefs"];
  services.bcachefs.autoScrub.enable = true;
}
