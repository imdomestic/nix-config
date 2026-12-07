{
  config,
  lib,
  pkgs,
  inputs,
  ...
}: let
  # Tools the kexec-to-main service needs, bundled into one env so the script can
  # reference them by a single store path.
  kexecTools = pkgs.buildEnv {
    name = "kexec-to-main-tools";
    paths = [pkgs.bash pkgs.kexec-tools pkgs.util-linux pkgs.gnused pkgs.findutils];
  };
  kexecToMainScript = pkgs.writeScript "kexec-to-main.sh" ''
    #!/usr/bin/env bash
    set -euo pipefail
    export PATH="${kexecTools}/bin:$PATH"
    # 1. Find the main XBOOTLDR: a vfat partition with loader/entries/nixos-*.conf.
    scan=/tmp/mainboot-scan; mkdir -p "$scan"
    main_dev=""
    for dev in /dev/sd* /dev/nvme*n*p*; do
      [ -b "$dev" ] || continue
      [ "$(blkid -s TYPE -o value "$dev" 2>/dev/null)" = "vfat" ] || continue
      if mount -o ro "$dev" "$scan" 2>/dev/null; then
        if ls "$scan"/loader/entries/nixos-*.conf >/dev/null 2>&1; then
          main_dev="$dev"; umount "$scan"; break
        fi
        umount "$scan" 2>/dev/null || true
      fi
    done
    [ -n "$main_dev" ] || { echo "no main XBOOTLDR found" >&2; exit 1; }
    MB=/mnt/mainboot; mkdir -p "$MB"
    mountpoint -q "$MB" || mount "$main_dev" "$MB"
    # 2. Most recent main nixos entry (exclude windows).
    entry=$(ls -t "$MB"/loader/entries/nixos-*.conf 2>/dev/null | grep -v windows | head -1)
    [ -n "$entry" ] || { echo "no main nixos boot entry in $MB" >&2; exit 1; }
    linux_rel=$(sed -n 's/^linux //p' "$entry")
    initrd_rel=$(sed -n 's/^initrd //p' "$entry")
    options=$(sed -n 's/^options //p' "$entry")
    kernel="$MB/$linux_rel"; initrd="$MB/$initrd_rel"
    [ -f "$kernel" ] || { echo "kernel missing: $kernel" >&2; exit 1; }
    [ -f "$initrd" ] || { echo "initrd missing: $initrd" >&2; exit 1; }
    echo "kexec -> main ($main_dev): $kernel"
    echo "  options: $options"
    kexec -l "$kernel" --append "$options" --initrd "$initrd"
    kexec -e
  '';
in {
  # Do not import an installation-ISO module here: it overrides / with tmpfs and
  # requires /iso + nix-store.squashfs, which caused the bypass boot to enter emergency
  # mode. Select the current kernel explicitly instead.
  boot.kernelPackages = pkgs.linuxPackages_latest;
  # This host is entered only through kexec and has no firmware-visible bootloader.
  boot.loader.grub.enable = lib.mkForce false;
  boot.loader.systemd-boot.enable = lib.mkForce false;
  boot.loader.efi.canTouchEfiVariables = lib.mkForce false;
  system.stateVersion = "26.11";

  # Root on the WD bcachefs disk (whole-disk, label BYPASSROOT).
  fileSystems."/" = {
    device = "UUID=eeb7233a-bd7e-440e-a098-b3750dfbe0da";
    fsType = "bcachefs";
    options = ["noatime"];
  };

  # bcachefs support: latest kernel + its matching out-of-tree module + tools, so
  # this system can create/mount/migrate bcachefs roots (its own and, e.g., seraph's).
  boot.kernelModules = ["bcachefs" "r8169"];
  boot.extraModulePackages = [pkgs.linuxPackages_latest.bcachefs];
  boot.initrd.supportedFilesystems = ["bcachefs"];
  # Explicitly put the bcachefs module INTO the initrd (availableKernelModules =
  # copy into initrd; kernelModules = load it there). extraModulePackages alone only
  # feeds the running system's module tree, not the initrd.
  # Also preload the host's RTL8126 driver (handled by r8169) in case early userspace
  # or recovery access needs Ethernet before the full system reaches multi-user.
  boot.initrd.availableKernelModules = ["bcachefs" "r8169"];
  boot.initrd.kernelModules = ["bcachefs" "r8169"];

  environment.systemPackages = with pkgs; [
    nix
    git
    bcachefs-tools
    kexec-tools
    util-linux
    kubectl
  ];

  networking.hostName = "nixos-bypass";

  # The main host uses NetworkManager on its Realtek Ethernet NIC. Install an
  # explicit DHCP profile and disable NM's implicit default profile, so headless
  # reachability does not depend on auto-profile creation.
  networking.networkmanager = {
    enable = lib.mkForce true;
    settings.main.no-auto-default = "*";
    ensureProfiles.profiles.bypass-ethernet = {
      connection = {
        id = "bypass-ethernet";
        type = "ethernet";
        interface-name = "enp11s0";
        autoconnect = true;
        autoconnect-priority = 100;
        autoconnect-retries = 0;
      };
      ipv4 = {
        method = "auto";
        dhcp-client-id = "mac";
      };
      ipv6.method = "auto";
    };
  };

  # mDNS so the bypass system is reachable as nixos-bypass.local after kexec.
  services.avahi.enable = true;

  services.openssh = {
    enable = true;
    settings = {
      PermitRootLogin = "prohibit-password";
      PasswordAuthentication = false;
    };
  };
  users.users.root.openssh.authorizedKeys.keys = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAVka3wlxrH8v1fFxiTGxd8cnoAtbLyWDrb5xibOtDg4 linwhite@linwhite.top"
  ];

  # kexec back to the MAIN NixOS: a manually-triggered oneshot service.
  #   systemctl start kexec-to-main
  # It discovers the host's XBOOTLDR (a vfat partition carrying nixos boot entries),
  # loads its most-recent entry, and kexecs into it — host-agnostic.
  systemd.services.kexec-to-main = {
    description = "kexec into the main NixOS system (from the main XBOOTLDR)";
    enable = false;
    wantedBy = ["multi-user.target"];
    after = ["local-fs.target"];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = ["${kexecToMainScript}"];
    };
  };
}
