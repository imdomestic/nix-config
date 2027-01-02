# asahi as an OS package for the Asahi installer, which writes it to the disk from
# macOS: no USB stick. system.build.asahiInstaller holds asahi.zip and the
# installer_data.json that describes it; docs/runbooks/asahi-install.md.
{
  extendModules,
  lib,
  pkgs,
  ...
}: let
  # What only the first boot needs. The next nixos-rebuild leaves it behind.
  firstBoot = {config, ...}: {
    # The image is one ext4; docs/decisions.md#asahi-btrfs is done by hand afterwards.
    fileSystems = lib.mkForce {
      "/" = {
        device = "/dev/disk/by-label/nixos";
        fsType = "ext4";
        autoResize = true;
      };
      "/boot" = {
        device = "/dev/disk/by-label/ASAHI-NIXOS";
        fsType = "vfat";
        options = ["fmask=0077" "dmask=0077"];
      };
    };

    boot.postBootCommands = ''
      if [ -f /nix-path-registration ]; then
        set -euo pipefail
        ${config.nix.package.out}/bin/nix-store --load-db < /nix-path-registration
        touch /etc/NIXOS
        ${config.nix.package.out}/bin/nix-env -p /nix/var/nix/profiles/system --set /run/current-system
        rm -f /nix-path-registration
      fi
    '';

    # install.sh leaves the Wi-Fi password on the ESP as a NetworkManager profile.
    systemd.services.wifi-from-esp = {
      wantedBy = ["multi-user.target"];
      before = ["NetworkManager.service"];
      requiredBy = ["NetworkManager.service"];
      unitConfig.RequiresMountsFor = ["/boot" "/etc/NetworkManager"];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        profiles=/etc/NetworkManager/system-connections
        install -d -m 700 $profiles
        if [ -f /boot/wifi/wifi.nmconnection ]; then
          install -m 600 /boot/wifi/wifi.nmconnection $profiles/
        fi
        rm -rf /boot/wifi
      '';
    };

    # No account has a password: without this a machine that is not on the network
    # cannot be logged in to at all.
    services.getty.autologinUser = "root";
  };

  inherit ((extendModules {modules = [firstBoot];}).config.system.build) toplevel m1n1;

  rootImage = pkgs.callPackage "${pkgs.path}/nixos/lib/make-ext4-fs.nix" {
    storePaths = [toplevel];
    volumeLabel = "nixos";
  };

  description = {
    name = "NixOS (asahi)";
    default_os_name = "NixOS";
    boot_object = "m1n1.bin";
    next_object = "m1n1/boot.bin";
    package = "asahi.zip";
    supported_fw = ["13.5"];
    partitions = [
      {
        # The FAT label is the first 11 characters of "<name> - <OS name>";
        # hardware-configuration.nix mounts /boot by it.
        name = "ASAHI-NIXOS";
        type = "EFI";
        size = "1073741824B";
        format = "fat";
        copy_firmware = true;
        copy_installer_data = true;
        source = "esp";
      }
      {
        name = "Root";
        type = "Linux";
        size = "@rootSize@B";
        expand = true;
        image = "root.img";
      }
    ];
  };
in {
  system.build.asahiInstaller =
    pkgs.runCommand "asahi-installer" {
      nativeBuildInputs = [pkgs.zip];
      installerData = builtins.toJSON {os_list = [description];};
      passAsFile = ["installerData"];
    } ''
      mkdir -p esp/EFI/{BOOT,systemd,nixos} esp/loader/entries esp/m1n1 $out/os
      cp ${pkgs.systemd}/lib/systemd/boot/efi/systemd-bootaa64.efi esp/EFI/BOOT/BOOTAA64.EFI
      cp ${pkgs.systemd}/lib/systemd/boot/efi/systemd-bootaa64.efi esp/EFI/systemd/
      cp ${m1n1} esp/m1n1/boot.bin
      cp ${toplevel}/kernel esp/EFI/nixos/kernel.efi
      cp ${toplevel}/initrd esp/EFI/nixos/initrd.efi
      cat > esp/loader/loader.conf <<EOF
      timeout 5
      default nixos-generation-1.conf
      EOF
      cat > esp/loader/entries/nixos-generation-1.conf <<EOF
      title NixOS
      version Generation 1, installer image
      linux /EFI/nixos/kernel.efi
      initrd /EFI/nixos/initrd.efi
      options init=${toplevel}/init $(cat ${toplevel}/kernel-params)
      EOF
      ln -s ${rootImage} root.img
      zip -r -1 $out/os/asahi.zip esp root.img
      substitute $installerDataPath $out/installer_data.json \
        --replace-fail @rootSize@ "$(stat -L -c %s ${rootImage})"
      ln -s ${toplevel} $out/toplevel
    '';
}
