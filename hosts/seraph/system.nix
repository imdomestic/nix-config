{
  config,
  lib,
  pkgs,
  ...
}: let
  windowsEntry = pkgs.writeText "seraph-windows.conf" config.boot.loader.systemd-boot.extraEntries."windows.conf";
  # 只写内容有变化的文件，新内容落盘后才换名：/boot 是 FAT，写到一半断电会坏掉 Windows 引导
  # （docs/incidents.md#seraph-windows-esp-torn-copy）。
  syncWindowsLoader = pkgs.writeShellApplication {
    name = "seraph-sync-windows-loader";
    runtimeInputs = with pkgs; [coreutils diffutils findutils util-linux];
    text = ''
      install_changed() {
        local source=$1 target=$2
        if [ -f "$target" ] && cmp -s "$source" "$target"; then
          return 0
        fi
        install -d "''${target%/*}"
        cp "$source" "$target.nix-new"
        sync "$target.nix-new"
        mv -f "$target.nix-new" "$target"
        changed=1
      }

      changed=
      mountpoint -q /boot
      mountpoint -q /windows-efi
      windowsBoot=/windows-efi/EFI/Microsoft/Boot
      if [ -f "$windowsBoot/bootmgfw.efi" ]; then
        mv -f "$windowsBoot/bootmgfw.efi" "$windowsBoot/windows.efi"
        sync -f /windows-efi
      fi
      test -s "$windowsBoot/windows.efi"
      windowsFallback=/windows-efi/EFI/Boot
      if [ -f "$windowsFallback/bootx64.efi" ] && cmp -s "$windowsFallback/bootx64.efi" "$windowsBoot/windows.efi"; then
        mv -f "$windowsFallback/bootx64.efi" "$windowsFallback/windows.efi"
        sync -f /windows-efi
      fi
      # systemd-boot 只能读取自己的 ESP；保留重命名绕过固件抢启动项的行为。
      cd /windows-efi/EFI/Microsoft
      find . -type f -print0 > /run/seraph-windows-loader-files
      while IFS= read -r -d "" file; do
        install_changed "$file" "/boot/EFI/Microsoft/''${file#./}"
      done < /run/seraph-windows-loader-files
      rm -f /run/seraph-windows-loader-files
      install_changed ${windowsEntry} /boot/loader/entries/windows.conf
      if [ -n "$changed" ]; then
        sync -f /boot
      fi
    '';
  };
  prepareWindowsLoader = ''
    ${lib.getExe syncWindowsLoader}
  '';
in {
  # 安装、密钥注册及双系统恢复步骤见 docs/runbooks/seraph-secure-boot.md。
  boot.lanzaboote = {
    # 先验证普通 systemd-boot 启动，确认后再启用签名。
    enable = false;
    pkiBundle = "/var/lib/sbctl";
    configurationLimit = 5;
    allowUnsigned = false;
    autoEnrollKeys.enable = false;
    settings.editor = false;
  };
  boot.kernelPackages = pkgs.linuxPackages_latest;
  boot.loader = {
    timeout = 5;
    grub.enable = false;
    # 开启 Lanzaboote 时，它会替代原生 systemd-boot 安装器。
    systemd-boot = {
      enable = !config.boot.lanzaboote.enable;
      editor = false;
      extraInstallCommands = prepareWindowsLoader;
      extraEntries."windows.conf" = ''
        title Windows
        efi /EFI/Microsoft/Boot/windows.efi
        sort-key o_windows
      '';
    };
    efi = {
      canTouchEfiVariables = false;
      efiSysMountPoint = "/boot";
    };
  };

  networking.networkmanager = {
    enable = true;
    settings.main.no-auto-default = "*";
    wifi.powersave = false;
    ensureProfiles = {
      environmentFiles = ["/var/lib/NetworkManager/seraph-wifi.env"];
      profiles."seraph-ethernet" = {
        connection = {
          id = "seraph-ethernet";
          type = "ethernet";
          autoconnect = true;
          autoconnect-priority = 100;
          autoconnect-retries = 0;
          multi-connect = 3;
        };
        ipv4 = {
          method = "auto";
          dhcp-client-id = "mac";
        };
        ipv6.method = "auto";
      };
      profiles."seraph-wifi" = {
        connection = {
          id = "seraph-wifi";
          type = "wifi";
          autoconnect = true;
          autoconnect-retries = 0;
        };
        wifi = {
          mode = "infrastructure";
          ssid = "$INSTALLER_WIFI_SSID";
        };
        wifi-security = {
          key-mgmt = "wpa-psk";
          psk = "$INSTALLER_WIFI_PASSWORD";
        };
        ipv4.method = "auto";
        ipv6.method = "auto";
      };
    };
  };
  # gizmo 上的 wakeonlan 靠它开机；不设的话系统起来后网卡回到 Wake-on: d
  networking.interfaces.enp11s0.wakeOnLan.enable = true;
  networking.nftables.enable = true;
  networking.firewall.interfaces.tailscale0.allowedTCPPorts = [25565];

  nixpkgs.config.allowUnfree = true;

  services = {
    # 根在 bcachefs 上，月度 scrub 校验一遍 checksum（tank、encore 同）。
    bcachefs.autoScrub.enable = true;
    tailscale.extraSetFlags = ["--hostname=${config.networking.hostName}"];
    logind.settings.Login.IdleAction = "ignore";
    avahi = {
      enable = true;
      openFirewall = true;
      settings.publish = {
        disable-publishing = false;
        publish-addresses = true;
        publish-workstation = true;
      };
    };
  };
  systemd.sleep.settings.Sleep = {
    AllowSuspend = false;
    AllowHibernation = false;
    AllowHybridSleep = false;
    AllowSuspendThenHibernate = false;
  };
  systemd.targets = {
    sleep.enable = false;
    suspend.enable = false;
    hibernate.enable = false;
    hybrid-sleep.enable = false;
    suspend-then-hibernate.enable = false;
  };
  # 原生 systemd-boot 模块停用后，由包装器安装其 Windows entry。
  system.build.installBootLoader = lib.mkIf config.boot.lanzaboote.enable (lib.mkForce (pkgs.writeShellScript "seraph-install-bootloader" ''
    set -euo pipefail
    test -s ${lib.escapeShellArg (toString config.boot.lanzaboote.privateKeyFile)}
    test -s ${lib.escapeShellArg (toString config.boot.lanzaboote.publicKeyFile)}
    ${prepareWindowsLoader}
    exec ${config.boot.loader.external.installHook} "$@"
  ''));
  systemd.services."seraph-boot-entries" = {
    description = "Keep Windows boot access in the systemd-boot menu";
    wantedBy = ["multi-user.target"];
    after = ["local-fs.target"];
    unitConfig = {
      ConditionPathIsMountPoint = "/sys/firmware/efi/efivars";
      RequiresMountsFor = ["/boot" "/windows-efi"];
    };
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      StateDirectory = "seraph-boot-entries";
      StateDirectoryMode = "0700";
      UMask = "0077";
    };
    script =
      prepareWindowsLoader
      + ''
        test -s /boot/EFI/BOOT/BOOTX64.EFI
        shopt -s nullglob
        for variable in /sys/firmware/efi/efivars/Boot????-8be4df61-93ca-11d2-aa0d-00e098032b8c; do
          name=''${variable##*/}
          name=''${name%%-*}
          entry="$(${pkgs.efibootmgr}/bin/efibootdump "$name")"
          case "$entry" in
            "$name: "*"Windows Boot Manager HD(1,GPT,d75bbc8d-492f-4250-931e-d2b84cc4982a,"*)
              ${pkgs.coreutils}/bin/cp "$variable" "$STATE_DIRECTORY/$name"
              ${pkgs.efibootmgr}/bin/efibootmgr --bootnum "''${name#Boot}" --delete-bootnum
              ;;
            "$name: "*"UEFI:CD/DVD Drive BBS(129,,0x0)"|"$name: "*"UEFI:Removable Device BBS(130,,0x0)"|"$name: "*"UEFI:Network Device BBS(131,,0x0)")
              ${pkgs.coreutils}/bin/cp "$variable" "$STATE_DIRECTORY/$name"
              ${pkgs.efibootmgr}/bin/efibootmgr --bootnum "''${name#Boot}" --delete-bootnum
              ;;
          esac
        done
      '';
  };

  security.sudo.wheelNeedsPassword = false;
  users.users.linwhite.hashedPasswordFile = "/var/lib/user-passwords/linwhite";
  programs.nix-index-database.comma.enable = true;
  fonts.packages = with pkgs; [
    noto-fonts-cjk-sans
    noto-fonts-cjk-serif
  ];
  environment.systemPackages = with pkgs; [pciutils efibootmgr nvtopPackages.nvidia sbctl];
  time.timeZone = "Asia/Tokyo";
  system.stateVersion = "26.05";
}
