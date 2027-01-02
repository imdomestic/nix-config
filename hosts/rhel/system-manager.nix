# The files in RHEL's /etc that are ours, and nothing else: packages, units, users and
# sudo itself stay RHEL's. docs/decisions.md#rhel-home
{
  config,
  inputs,
  lib,
  pkgs,
  ...
}: let
  inherit (config.services) openssh;
  operators = lib.filterAttrs (_: u: u.openssh.authorizedKeys.keys != []) config.users.users;

  # NixOS renders /etc/sudoers whole; this is only the rules of *-operator.nix, with
  # RHEL's path for each one that names a program of NixOS.
  sudoRule = rule: let
    command = c:
      if builtins.isString c
      then c
      else lib.concatMapStrings (o: "${o}: ") c.options + c.command;
    onRhel = c: lib.replaceStrings ["/run/current-system/sw/bin/"] ["/usr/bin/"] c;
    commands = map onRhel (lib.filter (c: !lib.any (d: lib.hasInfix d c) ["/run/wrappers/" "/nix/store/"]) (map command rule.commands));
  in
    map (user: "${user} ALL=(ALL:ALL) ${lib.concatStringsSep ", " commands}") rule.users;

  sudoers = pkgs.runCommand "sudoers-operators" {
    text = lib.concatLines (lib.concatMap sudoRule config.security.sudo.extraRules);
    passAsFile = ["text"];
    nativeBuildInputs = [pkgs.buildPackages.sudo];
  } "visudo -cf $textPath && cp $textPath $out";

  sshdValue = v:
    if builtins.isBool v
    then lib.boolToYesNo v
    else v;

  ours =
    {
      # Before RHEL's own files: sshd keeps the first value it reads.
      "ssh/sshd_config.d/00-fleet.conf" = {
        mode = "0600";
        text = ''
          AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/authorized_keys.d/%u ${toString openssh.authorizedKeysFiles}
          ${lib.concatStringsSep "\n" (lib.mapAttrsToList (n: v: "${n} ${sshdValue v}")
              (lib.getAttrs ["KbdInteractiveAuthentication" "PasswordAuthentication" "PermitRootLogin"] openssh.settings))}
        '';
      };
      "sudoers.d/operators" = {
        mode = "0440";
        source = sudoers;
      };
      # The greeter's own auto-brightness, which changed the brightness at every boot.
      "dconf/db/gdm.d/10-no-auto-brightness" = {
        mode = "0644";
        text = ''
          [org/gnome/settings-daemon/plugins/power]
          ambient-enabled=false
        '';
      };
      "modules-load.d/uinput.conf" = {
        mode = "0644";
        text = "uinput\n";
      };
    }
    // lib.mapAttrs' (name: u:
      lib.nameValuePair "ssh/authorized_keys.d/${name}" {
        mode = "0444";
        text = lib.concatLines u.openssh.authorizedKeys.keys;
      })
    operators
    // lib.mapAttrs' (name: _: lib.nameValuePair "keyd/${name}.conf" {mode = "0644";}) config.services.keyd.keyboards;

  # Copies as well, since systemd may not read a unit in /nix/store under SELinux.
  units = lib.mapAttrs' (name: unit:
    lib.nameValuePair "systemd/system/${name}" {
      mode = "0644";
      source = unit.storePath;
    })
  config.build.services;
in {
  imports = [
    "${inputs.nixpkgs}/nixos/modules/services/hardware/keyd.nix"
    ../../system/modules/gaoji-operator.nix
    ../../system/modules/keyd
    ../../system/modules/max-operator.nix
    ../../system/modules/ssh/policy.nix
    ../../system/modules/ssh/server-keys.nix
    ../asahi/keyboard.nix
  ];

  # What keyd.nix sets besides its files.
  options.hardware.uinput.enable = lib.mkEnableOption "uinput";

  config = {
    assertions = [
      {
        assertion = lib.all (f: !f.enable || f.mode != "symlink") (lib.attrValues config.environment.etc);
        message = "rhel: files in /etc have to be copies (set `mode`), SELinux keeps services from reading /nix/store.";
      }
    ];

    system-manager = {
      allowAnyDistro = true;
      linkCurrentSystem = false;
    };

    # The accounts (hank, max, gaoji) are made by hand, with useradd.
    services.userborn.enable = false;
    security.enableWrappers = false;

    environment.etc = lib.mkMerge [
      ours
      units
      {
        "environment.d/10-system-manager.conf".enable = false;
        "profile.d/system-manager-path.sh".enable = false;
        "systemd/system".enable = false;
        # An empty one, though: with none, system-manager runs `systemd-tmpfiles --remove`
        # on all of RHEL's.
        "tmpfiles.d".enable = false;
        "tmpfiles.d/00-system-manager.conf" = {
          mode = "0644";
          text = "# Nothing here. hosts/rhel/system-manager.nix\n";
        };
      }
    ];

    systemd.services = {
      keyd.enable = false; # RHEL's package has it
      system-manager-path.enable = lib.mkForce false;

      # Runs when something here changed. sshd keeps its old settings if the new ones are wrong.
      etc-reload = {
        description = "Enable and reload the services nix-config has a say in";
        restartTriggers = lib.mapAttrsToList (n: _: config.environment.etc.${n}.source) ours;
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = [
            # RHEL's packages, which dnf updates: systemd may not run a program in
            # /nix/store under SELinux either.
            "/usr/bin/systemctl enable --now keyd.service sshd.service tailscaled.service"
            "/usr/bin/dconf update"
            "/usr/bin/keyd reload"
            "/usr/sbin/sshd -t"
            "/usr/bin/systemctl reload sshd.service"
          ];
        };
      };
    };
    systemd.targets.system-manager.wants = ["etc-reload.service"];
  };
}
