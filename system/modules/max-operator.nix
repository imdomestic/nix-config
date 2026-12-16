{
  config,
  lib,
  pkgs,
  system,
  ...
}: let
  darwin = lib.hasSuffix "darwin" system;
in
  lib.mkMerge [
    (lib.mkIf config.my.host.operators (lib.mkMerge [
      {
        users.users.max = {
          description = "Max fleet operator";
          shell = pkgs.bashInteractive;
          # One key per chat VM that operates the fleet, for sshd once Tailscale SSH is off.
          openssh.authorizedKeys.keys = [
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKd55uvriIrHnD33HL9p5WSFRtOPRhUZ5DvL6Kxb6YUR maxx@c153734"
          ];
          home =
            if darwin
            then "/Users/max"
            else "/home/max";
        };
      }
      (lib.optionalAttrs (!darwin) {
        users.users.max = {
          isNormalUser = true;
          group = "max";
          createHome = true;
          hashedPassword = "!";
          extraGroups = [];
        };
        users.groups.max = {};
        security.sudo.extraRules = [
          {
            users = ["max"];
            commands = [
              {
                command = "ALL";
                options = ["NOPASSWD"];
              }
            ];
          }
        ];
      })
      (lib.optionalAttrs darwin {
        users.users.max = {
          uid = 550;
          createHome = true;
        };
        security.sudo.extraConfig = "max ALL=(ALL) NOPASSWD: ALL\n";
      })
    ]))
    # Listed even with operators off: nix-darwin deletes a known user the config
    # no longer declares, so an account an earlier generation made goes away.
    (lib.optionalAttrs darwin {
      users.knownUsers = ["max"];
    })
  ]
