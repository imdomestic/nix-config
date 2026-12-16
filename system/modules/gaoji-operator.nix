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
        users.users.gaoji = {
          description = "gaoji fleet operator (ssh from the gaoji-ops node)";
          shell = pkgs.bashInteractive;
          # The operations sandbox's key, for sshd once Tailscale SSH is off.
          openssh.authorizedKeys.keys = [
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGZ6Qao37IFEQDMYhOHot6L5FSmYJFNuiyuBYP5qKDvc gaoji@gaoji-sandbox"
          ];
          home =
            if darwin
            then "/Users/gaoji"
            else "/home/gaoji";
        };
      }
      (lib.optionalAttrs (!darwin) {
        users.users.gaoji = {
          isNormalUser = true;
          group = "gaoji";
          createHome = true;
          hashedPassword = "!";
          extraGroups = [];
        };
        users.groups.gaoji = {};
        security.sudo.extraRules = [
          {
            users = ["gaoji"];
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
        users.users.gaoji = {
          uid = 551;
          createHome = true;
        };
        security.sudo.extraConfig = "gaoji ALL=(ALL) NOPASSWD: ALL\n";
      })
    ]))
    # Listed even with operators off: nix-darwin deletes a known user the config
    # no longer declares, so an account an earlier generation made goes away.
    (lib.optionalAttrs darwin {
      users.knownUsers = ["gaoji"];
    })
  ]
