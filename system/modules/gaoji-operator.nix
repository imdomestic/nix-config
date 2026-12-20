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
          # gaoji's operations key: it stays on tank in an agent the operations
          # containers use but cannot read, and works only from the gaojiops node.
          openssh.authorizedKeys.keys = [
            ''from="100.64.0.10" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB7zimAFrYzDhpDrdAsC7Ol4y8Qrce0ohU9xRorS/Fsx gaoji-ops@tank''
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
            # sudoers takes the last match, so the refusals follow ALL. They stop
            # gaoji's patrols remounting /nix/store writable; they are no boundary,
            # since a root shell still mounts.
            commands =
              [
                {
                  command = "ALL";
                  options = ["NOPASSWD"];
                }
              ]
              ++ lib.concatMap (dir: ["!${dir}/mount" "!${dir}/umount"]) [
                "/run/wrappers/bin"
                "/run/current-system/sw/bin"
                "/nix/store/*/bin"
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
