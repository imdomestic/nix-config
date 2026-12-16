# nix.gc runs as root, and nix-collect-garbage expires only root's profiles
# and /nix/var/nix/profiles: every account's Home Manager, `profile` and
# deploy-rs `home-<account>` generations in ~/.local/state stay roots forever.
# Expire them before each GC with the same age as the system's
# (docs/incidents.md#gizmo-home-generations).
{
  config,
  lib,
  pkgs,
  ...
}: let
  accounts = lib.filterAttrs (_: u: u.isNormalUser) config.users.users;
  maxAge = lib.removePrefix "--delete-older-than " config.nix.gc.options;
in {
  assertions = [
    {
      assertion = lib.hasPrefix "--delete-older-than " config.nix.gc.options;
      message = "nix-gc-homes.nix takes its age from nix.gc.options' --delete-older-than.";
    }
  ];

  systemd.services.nix-gc.preStart = lib.mkIf config.nix.gc.automatic ''
    expire() {
      local user=$1 dir=$2 p
      [[ -d $dir ]] || return 0
      for p in "$dir"/*; do
        # A profile is the link without a generation number.
        [[ -L $p && $p != *-link ]] || continue
        ${pkgs.util-linux}/bin/runuser -u "$user" -- \
          ${config.nix.package}/bin/nix-env --profile "$p" --delete-generations ${lib.escapeShellArg maxAge} \
          || echo "nix-gc: could not expire $p" >&2
      done
    }
    ${lib.concatMapStrings (u: ''
      expire ${lib.escapeShellArgs [u.name "${u.home}/.local/state/nix/profiles"]}
      expire ${lib.escapeShellArgs [u.name "/nix/var/nix/profiles/per-user/${u.name}"]}
    '') (lib.attrValues accounts)}
  '';
}
