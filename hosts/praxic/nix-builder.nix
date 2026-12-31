# The NixOS inside praxic's OrbStack machine `nix-builder`, which builds the
# Linux derivations (docs/decisions.md#praxic-orbstack-builder). Not part of
# praxic's own system: OrbStack takes it when the machine is made,
#
#   orb create --isolated --cpus 8 nixos:26.11 nix-builder \
#     --config hosts/praxic/nix-builder.nix
#
# and `just darwin praxic` does not update it. To update its nixpkgs:
#
#   orb -m nix-builder -u root nixos-rebuild switch --upgrade
{
  # OrbStack's user, network and SSH; exists only in the machine.
  imports = [/etc/nixos/orbstack-defaults.nix];

  nix = {
    settings = {
      experimental-features = ["nix-command" "flakes"];
      extra-platforms = ["x86_64-linux"]; # Rosetta
    };
    gc = {
      automatic = true;
      options = "--delete-older-than 14d";
    };
  };

  system.stateVersion = "26.11";
}
