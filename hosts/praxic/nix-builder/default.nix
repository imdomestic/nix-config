# The NixOS in praxic's OrbStack machine `nix-builder`, which builds the Linux
# derivations (docs/decisions.md#praxic-orbstack-builder). An output of its own,
# not a registry host; `just darwin praxic` does not update it, this does:
#
#   just orb-builder
#
# To make the machine again: orb delete nix-builder, then
#
#   orb create --isolated --cpus 8 nixos:26.11 nix-builder && just orb-builder
{
  # Copies of what OrbStack 2.3.2 puts in the machine's /etc/nixos, only
  # reformatted: user, network, SSH, Rosetta. `just orb-builder` shows when
  # OrbStack's own have changed; don't edit them, override here.
  imports = [./orbstack-defaults.nix];

  nix.gc = {
    automatic = true;
    options = "--delete-older-than 14d";
  };

  # An isolated machine may not mount debugfs; the failed unit makes the first
  # switch of a new machine exit 4.
  systemd.suppressedSystemUnits = ["sys-kernel-debug.mount"];

  system.stateVersion = "26.11";
}
