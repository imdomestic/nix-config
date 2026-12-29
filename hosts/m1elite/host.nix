{inputs, ...}: {
  # The old M1 Pro MacBook Pro, running NixOS on Asahi next to a small macOS.
  # tsName, ageKey, fleet-node.nix and home-sync.nix follow once it is installed
  # and has a host key.
  hosts.m1elite = {
    system = "aarch64-linux";
    kind = "nixos";
    roles = ["server"];
    maxTier = "interactive";

    externalModules = [
      inputs.nixos-apple-silicon.nixosModules.apple-silicon-support
    ];

    users.hank = {};
  };
}
