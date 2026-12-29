{inputs, ...}: {
  # NixOS on Asahi, on the same M1 Pro MacBook Pro as the macOS host m1elite:
  # one of the two runs at a time.
  # tsName, ageKey, fleet-node.nix and home-sync.nix follow once it is installed
  # and has a host key.
  hosts.asahi = {
    system = "aarch64-linux";
    kind = "nixos";
    roles = ["server"];
    maxTier = "interactive";

    modules = [./installer.nix];
    externalModules = [
      inputs.nixos-apple-silicon.nixosModules.apple-silicon-support
    ];

    users.hank = {};
  };
}
