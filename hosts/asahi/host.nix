{inputs, ...}: {
  # NixOS on Asahi, on the same M1 Pro MacBook Pro as the macOS host m1elite:
  # one of the two runs at a time.
  hosts.asahi = {
    system = "aarch64-linux";
    kind = "nixos";
    roles = ["server" "desktop" "gui"];
    tsName = "asahi.tail57be15.ts.net";
    ageKey = "age15mucw66k6pqzag60trapkjqv6psds7f7g83e54cqyfggephnpqxshkzwzs";

    modules = [
      ../../system/modules/fleet-node.nix
      ../../system/modules/home-sync.nix
      ./console.nix
      ./desktop.nix
      ./installer.nix
    ];
    externalModules = [
      inputs.nixos-apple-silicon.nixosModules.apple-silicon-support
      inputs.wayland-scroll-factor.nixosModules.default
    ];

    users.hank.ageKey = "age1t0j72p0e99vd7577cs00x92z4wmf7hu8nrpy8h35rxrg8dnns4ysqknh0k";
  };
}
