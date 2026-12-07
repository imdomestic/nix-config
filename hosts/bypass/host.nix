{inputs, ...}: {
  hosts.bypass = {
    system = "x86_64-linux";
    kind = "nixos";
    roles = ["server"];
    modules = [./bypass.nix];
  };
}
