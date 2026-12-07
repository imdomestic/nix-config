{inputs, ...}: {
  hosts.bypass = {
    system = "x86_64-linux";
    kind = "nixos";
    roles = ["server"];
    ageKey = "age1f6suumsw5f3e5sqf46j63kmympqk0anexjvuwsg7uh02wxnkwymqmkj32v";
    modules = [./bypass.nix];
  };
}
