{inputs, ...}: {
  hosts.kenneth = {
    system = "aarch64-darwin";
    kind = "darwin";
    inChina = true;
    # Kenneth's own Mac: no bot gets a passwordless-sudo account here.
    operators = false;
    roles = ["desktop" "gui"];

    externalModules = [
      inputs.nix-index-database.darwinModules.nix-index
      inputs.determinate.darwinModules.default
    ];

    users.kenneth = {};
  };
}
