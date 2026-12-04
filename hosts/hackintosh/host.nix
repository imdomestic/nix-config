# Only the registry entry: main's nixpkgs dropped x86_64-darwin, so the machine's
# whole configuration lives on its branch (docs/decisions.md#hackintosh-retired).
_: {
  hosts.hackintosh = {
    system = "x86_64-darwin";
    kind = "darwin";
    inChina = true;
    pinnedTo = "pin/hackintosh";
  };
}
