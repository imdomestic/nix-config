# The only machine this branch builds: main's nixpkgs dropped x86_64-darwin
# (docs/decisions.md#hackintosh-retired).
_: {
  hosts.hackintosh = {
    system = "x86_64-darwin";
    kind = "darwin";
    inChina = true;
    roles = ["desktop" "gui"];
    pinnedTo = "pin/hackintosh";

    # No ageKey: nothing at this tier reads a sops secret, so main's readers stay as they are.
    users.hank.tier = "interactive";
  };
}
