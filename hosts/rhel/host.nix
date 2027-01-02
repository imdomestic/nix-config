{
  # RHEL 10 on the same M1 Pro MacBook Pro as asahi and m1elite: one of the three runs at
  # a time. The system is RHEL's own; ours are the home and a few files in /etc
  # (./system-manager.nix). docs/decisions.md#rhel-home
  hosts.rhel = {
    system = "aarch64-linux";
    kind = "home";
    roles = ["desktop" "gui"];
    operators = true;
    systemManager.enable = true;

    users.hank.ageKey = "age1ut36ngh5a44s77wmpseqwy7rfe8zfpxcc3muvlr2xh2zrvnmgpqqzp8et2";
  };
}
