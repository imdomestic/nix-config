{
  # RHEL 10 on the same M1 Pro MacBook Pro as asahi and m1elite: one of the three runs at
  # a time. The system is RHEL's own, only the home is ours. docs/decisions.md#rhel-home
  hosts.rhel = {
    system = "aarch64-linux";
    kind = "home";
    roles = ["desktop" "gui"];

    # Not dev: its secrets need an SSH key this system doesn't have.
    users.hank.tier = "interactive";
  };
}
