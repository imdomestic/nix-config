_: {
  # Facts only, for h610's monitoring and bot policy: asahi is built from main.
  hosts.asahi = {
    system = "aarch64-linux";
    kind = "nixos";
    roles = ["server"];
    tsName = "asahi.tail57be15.ts.net";
    maxTier = "interactive";
    users.hank = {};
  };
}
