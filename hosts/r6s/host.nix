{
  hosts.r6s = {
    system = "aarch64-linux";
    kind = "nixos";
    inChina = true;
    roles = ["server" "router"];
    tsName = "r6s.inner.imdomestic.com";
    ageKey = "age1spxgjvmk89lxzu56nrssy3hsgkzkc79w9pkncesxdjmugk2t9vus56esfj";
    lanRoutes = ["192.168.22.0/24"];
    clusterControl = {
      enable = true;
      manageableUnits = ["tailscaled.service" "prometheus-node-exporter.service" "xray.service" "dae.service" "hysteria-client.service" "ddns-go.service" "systemd-resolved.service"];
    };
    sshUser = "root";
    maxTier = "interactive";
    modules = [
      ../../system/modules/fleet-node.nix
      ../../system/modules/home-sync.nix
      ../../system/modules/ddns-go
    ];

    externalModules = [
      # inputs.determinate.nixosModule.default
    ];

    users.hank = {};
  };
}
