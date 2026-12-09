{
  hosts.gizmo = {
    system = "aarch64-linux";
    kind = "nixos";
    roles = ["server" "router"];
    tsName = "gizmo.inner.imdomestic.com";
    ageKey = "age14xddk3hzejcam6pcj9pewv0j6ldwk83l92eqz5zdnh2d0cwwjs2sddh7rq";
    # 这台不是该段的网关,只是段里的 DHCP 客户端;回程靠 tailscale 默认的 SNAT。
    lanRoutes = ["10.1.2.0/24"];
    clusterControl = {
      enable = true;
      manageableUnits = ["tailscaled.service" "prometheus-node-exporter.service" "xray.service" "nginx.service" "ddns-go.service" "systemd-resolved.service"];
    };
    maxTier = "interactive";
    buildOn = "r6s";
    modules = [
      ../../system/modules/fleet-node.nix
      ../../system/modules/ddns-go
      ./cliproxy-https.nix
      ./agy-proxy.nix
      ./llm-usage.nix
      ./hysteria.nix
      ./taipan-qwen-proxy.nix
    ];

    users = {
      nix = {};
      linwhite = {};
      hank = {};
    };
  };
}
