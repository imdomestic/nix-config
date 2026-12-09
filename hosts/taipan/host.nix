{inputs, ...}: {
  hosts.taipan = {
    system = "x86_64-linux";
    kind = "nixos";
    roles = ["server" "gpu-compute" "desktop" "gui"];
    tsName = "taipan.inner.imdomestic.com";
    ageKey = "age1qpgrpyp6swk2a2hystwaryaulrvyrtjecmzzjlnjawsn50ckg3fqj8rsaf";
    gpuMonitoring = {
      enable = true;
      uuids = ["GPU-d8ec4dea-3771-68e6-9f8b-11811e47ac9d"];
    };

    clusterControl = {
      enable = true;
      manageableUnits = [
        "tailscaled.service"
        "prometheus-node-exporter.service"
        "llama-swap.service"
        "llama-swap-proxy.service"
        "podman-qwen4.service"
        "nvidia-persistenced.service"
      ];
    };

    modules = [
      ../../system/modules/fleet-node.nix
      ../../system/modules/home-sync.nix
      ./desktop.nix
      ./ninfer-https.nix
    ];

    externalModules = [
      inputs.nix-index-database.nixosModules.default
    ];

    users.hank = {
      ageKey = "age1esxjvsmcrlm7s7dks66mchddga45mdlr595u40862r649vrps4gsaxapnj";
      # 开机就起 user manager，Claude 桌面版不等人登录（home/hank/taipan.nix）。
      nixos.linger = true;
    };
  };
}
