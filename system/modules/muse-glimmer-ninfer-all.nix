# Muse Glimmer 1.5 30B with OpenUncensored's runtime ablation, on NInfer-all (iamwavecut's
# fork), behind the llama-swap gateway beside the vLLM Muse, loaded one at a time.
# Artifact, settings and measurements: docs/incidents.md#taipan-muse-glimmer-uncensored.
{
  config,
  lib,
  pkgs,
  ...
}: let
  model = "muse-glimmer-1.5-30b-uncensored";
  port = 8106;
  context = 524288;
  stateDirectory = "/var/lib/muse-glimmer-uncensored";
  artifact = "Muse-Glimmer-1.5-30B-Uncensored-NVFP4-ninferall-v4.ninfer";
  # cuda13.4 is the build with sm_120a; pinned to the 2026-12-23.1 release's commit.
  image = "ghcr.io/iamwavecut/ninfer-all:cuda13.4-5886daa488ae@sha256:b607948d63bea38e8208c5a64c4c3916a266db93c04d4c17894ad9df35e46534";

  serveConfig = (pkgs.formats.json {}).generate "${model}.json" {
    model = "/models/${artifact}";
    model-id = model;
    host = "127.0.0.1";
    inherit port;
    max-context = context;
    max-concurrency = 2;
    # One pool both lanes share, as vLLM's: 2200 MiB holds one 524K request (1976 MiB) and
    # keeps the vision tower on the device. Without it each lane reserves a full window.
    kv-page-budget = 2200;
    # The 4-bit format the model was trained against; sk4v4 prefills 200K in twice the time.
    kv-dtype = "nvfp4";
    # The default became 1024 in 2026-12-23.1: 700 MiB more workspace leaves 88 MiB free
    # and the first image ran cuBLAS out of memory; 512 prefills 425K only 7% slower.
    prefill-chunk = 512;
    spec = "dflash2";
    draft-tokens = 15;
    vision = true;
    # Conversations pushed off the device wait here and come back without a prefill.
    host-cache-mib = 12288;
  };

  runner = pkgs.writeShellApplication {
    name = "run-muse-glimmer-uncensored";
    runtimeInputs = [pkgs.coreutils pkgs.systemd];
    text = ''
      # shellcheck disable=SC2329 # The trap invokes this function indirectly.
      cleanup() {
        systemctl stop podman-muse-glimmer-uncensored.service || true
      }
      trap cleanup EXIT INT TERM
      systemctl start podman-muse-glimmer-uncensored.service
      while systemctl is-active --quiet podman-muse-glimmer-uncensored.service; do
        sleep 1
      done
      exit 1
    '';
  };
in {
  assertions = [
    {
      assertion = config.services.llamaSwapGateway.enable;
      message = "Muse Glimmer Uncensored is served through the llama-swap gateway.";
    }
  ];

  virtualisation.oci-containers.containers.muse-glimmer-uncensored = {
    inherit image;
    autoStart = false;
    volumes = [
      "${stateDirectory}/models:/models:ro"
      # The device profile measured on first start.
      "${stateDirectory}/cache:/cache"
      "${serveConfig}:/config.json:ro"
    ];
    cmd = ["serve" "--config" "/config.json"];
    extraOptions = [
      "--device=nvidia.com/gpu=all"
      "--network=host"
      "--ipc=host"
      # The host cache is pinned memory.
      "--ulimit=memlock=-1:-1"
    ];
  };

  systemd.tmpfiles.rules = [
    "d ${stateDirectory}/models 0755 root root -"
    "d ${stateDirectory}/cache 0755 root root -"
  ];

  systemd.services = {
    # Pulled ahead of time, so llama-swap's health-check timeout doesn't cover a download.
    muse-glimmer-uncensored-image-pull = {
      description = "Pull the NInfer-all image for Muse Glimmer Uncensored";
      after = ["network-online.target"];
      wants = ["network-online.target"];
      wantedBy = ["multi-user.target"];
      path = [pkgs.podman];
      script = ''
        podman image exists ${lib.escapeShellArg image} || podman pull ${lib.escapeShellArg image}
      '';
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
    };
    podman-muse-glimmer-uncensored = {
      after = ["network-online.target" "nvidia-container-toolkit-cdi-generator.service" "muse-glimmer-uncensored-image-pull.service"];
      requires = ["nvidia-container-toolkit-cdi-generator.service" "muse-glimmer-uncensored-image-pull.service"];
      serviceConfig.ExecStartPre = "${pkgs.coreutils}/bin/test -r ${stateDirectory}/models/${artifact}";
    };
  };

  services.llama-swap.settings.models.${model} = {
    name = model;
    description = "Muse Glimmer 1.5 30B Uncensored (NVFP4) on NInfer-all, NVFP4 KV, DFlash-2, vision, two lanes sharing 524K";
    cmd = lib.getExe runner;
    proxy = "http://127.0.0.1:${toString port}";
    checkEndpoint = "/health";
    useModelName = model;
    concurrencyLimit = 16;
    ttl = 0;
    unloadTimeout = 60;
    metadata = {
      model_type = "vlm";
      inherit context;
    };
    capabilities = {
      "in" = ["text" "image"];
      "out" = ["text"];
      tools = true;
      inherit context;
    };
  };
}
