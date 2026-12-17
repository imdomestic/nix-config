# Gemma 4 26B-A4B, HauhauCS's uncensored Balanced tune, on NInfer-all (iamwavecut's
# fork; upstream NInfer has no Gemma 4), behind the llama-swap gateway beside Qwen4,
# loaded one at a time. Artifact and settings: docs/incidents.md#taipan-gemma4-hauhaucs.
{
  config,
  lib,
  pkgs,
  ...
}: let
  model = "gemma4-26b-a4b-uncensored";
  port = 8104;
  context = 262144;
  stateDirectory = "/var/lib/gemma4";
  artifact = "Gemma4-26B-A4B-QAT-Uncensored-HauhauCS-Balanced-MTP-ninfer-v3.ninfer";
  # cuda13.4 is the build with sm_120a; pinned to the 2026-12-17.2 release's commit.
  image = "ghcr.io/iamwavecut/ninfer-all:cuda13.4-7391f30b8ce9@sha256:87a97e2a37389ef299331a5c48be6823ecdbec9d7ad6e79a82a4a65f46910974";

  serveConfig = (pkgs.formats.json {}).generate "${model}.json" {
    model = "/models/${artifact}";
    model-id = model;
    host = "127.0.0.1";
    inherit port;
    max-context = context;
    # Two lanes are the most that hold 262K each in rk8v4 with vision on the device.
    max-concurrency = 2;
    # 8-bit keys and values track F16 perplexity and decode within 4% of it.
    kv-dtype = "rk8v4";
    spec = "mtp";
    draft-tokens = 2;
    vision = true;
  };

  runner = pkgs.writeShellApplication {
    name = "run-gemma4";
    runtimeInputs = [pkgs.coreutils pkgs.systemd];
    text = ''
      # shellcheck disable=SC2329 # The trap invokes this function indirectly.
      cleanup() {
        systemctl stop podman-gemma4.service || true
      }
      trap cleanup EXIT INT TERM
      systemctl start podman-gemma4.service
      while systemctl is-active --quiet podman-gemma4.service; do
        sleep 1
      done
      exit 1
    '';
  };
in {
  assertions = [
    {
      assertion = config.services.llamaSwapGateway.enable;
      message = "Gemma 4 is served through the llama-swap gateway.";
    }
  ];

  virtualisation.oci-containers.containers.gemma4 = {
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
      # Prefix images are kept in pinned host memory.
      "--ulimit=memlock=-1:-1"
    ];
  };

  systemd.tmpfiles.rules = [
    "d ${stateDirectory}/models 0755 root root -"
    "d ${stateDirectory}/cache 0755 root root -"
  ];

  systemd.services = {
    # Pulled ahead of time, so llama-swap's health-check timeout doesn't cover a download.
    gemma4-image-pull = {
      description = "Pull the NInfer-all image for Gemma 4";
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
    podman-gemma4 = {
      after = ["network-online.target" "nvidia-container-toolkit-cdi-generator.service" "gemma4-image-pull.service"];
      requires = ["nvidia-container-toolkit-cdi-generator.service" "gemma4-image-pull.service"];
      serviceConfig.ExecStartPre = "${pkgs.coreutils}/bin/test -r ${stateDirectory}/models/${artifact}";
    };
  };

  services.llama-swap.settings.models.${model} = {
    name = model;
    description = "Gemma 4 26B-A4B Uncensored (HauhauCS Balanced, Q4_K_M) on NInfer-all, MTP, vision, two lanes";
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
