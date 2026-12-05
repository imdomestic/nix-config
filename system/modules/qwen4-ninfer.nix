# Qwen4-35B-A3B on ninfer-all, behind the Qwen llama-swap gateway. It needs the
# whole 24 GB GPU, so it loads in turn with Qwen3.8 and Clef.
# Settings and their measurements: docs/incidents.md#taipan-qwen4-ninfer-all.
{
  config,
  lib,
  pkgs,
  ...
}: let
  model = "qwen4-35b-a3b";
  port = 8102;
  context = 262144;
  stateDirectory = "/var/lib/qwen4";
  modelDirectory = "${stateDirectory}/models";
  artifact = "Qwen4-35B-A3B-UD-IQ4_XS-ninfer-v3.ninfer";
  ngramTable = "Qwen4-35B-A3B-ngram-table-IQ4_NL-ninfer-v3.ninfer";

  runner = pkgs.writeShellApplication {
    name = "run-qwen4";
    runtimeInputs = [pkgs.coreutils pkgs.systemd];
    text = ''
      # shellcheck disable=SC2329 # The trap invokes this function indirectly.
      cleanup() {
        systemctl stop podman-qwen4.service || true
      }
      trap cleanup EXIT INT TERM
      systemctl start podman-qwen4.service
      while systemctl is-active --quiet podman-qwen4.service; do
        sleep 1
      done
      exit 1
    '';
  };
in {
  assertions = [
    {
      assertion = config.services.qwen38Ninfer.enable;
      message = "Qwen4 uses the Qwen llama-swap gateway to share the 24 GB GPU.";
    }
  ];

  virtualisation.oci-containers.containers.qwen4 = {
    image = "ghcr.io/iamwavecut/ninfer-all:cuda13.4@sha256:30202cd0524c26b18f8ff526d3412ac282b34354a65064c14bbdd1edfdf2ae31";
    autoStart = false;
    environment.NO_PROXY = "127.0.0.1,localhost,.inner.imdomestic.com";
    volumes = [
      "${modelDirectory}:/models:ro"
      "${stateDirectory}/logs:/logs"
      "${stateDirectory}/cache:/cache"
    ];
    cmd = [
      "serve"
      "/models/${artifact}"
      "--ngram-table"
      "/models/${ngramTable}"
      "--host"
      "127.0.0.1"
      "--port"
      (toString port)
      "--model-id"
      model
      "--max-context"
      (toString context)
      "--kv-dtype"
      "nvfp4"
      # Sparse-attention KV past this many positions lives in pinned host
      # memory; without it MTP and vision only fit 160K.
      "--kv-resident"
      "32768"
      "--vision"
      # The default 16384 costs 670 MiB of workspace; Max sends ~2.4K per image.
      "--vision-max-merged"
      "4096"
      "--preserve-thinking"
      "--default-max-tokens"
      "32768"
      "--request-log-jsonl"
      "/logs/${model}.jsonl"
      "--request-log-max-mib"
      "256"
    ];
    extraOptions = [
      "--device=nvidia.com/gpu=all"
      "--network=host"
      "--ipc=host"
      # Pinned host KV and staging buffers.
      "--ulimit=memlock=-1:-1"
    ];
  };

  systemd.tmpfiles.rules = [
    "d ${modelDirectory} 0755 root root -"
    "d ${stateDirectory}/logs 0755 root root -"
    "d ${stateDirectory}/cache 0755 root root -"
  ];

  systemd.services.podman-qwen4 = {
    after = ["network-online.target" "nvidia-container-toolkit-cdi-generator.service"];
    requires = ["nvidia-container-toolkit-cdi-generator.service"];
    serviceConfig.ExecStartPre = map (file: "${pkgs.coreutils}/bin/test -r ${modelDirectory}/${file}") [artifact ngramTable];
  };

  services.llama-swap.settings.models.${model} = {
    name = model;
    description = "Qwen4-35B-A3B UD-IQ4_XS on ninfer-all, NVFP4 KV, vision and MTP2";
    cmd = lib.getExe runner;
    proxy = "http://127.0.0.1:${toString port}";
    checkEndpoint = "/health";
    useModelName = model;
    # ninfer-all queues up to 16 itself; a lower limit makes llama-swap answer 429.
    concurrencyLimit = 16;
    ttl = 0;
    unloadTimeout = 60;
    filters.byPath = {
      "/v1/chat/completions".setParams = {
        return_progress = true;
        timings_per_token = true;
      };
      "/v1/responses" = {
        responsesSystemMessages = true;
        stripParams = "include";
      };
      "/v1/responses/input_tokens" = {
        responsesSystemMessages = true;
        stripParams = "include";
      };
    };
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
