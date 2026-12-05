# Qwen4-35B-A3B on upstream NInfer, behind the Qwen llama-swap gateway. It
# needs the whole 24 GB GPU, so it loads in turn with Qwen3.8 and Clef.
# Settings and their measurements: docs/incidents.md#taipan-qwen4-upstream.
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
  artifact = "qwen4_35b_a3b.ninfer";
  # Built by scripts/build-qwen4-ninfer.sh; upstream publishes no image.
  image = "localhost/ninfer:qwen4-7475be9";
  imageArchive = "${stateDirectory}/ninfer-qwen4-7475be9.tar";

  ninferConfig = (pkgs.formats.toml {}).generate "qwen4.toml" {
    model = {
      path = "/models/${artifact}";
      vision = true;
    };
    engine = {
      max_context = context;
      # The lanes share one KV pool; each extra lane costs ~15 MiB.
      max_concurrency = 4;
      kv_dtype = "nvfp4";
      ple_placement = "auto";
      context_capacity = "auto";
      # At 256MiB, four lanes with vision leave the pool short of one 262K request.
      memory_headroom = "128MiB";
      prefill_chunk = 1024;
      cuda_graph = true;
      max_pending_requests = 16;
      pending_timeout = "600s";
    };
    speculative = {
      backend = "mtp";
      draft_tokens = 3;
      proposal_head = "optimized";
      # Unlike Qwen3.8, adaptive is no slower at four lanes here.
      length_policy = "adaptive";
    };
    # 512MiB doesn't fit beside 262K.
    vision.memory_budget = "256MiB";
    media = {
      cache_capacity = "256MiB";
      live_capacity = "2GiB";
    };
    generation = {
      max_tokens = 32768;
      preserve_thinking = true;
    };
    server = {
      host = "127.0.0.1";
      inherit port;
      model_id = model;
    };
    logging.request_jsonl = "/logs/${model}.jsonl";
  };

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
    inherit image;
    autoStart = false;
    environment.NO_PROXY = "127.0.0.1,localhost,.inner.imdomestic.com";
    volumes = [
      "${modelDirectory}:/models:ro"
      "${stateDirectory}/logs:/logs"
      "${ninferConfig}:/config.toml:ro"
    ];
    cmd = ["ninfer-serve" "--config" "/config.toml"];
    extraOptions = [
      "--device=nvidia.com/gpu=all"
      "--network=host"
      "--ipc=host"
      # 8.5 GiB of pinned host context.
      "--ulimit=memlock=-1:-1"
      # The PLE table is read through io_uring, which podman's seccomp profile refuses.
      "--security-opt=seccomp=unconfined"
    ];
  };

  systemd.tmpfiles.rules = [
    "d ${modelDirectory} 0755 root root -"
    "d ${stateDirectory}/logs 0755 root root -"
  ];

  systemd.services = {
    qwen4-image-import = {
      description = "Import the local NInfer image for Qwen4";
      path = [pkgs.podman];
      script = ''
        if podman image exists ${lib.escapeShellArg image}; then
          exit 0
        fi
        if [[ ! -r ${lib.escapeShellArg imageArchive} ]]; then
          echo "Missing NInfer image archive: ${imageArchive}" >&2
          exit 1
        fi
        podman load --input ${lib.escapeShellArg imageArchive}
        podman image exists ${lib.escapeShellArg image}
      '';
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
    };
    podman-qwen4 = {
      after = ["network-online.target" "nvidia-container-toolkit-cdi-generator.service" "qwen4-image-import.service"];
      requires = ["nvidia-container-toolkit-cdi-generator.service" "qwen4-image-import.service"];
      serviceConfig.ExecStartPre = "${pkgs.coreutils}/bin/test -r ${modelDirectory}/${artifact}";
    };
  };

  services.llama-swap.settings.models.${model} = {
    name = model;
    description = "Qwen4-35B-A3B on upstream NInfer, NVFP4 KV, vision, MTP3, four lanes";
    cmd = lib.getExe runner;
    proxy = "http://127.0.0.1:${toString port}";
    checkEndpoint = "/health";
    useModelName = model;
    # NInfer queues up to 16 itself; a lower limit makes llama-swap answer 429.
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
