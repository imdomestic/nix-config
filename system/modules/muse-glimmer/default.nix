# Muse Glimmer 1.5 30B (NVFP4) with its DFlash-2 drafter on vLLM, behind the llama-swap
# gateway beside Qwen4 and Gemma 4, loaded one at a time. Upstream vLLM has no 1.5
# support yet: the image is the CI build of the draft PR's base commit with the PR's
# model file mounted over it. Settings and measurements: docs/incidents.md#taipan-muse-glimmer.
{
  config,
  lib,
  pkgs,
  ...
}: let
  model = "muse-glimmer-1.5-30b";
  port = 8105;
  context = 262144;
  stateDirectory = "/var/lib/muse-glimmer";
  modelsDir = "/usr/local/lib/python3.14/dist-packages/vllm/model_executor/models";

  # vLLM's post-merge CI image of 0baddc70, the base of vllm-project/vllm#75696.
  image = "public.ecr.aws/q9t5s3a7/vllm-ci-postmerge-repo:0baddc70506291acb8871dd02b444fe83e13fa4f@sha256:7cc880b54ee9200dc4adc9507a1140b339d4192d8ff2d87c26da746d6d5d965b";

  # The PR's only change: 1.5's vision encoder, 4-bit embeddings and video.
  museGlimmerPy = pkgs.fetchurl {
    url = "https://raw.githubusercontent.com/ruanslv/vllm/9a768a06047ee64ea7c9b8598d4f3c67e3174162/vllm/model_executor/models/muse_glimmer.py";
    hash = "sha256-ARp/owF1SwzqNDA7uqa3+NtR/1f7A0f2hFZG8vZQ2WM=";
  };

  # Without the patch the drafter's BF16 embedding and LM head placeholders (2.5 GiB
  # each, replaced by the target's after loading) run the 24 GB card out of memory.
  qwen3DflashPy = pkgs.runCommand "qwen3_dflash.py" {} ''
    cp ${pkgs.fetchurl {
      url = "https://raw.githubusercontent.com/vllm-project/vllm/0baddc70506291acb8871dd02b444fe83e13fa4f/vllm/model_executor/models/qwen3_dflash.py";
      hash = "sha256-kDObayY7YpXGNMrKcCF48e9oCppK9mtDgnxfEQV9xqQ=";
    }} qwen3_dflash.py
    chmod +w qwen3_dflash.py
    ${pkgs.patch}/bin/patch qwen3_dflash.py ${./dflash-meta-placeholders.patch}
    cp qwen3_dflash.py $out
  '';

  runner = pkgs.writeShellApplication {
    name = "run-muse-glimmer";
    runtimeInputs = [pkgs.coreutils pkgs.systemd];
    text = ''
      # shellcheck disable=SC2329 # The trap invokes this function indirectly.
      cleanup() {
        systemctl stop podman-muse-glimmer.service || true
      }
      trap cleanup EXIT INT TERM
      systemctl start podman-muse-glimmer.service
      while systemctl is-active --quiet podman-muse-glimmer.service; do
        sleep 1
      done
      exit 1
    '';
  };
in {
  assertions = [
    {
      assertion = config.services.llamaSwapGateway.enable;
      message = "Muse Glimmer is served through the llama-swap gateway.";
    }
  ];

  virtualisation.oci-containers.containers.muse-glimmer = {
    inherit image;
    autoStart = false;
    entrypoint = "vllm";
    # The first request after a start allocates lazily inside a full 2048-token prefill;
    # without this, 376 MiB sits fragmented and that request OOMs 156 MiB short.
    environment.PYTORCH_CUDA_ALLOC_CONF = "expandable_segments:True";
    volumes = [
      "${stateDirectory}/models:/models:ro"
      # torch.compile, Triton and FlashInfer autotune results: a warm start is ~50 s, a cold one ~2 min.
      "${stateDirectory}/cache:/root/.cache"
      "${museGlimmerPy}:${modelsDir}/muse_glimmer.py:ro"
      "${qwen3DflashPy}:${modelsDir}/qwen3_dflash.py:ro"
    ];
    cmd = [
      "serve"
      "/models/NVFP4"
      "--served-model-name"
      model
      "--host"
      "127.0.0.1"
      "--port"
      (toString port)
      "--max-model-len"
      (toString context)
      "--max-num-seqs"
      "2"
      # NVFP4 for the 13 global layers, FP8 for the 39 sliding-window ones.
      "--kv-cache-dtype"
      "nvfp4_swa_fp8"
      # Fixed rather than a utilization share, so vLLM leaves no room of its own: a 4096-token
      # image needs ~1 GiB on top of idle, which 2.1 GB of KV left 48 MiB short. 1.6 GB holds ~345K tokens.
      "--kv-cache-memory"
      "1600000000"
      # Counts every image in the conversation, not just the last turn's; 64 × 4096 tokens fill the
      # context. The encoder runs one image at a time, so the count costs no memory. Video stays off:
      # profiling would size for a 76,800-token one.
      "--limit-mm-per-prompt"
      (builtins.toJSON {
        image = 64;
        video = 0;
      })
      "--speculative-config"
      (builtins.toJSON {
        method = "dflash";
        model = "/models/NVFP4-assistant";
        num_speculative_tokens = 15;
        # Inherited (FP8), the draft's 8-head full-attention cache leaves room for 74K tokens, not 450K.
        kv_cache_dtype = "nvfp4";
      })
      "--enable-auto-tool-choice"
      "--tool-call-parser"
      "muse_glimmer"
      "--reasoning-parser"
      "muse_glimmer"
    ];
    extraOptions = [
      "--device=nvidia.com/gpu=all"
      "--network=host"
      "--ipc=host"
    ];
  };

  systemd.tmpfiles.rules = [
    "d ${stateDirectory}/models 0755 root root -"
    "d ${stateDirectory}/cache 0755 root root -"
  ];

  systemd.services = {
    # Pulled ahead of time, so llama-swap's health-check timeout doesn't cover a 28 GB download.
    muse-glimmer-image-pull = {
      description = "Pull the vLLM image for Muse Glimmer";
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
    podman-muse-glimmer = {
      after = ["network-online.target" "nvidia-container-toolkit-cdi-generator.service" "muse-glimmer-image-pull.service"];
      requires = ["nvidia-container-toolkit-cdi-generator.service" "muse-glimmer-image-pull.service"];
      serviceConfig.ExecStartPre = [
        "${pkgs.coreutils}/bin/test -r ${stateDirectory}/models/NVFP4/model.safetensors.index.json"
        "${pkgs.coreutils}/bin/test -r ${stateDirectory}/models/NVFP4-assistant/model.safetensors"
      ];
    };
  };

  services.llama-swap.settings.models.${model} = {
    name = model;
    description = "Muse Glimmer 1.5 30B (NVFP4) on vLLM, NVFP4/FP8 KV, DFlash-2, vision, two lanes";
    cmd = lib.getExe runner;
    proxy = "http://127.0.0.1:${toString port}";
    checkEndpoint = "/health";
    useModelName = model;
    # vLLM runs two and queues the rest itself.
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
