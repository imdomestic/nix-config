# Qwen4-35B-A3B on upstream NInfer, behind the llama-swap gateway: the stock
# model and an uncensored one, same image and engine settings, loaded one at a time.
# Settings and their measurements: docs/incidents.md#taipan-qwen4-upstream, #taipan-qwen4-dc60e8e,
# #taipan-qwen4-uncensored.
{
  config,
  lib,
  pkgs,
  ...
}: let
  context = 262144;
  # Built by scripts/build-qwen4-ninfer.sh; upstream publishes no image.
  image = "localhost/ninfer:qwen4-dc60e8e";
  imageArchive = "/var/lib/qwen4/ninfer-qwen4-dc60e8e.tar";

  models = {
    qwen4 = {
      model = "qwen4-35b-a3b";
      port = 8102;
      stateDirectory = "/var/lib/qwen4";
      artifact = "qwen4_35b_a3b.ninfer";
      description = "Qwen4-35B-A3B on upstream NInfer, NVFP4 KV, vision, MTP3, four lanes";
    };
    # OpenUncensored's ablation, converted with official calibration ported in;
    # provenance check in docs/incidents.md#taipan-qwen4-uncensored.
    qwen4-uncensored = {
      model = "qwen4-35b-a3b-uncensored";
      port = 8103;
      stateDirectory = "/var/lib/qwen4-uncensored";
      artifact = "qwen4_35b_a3b_uncensored_allowA4.ninfer";
      description = "Qwen4-35B-A3B Uncensored (OpenUncensored, A4) on upstream NInfer, same settings as qwen4-35b-a3b";
    };
  };

  ninferConfig = name: m:
    (pkgs.formats.toml {}).generate "${name}.toml" {
      model = {
        path = "/models/${m.artifact}";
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
        # Adaptive is no slower than fixed at four lanes here.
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
        inherit (m) port;
        model_id = m.model;
      };
      logging.request_jsonl = "/logs/${m.model}.jsonl";
    };

  runner = name:
    pkgs.writeShellApplication {
      name = "run-${name}";
      runtimeInputs = [pkgs.coreutils pkgs.systemd];
      text = ''
        # shellcheck disable=SC2329 # The trap invokes this function indirectly.
        cleanup() {
          systemctl stop podman-${name}.service || true
        }
        trap cleanup EXIT INT TERM
        systemctl start podman-${name}.service
        while systemctl is-active --quiet podman-${name}.service; do
          sleep 1
        done
        exit 1
      '';
    };
in {
  assertions = [
    {
      assertion = config.services.llamaSwapGateway.enable;
      message = "Qwen4 is served through the llama-swap gateway.";
    }
  ];

  virtualisation.oci-containers.containers =
    lib.mapAttrs (name: m: {
      inherit image;
      autoStart = false;
      environment.NO_PROXY = "127.0.0.1,localhost,.inner.imdomestic.com,.tail57be15.ts.net";
      volumes = [
        "${m.stateDirectory}/models:/models:ro"
        "${m.stateDirectory}/logs:/logs"
        "${ninferConfig name m}:/config.toml:ro"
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
    })
    models;

  systemd.tmpfiles.rules = lib.concatMap (m: [
    "d ${m.stateDirectory}/models 0755 root root -"
    "d ${m.stateDirectory}/logs 0755 root root -"
  ]) (lib.attrValues models);

  systemd.services =
    {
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
    }
    // lib.mapAttrs' (name: m:
      lib.nameValuePair "podman-${name}" {
        after = ["network-online.target" "nvidia-container-toolkit-cdi-generator.service" "qwen4-image-import.service"];
        requires = ["nvidia-container-toolkit-cdi-generator.service" "qwen4-image-import.service"];
        serviceConfig.ExecStartPre = "${pkgs.coreutils}/bin/test -r ${m.stateDirectory}/models/${m.artifact}";
      })
    models;

  services.llama-swap.settings.models = lib.mapAttrs' (name: m:
    lib.nameValuePair m.model {
      name = m.model;
      inherit (m) description;
      cmd = lib.getExe (runner name);
      proxy = "http://127.0.0.1:${toString m.port}";
      checkEndpoint = "/health";
      useModelName = m.model;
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
    })
  models;
}
