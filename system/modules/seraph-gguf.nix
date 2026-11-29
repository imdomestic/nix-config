{
  config,
  lib,
  pkgs,
  pkgs-unstable,
  ...
}: let
  cfg = config.services.seraphGguf;
  bonsai = import ../../lib/bonsai-models.nix;
  gguf = import ../../lib/seraph-gguf-models.nix;
  # nixpkgs-unstable ships llama.cpp v1.0.0 with Blackwell NVFP4, gemma4uv and gemma4-assistant support.
  llamaCpp = pkgs-unstable.llama-cpp.override {cudaSupport = true;};
  llamaServer = "${llamaCpp}/bin/llama-server";

  templates = {
    qwen35 = ./qwen35-chat-template.jinja;
  };

  unitName = id: "llama-cpp-${id}";

  runner = id:
    pkgs.writeShellApplication {
      name = "run-${id}";
      runtimeInputs = [pkgs.coreutils pkgs.systemd];
      text = ''
        # shellcheck disable=SC2329 # The trap invokes this function indirectly.
        cleanup() {
          systemctl stop ${unitName id}.service || true
        }
        trap cleanup EXIT INT TERM

        systemctl start ${unitName id}.service
        while systemctl is-active --quiet ${unitName id}.service; do
          sleep 1
        done
        exit 1
      '';
    };

  modelArgs = id: model:
    [
      llamaServer
      "-m"
      "${gguf.directory}/${model.file}"
      "--mmproj"
      "${gguf.directory}/${model.mmproj}"
      "--host"
      "127.0.0.1"
      "--port"
      (toString model.port)
      "--alias"
      id
      "-c"
      (toString model.context)
      "-np"
      "1"
      "-fa"
      "on"
      "-ctk"
      "q8_0"
      "-ctv"
      "q8_0"
      "-ngl"
      "99"
      "--jinja"
    ]
    ++ lib.optionals (model.chatTemplate != null) [
      "--chat-template-file"
      (toString templates.${model.chatTemplate})
    ]
    ++ lib.optionals (model.mtp == "inline") [
      "--spec-type"
      "draft-mtp"
    ]
    ++ lib.optionals (model.mtp != null && model.mtp != "inline") [
      "-md"
      "${gguf.directory}/${model.mtp}"
      "--spec-type"
      "draft-mtp"
      "-ngld"
      "99"
    ];

  requiredFiles = model:
    [
      "${gguf.directory}/${model.file}"
      "${gguf.directory}/${model.mmproj}"
    ]
    ++ lib.optional (model.mtp != null && model.mtp != "inline") "${gguf.directory}/${model.mtp}";

  allBonsaiUnits = map (bId: "podman-${bId}.service") (lib.attrNames bonsai.models);
  otherGgufUnits = id: map (other: "${unitName other}.service") (lib.remove id (lib.attrNames gguf.models));
  allGgufUnits = map (id: "${unitName id}.service") (lib.attrNames gguf.models);
in {
  options.services.seraphGguf.enable = lib.mkEnableOption "Local multimodal GGUF inference sharing seraph's GPU via llama-swap";

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = config.services.bonsaiNinfer.enable;
        message = "services.seraphGguf shares the llama-swap gateway and GPU with services.bonsaiNinfer.";
      }
    ];

    users.groups.seraph-llm = {};
    users.users.seraph-llm = {
      isSystemUser = true;
      group = "seraph-llm";
    };

    systemd.tmpfiles.rules = [
      "d /var/lib/seraph-llm 0755 root root -"
      "d ${gguf.directory} 0755 root root -"
    ];

    systemd.services =
      (lib.mapAttrs' (id: model:
        lib.nameValuePair (unitName id) {
          description = "${model.name} (llama-server)";
          after = ["nvidia-persistenced.service"];
          conflicts = allBonsaiUnits ++ otherGgufUnits id;
          serviceConfig = {
            Type = "simple";
            User = "seraph-llm";
            Group = "seraph-llm";
            Environment = ["LD_LIBRARY_PATH=/run/opengl-driver/lib"];
            ExecStartPre = map (path: "${pkgs.coreutils}/bin/test -r ${lib.escapeShellArg path}") (requiredFiles model);
            ExecStart = lib.escapeShellArgs (modelArgs id model);
            TimeoutStopSec = 30;
            NoNewPrivileges = true;
            ProtectHome = true;
            ProtectSystem = "strict";
            ReadOnlyPaths = [gguf.directory];
          };
        })
      gguf.models)
      // (lib.mapAttrs' (bId: _:
        lib.nameValuePair "podman-${bId}" {
          conflicts = allGgufUnits;
        })
      bonsai.models);

    services.llama-swap.settings = {
      groups.bonsai.members = lib.attrNames gguf.models;
      models =
        lib.mapAttrs (id: model: {
          inherit (model) name;
          cmd = lib.getExe (runner id);
          proxy = "http://127.0.0.1:${toString model.port}";
          useModelName = id;
          checkEndpoint = "/health";
          concurrencyLimit = 4;
          ttl = 0;
          unloadTimeout = 60;
          filters = lib.optionalAttrs (model.defaultParams != {}) {
            byPath."/v1/chat/completions" = {
              setParams = model.defaultParams;
              setParamsIfAbsent = lib.attrNames model.defaultParams;
            };
          };
          metadata = {
            model_type = "vlm";
            context = model.context;
            max_context = model.context;
            output = model.output;
            capabilities = {
              tool_call = true;
              reasoning = true;
              vision = true;
            };
          };
          capabilities = {
            "in" = ["text" "image"];
            "out" = ["text"];
            tools = true;
            inherit (model) context;
          };
        })
        gguf.models;
    };
  };
}
