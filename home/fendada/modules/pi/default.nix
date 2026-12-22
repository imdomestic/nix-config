{
  config,
  inputs,
  lib,
  pkgs,
  ...
}: let
  cliproxy = import ../../../../lib/cliproxy-models.nix {placement = config.my.fleet.placements.cliproxy;};
  qwenNinfer = config.my.fleet.placements.qwen-ninfer;
  codex62 = import ../../../../lib/codex-6.2.nix;
  pricing = import ./pricing.nix;
  ui = pkgs.callPackage ./ui.nix {};
  settings = {
    shellPath = "${pkgs.bash}/bin/bash";
    defaultProvider = "cliproxy";
    defaultModel = "gpt-6-astra";
    defaultThinkingLevel = "medium";
    packages = [
      "${ui}/node_modules/pi-open-tui"
      "${ui}/node_modules/pi-better-render"
    ];
    terminal.images = "auto";
    fullscreenWheelScrollLines = 3;
    fullscreenScrollbar = "always";
    theme = "midnight-code";
  };
  free = {
    input = 0;
    output = 0;
    cacheRead = 0;
    cacheWrite = 0;
  };
  gptLevels = import ./gpt-levels.nix {inherit lib;};
  gpt = limits: id: base: let
    chatAlias = base == "gpt-chat-latest";
  in
    {
      inherit id;
      reasoning = !chatAlias;
      input =
        if chatAlias
        then ["text"]
        else ["text" "image"];
      contextWindow = limits.context;
      maxTokens = limits.output;
      cost =
        if chatAlias
        then free
        else pricing.${base};
    }
    // lib.optionalAttrs (!chatAlias) {thinkingLevelMap = gptLevels base;}
    // lib.optionalAttrs chatAlias {name = "Rewind GPT Chat Latest · 费用未估算";};
  rewindModels = lib.mapAttrsToList (id: gpt (cliproxy.rewind.modelLimits.${id} or cliproxy.rewind) id) cliproxy.rewind.models;
in {
  imports = [../sops ./options.nix];

  home.packages = [
    (pkgs.symlinkJoin {
      name = "fendada-pi";
      paths = [inputs.llm-agents.packages.${pkgs.stdenv.hostPlatform.system}.pi];
      nativeBuildInputs = [pkgs.makeWrapper];
      # WSL autoProxy otherwise sends private fleet endpoints through the Windows proxy (502).
      postBuild = ''
        wrapProgram "$out/bin/pi" \
          --run 'export NO_PROXY="''${NO_PROXY:+$NO_PROXY,}localhost,127.0.0.1,::1,.inner.imdomestic.com,.tail57be15.ts.net,taipan"' \
          --run 'export no_proxy="''${no_proxy:+$no_proxy,}localhost,127.0.0.1,::1,.inner.imdomestic.com,.tail57be15.ts.net,taipan"'
      '';
    })
  ];

  sops.secrets."cliproxy/api_key".sopsFile = ../../../../secrets/clients/cliproxy.yaml;

  # Merge declared preferences; Pi can still save runtime state and UI settings.
  home.activation.piSettings = lib.hm.dag.entryAfter ["writeBoundary"] ''
    run ${pkgs.python3}/bin/python ${../../../../scripts/merge-json-settings.py} \
      ${lib.escapeShellArg "${config.home.homeDirectory}/.pi/agent/settings.json"} \
      ${lib.escapeShellArg (builtins.toJSON settings)}
    run ${pkgs.python3}/bin/python ${../../../../scripts/merge-json-settings.py} \
      ${lib.escapeShellArg "${config.home.homeDirectory}/.pi/agent/open-tui.json"} \
      ${lib.escapeShellArg (builtins.toJSON (import ./open-tui.nix))}
  '';
  home.file.".pi/agent/themes/midnight-code.json".text = builtins.toJSON (import ./midnight-code.nix);

  # Pi 没有原生 Home Manager 模块；模型元数据进 store，密钥只在请求时读取。
  home.file.".pi/agent/models.json".text = builtins.toJSON {
    providers =
      {
        ninfer = {
          name = "NInfer";
          baseUrl = "http://${qwenNinfer.tsName}:${toString qwenNinfer.port}/v1";
          api = "openai-completions";
          apiKey = "ninfer";
          compat = {
            supportsDeveloperRole = false;
            supportsReasoningEffort = false;
            thinkingFormat = "qwen-chat-template";
            chatTemplateKwargs.enable_thinking."$var" = "thinking.enabled";
          };
          models = map (model:
            model
            // {
              reasoning = true;
              thinkingLevelMap = {
                minimal = null;
                low = "low";
                medium = "medium";
                high = null;
                xhigh = "xhigh";
                max = null;
              };
              input = ["text" "image"];
              cost = free;
            }) [
            {
              id = "qwen4-35b-a3b";
              name = "Qwen4 35B-A3B · NVFP4 KV · 262K · Vision · MTP3";
              contextWindow = 262144;
              maxTokens = 131072;
            }
          ];
        };
        cliproxy = {
          name = "CLIProxy (${config.my.fleet.placements.cliproxy.host})";
          inherit (cliproxy) baseUrl;
          api = "openai-responses";
          apiKey = "!${pkgs.coreutils}/bin/cat ${lib.escapeShellArg config.sops.secrets."cliproxy/api_key".path}";
          models =
            map (id: gpt cliproxy.gpt id id) cliproxy.gpt.ids
            ++ map (id: (gpt codex62.models.${id} id id) // {name = codex62.models.${id}.name;}) codex62.ids
            ++ rewindModels
            ++ lib.concatMap (prefix:
              map (model:
                model
                // {id = "${prefix}/${lib.removePrefix "rewind/" model.id}";}
                // lib.optionalAttrs (model ? name) {name = lib.replaceStrings ["Rewind "] ["Rewind${lib.removePrefix "rewind" prefix} "] model.name;})
              rewindModels)
            ["rewind2" "rewind3" "rewind4"];
        };
      }
      // config.my.pi.providers;
  };

  # Pi refreshes both live model catalogs at startup; known metadata stays as a
  # fallback when an endpoint is temporarily unavailable.
  home.file.".pi/agent/model-discovery.json".text = builtins.toJSON {
    providers = {
      ninfer = {
        defaultInput = ["text" "image"];
        defaultReasoning = true;
        defaultContextWindow = 262144;
        defaultMaxTokens = 131072;
      };
      cliproxy = {
        apiKeyFile = config.sops.secrets."cliproxy/api_key".path;
        defaultInput = ["text" "image"];
        defaultReasoning = false;
        defaultContextWindow = 262144;
        defaultMaxTokens = 65536;
      };
    };
  };
  home.file.".pi/agent/extensions/fendada-model-discovery.ts".source = ./model-discovery.ts;
}
