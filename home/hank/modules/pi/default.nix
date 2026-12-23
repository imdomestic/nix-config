{
  config,
  lib,
  pkgs,
  ...
}: let
  cliproxy = import ../../../../lib/cliproxy-models.nix {placement = config.my.fleet.placements.cliproxy;};
  balancePlacement = config.my.fleet.placements.rewind-balance;
  pricing = import ./pricing.nix;
  codex62 = import ../../../../lib/codex-6.2.nix;
  themes = import ./themes.nix;
  ccExtensions = pkgs.callPackage ../../../../pkgs/pi-cc-extensions {};
  betterRender = pkgs.callPackage ../../../../pkgs/pi-better-render {};
  subagents = pkgs.callPackage ../../../../pkgs/pi-tintin-subagents {};
  subagentsSettings = import ./subagents-settings.nix;
  extensionSource = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [./bootstrap.ts ./prompt-prefix.ts ./render.ts ./statusline.ts ./balance.ts ./subagents.ts];
  };
  free = {
    input = 0;
    output = 0;
    cacheRead = 0;
    cacheWrite = 0;
  };
  # NInfer 的 Qwen 只认这三档推理强度，其余档位在 pi 里隐藏。
  qwenLevels = {
    minimal = null;
    low = "low";
    medium = "medium";
    high = null;
    xhigh = "xhigh";
    max = null;
  };
  gptLevels = import ./gpt-levels.nix {inherit lib;};
in {
  imports = [
    ../sops
    ./options.nix
  ];

  sops.secrets."cliproxy/api_key".sopsFile = ../../../../secrets/clients/cliproxy.yaml;

  # pi 没有 Home Manager 模块；只合并声明的字段，保留运行时写入的设置。
  home.activation.piSettings = lib.hm.dag.entryAfter ["writeBoundary"] ''
    run ${pkgs.python3}/bin/python ${../../../../scripts/merge-json-settings.py} \
      ${lib.escapeShellArg "${config.home.homeDirectory}/.pi/agent/settings.json"} \
      ${lib.escapeShellArg (builtins.toJSON {
      showHardwareCursor = true;
      # 浅色在前、深色在后;pi 收到终端的明暗切换通知会自己换。
      theme = "evergarden-summer/evergarden-winter";
      terminal.images = "kitty";
      compaction.enabled = true;
    })}
    run ${pkgs.python3}/bin/python ${../../../../scripts/merge-json-settings.py} \
      ${lib.escapeShellArg "${config.home.homeDirectory}/.pi/agent/mcp.json"} \
      ${lib.escapeShellArg (builtins.toJSON {
      mcpServers.exa = {
        url = "https://mcp.exa.ai/mcp?tools=web_search_exa,web_fetch_exa";
        enabled = true;
        exposure = "direct";
        description = "Search the web and fetch page contents with Exa.";
      };
    })}
    run ${pkgs.python3}/bin/python ${../../../../scripts/merge-json-settings.py} \
      ${lib.escapeShellArg "${config.home.homeDirectory}/.pi/agent/pi-cc-extensions.json"} \
      ${lib.escapeShellArg (builtins.toJSON {
      enableEditorPrefix = false;
      enableCustomFooter = false;
      enableMarkdownEnhance = false;
      # Keep the subagent plugin's live progress and workflow cards.
      excludeRenderers = ["Agent" "SubagentWorkflow" "get_subagent_result" "steer_subagent"];
    })}
    run ${pkgs.python3}/bin/python ${../../../../scripts/merge-json-settings.py} \
      ${lib.escapeShellArg "${config.home.homeDirectory}/.pi/agent/subagents.json"} \
      ${lib.escapeShellArg (builtins.toJSON subagentsSettings)}
  '';

  home.file.".pi/agent/extensions/hank-pi.ts".text = ''
    import bootstrap from "${extensionSource}/bootstrap.ts";
    import cc from "${ccExtensions}/extensions/index.ts";
    import better from "${betterRender}/src/index.ts";
    import subagents from "${subagents}/src/index.ts";

    export default function (pi) {
      bootstrap(pi, { cc, better, subagents }, ${builtins.toJSON {
      showTokenRate = false;
      balance = {
        baseUrl = "http://${balancePlacement.tsName}:${toString balancePlacement.port}";
        apiKeyFile = config.sops.secrets."cliproxy/api_key".path;
      };
    }});
    }
  '';
  home.file.".pi/agent/themes/cc-dark.json".source = "${ccExtensions}/themes/cc-dark.json";
  home.file.".pi/agent/themes/cc-light.json".source = "${ccExtensions}/themes/cc-light.json";
  home.file.".pi/agent/themes/evergarden-fall.json".text = builtins.toJSON themes.evergarden-fall;
  home.file.".pi/agent/themes/evergarden-lunar.json".text = builtins.toJSON themes.evergarden-lunar;
  home.file.".pi/agent/themes/evergarden-spring.json".text = builtins.toJSON themes.evergarden-spring;
  home.file.".pi/agent/themes/evergarden-summer.json".text = builtins.toJSON themes.evergarden-summer;
  home.file.".pi/agent/themes/evergarden-winter.json".text = builtins.toJSON themes.evergarden-winter;
  home.file.".pi/agent/themes/kanso-ink.json".text = builtins.toJSON themes.kanso-ink;
  home.file.".pi/agent/themes/kanso-mist.json".text = builtins.toJSON themes.kanso-mist;
  home.file.".pi/agent/themes/kanso-pearl.json".text = builtins.toJSON themes.kanso-pearl;
  home.file.".pi/agent/themes/kanso-zen.json".text = builtins.toJSON themes.kanso-zen;
  home.file.".pi/agent/models.json".text = builtins.toJSON {
    providers =
      {
        ninfer = {
          name = "NInfer";
          baseUrl = "http://taipan:8000/v1";
          api = "openai-completions";
          apiKey = "ninfer";
          compat = {
            supportsDeveloperRole = false;
            supportsReasoningEffort = false;
            thinkingFormat = "qwen-chat-template";
            chatTemplateKwargs.enable_thinking."$var" = "thinking.enabled";
          };
          models = map (model:
            {
              reasoning = true;
              thinkingLevelMap = qwenLevels;
              input = ["text" "image"];
              cost = free;
            }
            // model) [
            {
              id = "qwen4-35b-a3b";
              name = "Qwen4 35B-A3B · NVFP4 KV · 262K · Vision · MTP3";
              contextWindow = 262144;
              maxTokens = 131072;
            }
            {
              id = "qwen4-35b-a3b-uncensored";
              name = "Qwen4 35B-A3B Uncensored · NVFP4 KV · 262K · Vision · MTP3";
              contextWindow = 262144;
              maxTokens = 131072;
            }
            {
              id = "gemma4-26b-a4b-uncensored";
              name = "Gemma 4 26B-A4B Uncensored · rk8v4 KV · 262K · Vision · MTP2";
              contextWindow = 262144;
              maxTokens = 131072;
              # Gemma 4 只有思考开 / 关，没有强度。
              thinkingLevelMap =
                qwenLevels
                // {
                  low = null;
                  xhigh = null;
                };
            }
            {
              id = "muse-glimmer-1.5-30b";
              name = "Muse Glimmer 1.5 30B · vLLM · NVFP4/FP8 KV · 262K · Vision · DFlash-2";
              contextWindow = 262144;
              maxTokens = 131072;
              # vLLM 认 reasoning_effort（low 到 xhigh，模板默认 xhigh），没有关掉思考的档。
              compat = {
                supportsReasoningEffort = true;
                thinkingFormat = "openai";
              };
              thinkingLevelMap = {
                off = null;
                minimal = null;
                low = "low";
                medium = "medium";
                high = "high";
                xhigh = "xhigh";
                max = null;
              };
            }
            {
              id = "muse-glimmer-1.5-30b-uncensored";
              name = "Muse Glimmer 1.5 30B Uncensored · NInfer-all · NVFP4 KV · 524K · Vision · DFlash-2";
              # 两路共用 524K 的池子，一个请求可以独占。
              contextWindow = 524288;
              maxTokens = 131072;
              compat = {
                supportsReasoningEffort = true;
                thinkingFormat = "openai";
              };
              # NInfer 认 none，能关掉思考（vLLM 那份不行）。
              thinkingLevelMap = {
                off = "none";
                minimal = null;
                low = "low";
                medium = "medium";
                high = "high";
                xhigh = "xhigh";
                max = null;
              };
            }
          ];
        };
        cliproxy = {
          name = "CLIProxy (${config.my.fleet.placements.cliproxy.host})";
          inherit (cliproxy) baseUrl;
          api = "openai-responses";
          # `!` 前缀让 pi 每次请求时执行命令取 key，明文不进 store。
          apiKey = "!${pkgs.coreutils}/bin/cat ${config.sops.secrets."cliproxy/api_key".path}";
          models = let
            # Rewind 的已知型号跟随上游别名估价；动态 chat 别名不猜费用和推理能力。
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
          in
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
        # CLIProxy 把 opencode/ 前缀转到 OpenCode Go 的 Chat Completions，所以单独一个
        # provider。兼容项和价格照 pi 内置 opencode-go 的同名型号。
        cliproxy-chat = {
          name = "CLIProxy Chat (${config.my.fleet.placements.cliproxy.host})";
          inherit (cliproxy) baseUrl;
          api = "openai-completions";
          apiKey = "!${pkgs.coreutils}/bin/cat ${config.sops.secrets."cliproxy/api_key".path}";
          compat = {
            supportsStore = false;
            supportsDeveloperRole = false;
            maxTokensField = "max_tokens";
          };
          models = map (id: let
            model = cliproxy.opencode.models.${id};
          in {
            id = "opencode/${id}";
            inherit (model) name;
            reasoning = true;
            input = model.modalities;
            contextWindow = cliproxy.opencode.context;
            maxTokens = cliproxy.opencode.output;
            cost = pricing.${id};
            # 只留网关放行的档位。
            thinkingLevelMap =
              lib.genAttrs ["off" "minimal" "low" "medium" "high" "xhigh" "max"]
              (level:
                if lib.elem level model.efforts
                then level
                else null);
          }) ["kimi-k3.1-pro"];
        };
      }
      // (config.my.pi.providers or {});
  };
}
