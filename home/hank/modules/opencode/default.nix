# opencode2:模型对齐 pi(../pi),主题 Evergarden Winter,没有插件。
# 没有 Gemini:docs/decisions.md#pi-no-gemini。
{
  config,
  inputs,
  lib,
  pkgs,
  ...
}: let
  cliproxy = import ../../../../lib/cliproxy-models.nix {placement = config.my.fleet.placements.cliproxy;};
  codex62 = import ../../../../lib/codex-6.2.nix;
  gptLevels = import ../pi/gpt-levels.nix {inherit lib;};
  pricing = import ../pi/pricing.nix;

  cliproxySettings = {
    baseURL = cliproxy.baseUrl;
    apiKey = "{file:${config.sops.secrets."cliproxy/api_key".path}}";
  };

  # pi 的单价表转成 opencode 的写法:第一项是基础价,带 tier 的按上下文大小生效。
  cost = price: let
    rate = p: {
      inherit (p) input output;
      cache = {
        read = p.cacheRead;
        write = p.cacheWrite;
      };
    };
  in
    [(rate price)]
    ++ map (tier:
      rate tier
      // {
        tier = {
          type = "context";
          size = tier.inputTokensAbove;
        };
      }) (price.tiers or []);

  chat = {
    name,
    limit,
    input ? ["text" "image"],
    efforts ? null,
  }: {
    inherit name limit;
    capabilities = {
      tools = true;
      inherit input;
      output = ["text"];
      reasoning =
        {supported = true;}
        // lib.optionalAttrs (efforts != null) {effort = efforts;};
    };
  };

  gpt = limits: name: base:
    chat {
      inherit name;
      limit = {inherit (limits) context input output;};
      efforts = lib.attrValues (lib.filterAttrs (_: value: value != null) (gptLevels base));
    }
    // {cost = cost pricing.${base};};

  rewind = lib.concatMapAttrs (id: base: let
    limits = cliproxy.rewind.modelLimits.${id} or cliproxy.rewind;
  in
    lib.listToAttrs (map (prefix: let
      name = "${prefix}/${lib.removePrefix "rewind/" id}";
    in
      lib.nameValuePair name (
        # 动态别名:不猜费用和推理能力。
        if base == "gpt-chat-latest"
        then {
          inherit name;
          limit = {inherit (limits) context input output;};
          capabilities = {
            tools = true;
            input = ["text"];
            output = ["text"];
            reasoning.supported = false;
          };
        }
        else gpt limits name base
      )) ["rewind" "rewind2" "rewind3" "rewind4"]))
  cliproxy.rewind.models;

  ninfer = context: name: efforts:
    chat {
      inherit name efforts;
      limit = {
        inherit context;
        output = 131072;
      };
    };
in {
  imports = [../sops];

  sops.secrets."cliproxy/api_key".sopsFile = ../../../../secrets/clients/cliproxy.yaml;

  programs.opencode = {
    enable = true;
    package = inputs.llm-agents.packages.${pkgs.stdenv.hostPlatform.system}.opencode2;

    settings = {
      # 版本跟着 flake.lock 走。
      update = "disable";
      model = "ninfer/muse-glimmer-1.5-30b";
      providers = {
        ninfer = {
          name = "NInfer";
          package = "@opencode/ai/providers/openai-compatible";
          settings = {
            baseURL = "http://taipan:8000/v1";
            apiKey = "ninfer";
          };
          models = {
            "qwen4-35b-a3b" = ninfer 262144 "Qwen4 35B-A3B" null;
            "qwen4-35b-a3b-uncensored" = ninfer 262144 "Qwen4 35B-A3B Uncensored" null;
            "gemma4-26b-a4b-uncensored" = ninfer 262144 "Gemma 4 26B-A4B Uncensored" null;
            "muse-glimmer-1.5-30b" = ninfer 262144 "Muse Glimmer 1.5 30B" ["low" "medium" "high" "xhigh"];
            "muse-glimmer-1.5-30b-uncensored" = ninfer 524288 "Muse Glimmer 1.5 30B Uncensored" ["none" "low" "medium" "high" "xhigh"];
          };
        };
        cliproxy = {
          name = "CLIProxy (${config.my.fleet.placements.cliproxy.host})";
          package = "@opencode/ai/providers/openai/responses";
          settings = cliproxySettings;
          models =
            lib.genAttrs cliproxy.gpt.ids (id: gpt cliproxy.gpt id id)
            // lib.genAttrs codex62.ids (id: gpt codex62.models.${id} codex62.models.${id}.name id)
            // rewind;
        };
        # CLIProxy 把 opencode/ 前缀转到 OpenCode Go 的 Chat Completions,所以单独一个 provider。
        cliproxy-chat = {
          name = "CLIProxy Chat (${config.my.fleet.placements.cliproxy.host})";
          package = "@opencode/ai/providers/openai-compatible";
          compatibility.maxTokensField = "max_tokens";
          settings = cliproxySettings;
          models = lib.listToAttrs (map (id: let
            model = cliproxy.opencode.models.${id};
          in
            lib.nameValuePair "opencode/${id}" (chat {
                inherit (model) name efforts;
                input = model.modalities;
                limit = {inherit (cliproxy.opencode) context output;};
              }
              // {cost = cost pricing.${id};})) ["kimi-k3.1-pro"]);
        };
      };
    };

    themes.evergarden-winter.theme = import ./evergarden-winter.nix {inherit lib;};
  };

  # opencode 在设置面板里改的东西也写进 cli.json,所以只合并这几项,不接管整个文件。
  home.activation.opencodeCliSettings = lib.hm.dag.entryAfter ["writeBoundary"] ''
    run ${pkgs.python3}/bin/python ${../../../../scripts/merge-json-settings.py} \
      ${lib.escapeShellArg "${config.xdg.configHome}/opencode/cli.json"} \
      ${lib.escapeShellArg (builtins.toJSON {
      theme.name = "evergarden-winter";
      # 上游默认关:附件和工具返回的图片,在对话里和输入框上方显示。
      session.image_preview = true;
      prompt.image_preview = true;
    })}
  '';
}
