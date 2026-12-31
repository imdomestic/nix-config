# CLIProxy 的对话模型，opencode 与 pi 共用这一份。Antigravity 的 Gemini 不在
# 这里：它们走 agy-proxy，见 agy-gemini.nix 和 antigravity-hydrogen.nix。
# GPT 走 Responses；OpenCode Go 走 Chat Completions，保留推理与工具调用。
# 地址由 placements.cliproxy(flake/placements.nix)算出，max 和 h610 的
# gaoji profile 也从这里取。
{placement}: rec {
  origin = "http://${placement.tsName}:${toString placement.port}";
  baseUrl = "${origin}/v1";
  gpt = {
    context = 1050000;
    input = 922000;
    output = 128000;
    ids = [
      "gpt-6.1-sol"
      "gpt-6-astra"
      "gpt-6-sol"
      "gpt-6-luna"
      "gpt-5.6-sol"
      "gpt-5.6-terra"
      "gpt-5.6-luna"
      "gpt-5.5"
    ];
  };
  # Rewind 是有使用条件的提供商；见 docs/rewind.md#usage-conditions。
  rewind = {
    conditional = true;
    inherit (gpt) context input;
    output = 96000;
    models = {
      "rewind/gpt-5.6-luna" = "gpt-5.6-luna";
      "rewind/gpt-5.6-sol" = "gpt-5.6-sol";
      "rewind/gpt-5.6-terra" = "gpt-5.6-terra";
      "rewind/gpt-6-astra" = "gpt-6-astra";
      "rewind/gpt-6-luna" = "gpt-6-luna";
      "rewind/gpt-6-sol" = "gpt-6-sol";
      "rewind/gpt-6.1-sol" = "gpt-6.1-sol";
      "rewind/gpt-chat-latest" = "gpt-chat-latest";
    };
    # 未公布上限的动态别名用保守客户端预算，不代表上游能力。
    modelLimits."rewind/gpt-chat-latest" = {
      context = 128000;
      input = 111616;
      output = 16384;
    };
  };
  # OpenCode Go 订阅，经 CLIProxy 的 opencode/ 前缀。上下文统一按 262K 用，
  # 不开到上游的 1M。efforts 是 CLIProxy 放行的 reasoning_effort:Max 默认发
  # medium,Hy4 上游 none/low/medium/high 都收(2026-12-04 实测)。
  opencode = {
    baseUrl = "https://opencode.ai/inference/go/openai/v1";
    context = 262144;
    output = 65536;
    models = {
      "hy4-flash" = {
        name = "Hy4 Flash (OpenCode Go)";
        modalities = ["text" "image"];
        efforts = ["none" "low" "medium" "high"];
      };
      "hy4" = {
        name = "Hy4 (OpenCode Go)";
        modalities = ["text" "image"];
        efforts = ["none" "low" "medium" "high"];
      };
      # 同一个 ID,上游 2026-12-14 原地换成 1214。目录只列 low/high/max,
      # medium 照收(2026-12-15 实测),Max 默认就发它。
      "deepseek-v4.1-flash" = {
        name = "DeepSeek V4.1 Flash 1214 (OpenCode Go)";
        modalities = ["text" "image"];
        efforts = ["low" "medium" "high" "max"];
      };
      # 这两个不占 Go 的额度,但上游拿请求训练:Console 的隐私设置里要开着
      # "Allow paid endpoints that train on request data"。
      "beam-contributor" = {
        name = "Beam 1.0 Contributor (OpenCode Go)";
        modalities = ["text"];
        efforts = ["low" "medium" "high" "xhigh" "max"];
      };
      # 目录只列 low/high/max(默认 max),medium 照收(2026-12-18 实测);
      # 目录只写 Chat,Responses 上工具调用和推理两轮都正常(同日实测)。
      # 按 $2/$10 计,吃 Go 额度是 DeepSeek 的七倍左右。
      "kimi-k3.1-pro" = {
        name = "Kimi K3.1 Pro (OpenCode Go)";
        modalities = ["text" "image"];
        efforts = ["low" "medium" "high" "max"];
      };
      # 目录只列 low/high/max,none 和 medium 照收;Responses 上工具调用和推理
      # 两轮都正常(2026-12-31 实测)。Go 按标价 $0.3/$1.2 的四倍扣额度,K3.1 Pro
      # 是一倍,DeepSeek 0.6 倍(同日,各看一次返回的 allowance)。
      "kimi-k3.2-flash" = {
        name = "Kimi K3.2 Flash (OpenCode Go)";
        modalities = ["text" "image"];
        efforts = ["none" "low" "medium" "high" "max"];
      };
      # Meta 的,接替下架的 Muse Spark 1.3;不是 contributor 端点,不拿请求
      # 训练。上游推荐 Responses。
      "muse-ember-1.1" = {
        name = "Muse Ember 1.1 (OpenCode Go)";
        modalities = ["text" "image"];
        efforts = ["minimal" "low" "medium" "high" "xhigh" "max"];
      };
      # 匿名的限时免费模型,没有思考档位。
      "iceman-contributor-free" = {
        name = "Iceman Contributor Free (OpenCode Go)";
        modalities = ["text"];
      };
    };
  };
  # farmsharex 中转的 Gemini 4,自己的付费 key,经 CLIProxy 的 farm/ 前缀。
  # 自动缓存,收 reasoning_effort、工具和图片(2026-12-14 实测)。Max 直连它,
  # 不经 CLIProxy。
  farm = {
    baseUrl = "https://farmsharex.cn/v1";
    context = 262144;
    output = 65536;
    models = {
      "gemini-4-hydrogen" = "Gemini 4 Hydrogen (farm)";
      "gemini-4-neon" = "Gemini 4 Neon (farm)";
    };
  };
  # linwhite 在 farmsharex 上的独立订阅，经 CLIProxy 的 linwhite/ 前缀。
  # Max 直连它，不经 CLIProxy。
  linwhite = {
    baseUrl = "https://farmsharex.cn/v1";
    context = 262144;
    output = 65536;
    models = {
      "gemini-4-hydrogen" = "Gemini 4 Hydrogen (linwhite)";
      "gemini-4-neon" = "Gemini 4 Neon (linwhite)";
    };
  };
}
