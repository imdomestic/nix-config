# CLIProxy 的对话模型，opencode 与 pi 共用这一份。Gemini 不在这里：它们走
# agy-proxy，见 agy-gemini.nix 和 antigravity-hydrogen.nix。
# GPT 走 Responses。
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
}
