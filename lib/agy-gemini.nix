# agy-proxy 上的 Gemini Flash 系列（Antigravity 订阅），客户端共用这一份；
# Gemini 4 Hydrogen 在 antigravity-hydrogen.nix。见 docs/agy-proxy.md。
{
  context = 1048576;
  models = {
    "gemini-3-flash" = {
      name = "Gemini 3 Flash";
      output = 65536;
    };
    # One ID, the thinking level per request: low, medium or high
    # (MINIMAL and XHIGH are refused). It replaced flash-low/-medium/-high.
    "gemini-3.8-flash-tiered" = {
      name = "Gemini 3.8 Flash";
      output = 65536;
    };
    "gemini-3.1-flash-lite" = {
      name = "Gemini 3.1 Flash Lite";
      output = 65535;
    };
    "gemini-3.5-flash-lite" = {
      name = "Gemini 3.5 Flash Lite";
      output = 65535;
    };
  };
}
