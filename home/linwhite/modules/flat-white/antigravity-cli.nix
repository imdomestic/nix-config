# Antigravity CLI 没有原生 HM 模块；主题文件直接写入，colorScheme 经可写 JSON 合并。
{
  config,
  lib,
  pkgs,
  ...
}: let
  palette = import ./palette.nix;
  c = palette.colors;

  # 原生 JSON 主题：https://antigravity.google/docs/themes.md 。
  # 不写 base，polarity 由 light 显式指定；paintScreen 让非 Flat White 终端也同步底色与光标。
  # addBg/addWordBg/removeBg/removeWordBg 留空，由 agy 按 bg 与 addFg/removeFg 自动混色。
  theme = {
    name = palette.name;
    light = false;
    paintScreen = true;
    cursor = c.cursor;
    colors = {
      bg = c.background;
      fg = c.foreground;
      accent = c.color4;
      border = c.selection_bg;
      userFg = c.color12;
      agentFg = c.color2;
      addFg = c.color2;
      removeFg = c.color1;
      lineNumFg = c.color8;
      toolFg = c.color6;
      taskFg = c.color5;
      errorFg = c.color1;
      warningFg = c.color3;
      linkFg = c.color4;
      mutedFg = c.color8;
      dimFg = c.color8;
      hoverBg = c.color0;
      searchBg = c.selection_bg;
      searchActiveBg = c.color8;
    };
    code = {
      keyword = c.color3;
      string = c.color2;
      comment = c.color8;
      number = c.color5;
      type = c.color6;
      func = c.color4;
      atom = c.color5;
      variable = c.foreground;
      builtin = c.color4;
      operator = c.color6;
      meta = c.color5;
      property = c.color6;
      tag = c.color3;
    };
  };
in {
  home.file.".gemini/antigravity-cli/themes/flat-white.json".text = builtins.toJSON theme;

  home.activation.antigravityCliTheme = lib.hm.dag.entryAfter ["writeBoundary"] ''
    run ${pkgs.python3}/bin/python ${../../../../scripts/merge-json-settings.py} \
      ${lib.escapeShellArg "${config.home.homeDirectory}/.gemini/antigravity-cli/settings.json"} \
      ${lib.escapeShellArg (builtins.toJSON {colorScheme = palette.name;})}
  '';
}
