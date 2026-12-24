{
  config,
  lib,
  pkgs,
  ...
}: let
  evergardenPalettes = import ../palettes/evergarden.nix;
  kansoDark = (import ../palettes/kanso-zen.nix).colors;

  # Kanso 四个变体的色板，与 modules/pi/kanso.nix 一致。
  kansoPalettes = {
    kanso-zen =
      kansoDark
      // {
        bg0 = kansoDark.zenBg0;
        bg1 = kansoDark.zenBg1;
        bg2 = kansoDark.zenBg2;
        bg3 = kansoDark.zenBg3;
      };
    kanso-ink =
      kansoDark
      // {
        bg0 = "#14171d";
        bg1 = "#1f1f26";
        bg2 = "#22262D";
        bg3 = "#393B44";
      };
    kanso-mist =
      kansoDark
      // {
        bg0 = "#22262D";
        bg1 = "#2a2c35";
        bg2 = "#393B44";
        bg3 = "#393B44";
      };
    kanso-pearl = {
      bg0 = "#f2f1ef";
      bg1 = "#e2e1df";
      bg2 = "#e2e1df";
      bg3 = "#dddddb";
      fg = "#22262D";
      gray2 = "#545464";
      gray3 = "#6D6D69";
      gray4 = "#6D6D69";
      gray5 = "#9F9F99";
      red = "#e82424";
      red3 = "#c84053";
      yellow = "#e98a00";
      yellow2 = "#836f4a";
      yellow3 = "#77713f";
      green = "#6f894e";
      green3 = "#6f894e";
      blue = "#6693bf";
      blue2 = "#5a7785";
      blue3 = "#4d699b";
      violet = "#624c83";
      violet2 = "#624c83";
      pink = "#b35b79";
      aqua = "#597b75";
      diffGreen = "#b7d0ae";
      diffRed = "#d9a594";
      gitGreen = "#6e915f";
      gitRed = "#d7474b";
    };
  };

  kansoNames = {
    kanso-zen = "Kanso Zen";
    kanso-ink = "Kanso Ink";
    kanso-mist = "Kanso Mist";
    kanso-pearl = "Kanso Pearl";
  };

  mkEvergardenTheme = pal: let
    c = pal.colors;
    light = pal.appearance == "light";
  in {
    inherit (pal) name;
    base =
      if light
      then "light"
      else "dark";
    inherit light;
    paintScreen = false;
    colors =
      {
        bg = c.base;
        fg = c.text;
        accent = c.green;
        border = c.overlay1;
        userFg = c.blue;
        agentFg = c.green;
        addFg = c.green;
        addBg = c.diffAddBg;
        removeFg = c.red;
        removeBg = c.diffDelBg;
        lineNumFg = c.overlay0;
        toolFg = c.aqua;
        taskFg = c.purple;
        errorFg = c.red;
        warningFg = c.yellow;
        linkFg = c.blue;
        mutedFg = c.subtext0;
        dimFg = c.overlay2;
        hoverBg = c.surface0;
        searchBg = c.surface1;
        searchActiveBg = c.surface2;
      }
      // lib.optionalAttrs (c ? diffAddWord) {addWordBg = c.diffAddWord;}
      // lib.optionalAttrs (c ? diffDelWord) {removeWordBg = c.diffDelWord;};
    code = {
      keyword = c.red;
      string = c.lime;
      comment = c.overlay2;
      number = c.pink;
      type = c.yellow;
      func = c.green;
      atom = c.orange;
      variable = c.text;
      builtin = c.aqua;
      operator = c.subtext0;
      meta = c.purple;
      property = c.skye;
      tag = c.red;
    };
  };

  mkKansoTheme = slug: c: let
    light = slug == "kanso-pearl";
  in {
    name = kansoNames.${slug};
    base =
      if light
      then "light"
      else "dark";
    inherit light;
    paintScreen = false;
    colors = {
      bg = c.bg0;
      fg = c.fg;
      accent = c.blue3;
      border = c.gray5;
      userFg = c.blue3;
      agentFg = c.green;
      addFg = c.gitGreen;
      addBg = c.diffGreen;
      removeFg =
        if light
        then c.gitRed
        else c.red3;
      removeBg = c.diffRed;
      lineNumFg = c.gray5;
      toolFg = c.aqua;
      taskFg = c.violet;
      errorFg = c.red;
      warningFg = c.yellow;
      linkFg = c.blue3;
      mutedFg = c.gray2;
      dimFg = c.gray4;
      hoverBg = c.bg2;
      searchBg = c.bg3;
      searchActiveBg = c.bg3;
    };
    code = {
      keyword = c.violet2;
      string = c.green3;
      comment = c.gray4;
      number = c.pink;
      type = c.aqua;
      func = c.blue3;
      atom = c.pink;
      variable = c.fg;
      builtin = c.blue2;
      operator = c.gray3;
      meta = c.violet;
      property = c.yellow3;
      tag = c.red3;
    };
  };

  themes =
    (lib.mapAttrs (_: mkEvergardenTheme) evergardenPalettes)
    // (lib.mapAttrs mkKansoTheme kansoPalettes);

  statuslinePath = "${config.home.homeDirectory}/.gemini/antigravity-cli/statusline-command.sh";
in {
  home.file =
    {
      ".gemini/antigravity-cli/statusline-command.sh" = {
        source = ./statusline.sh;
        executable = true;
      };
    }
    // (lib.mapAttrs' (slug: theme:
      lib.nameValuePair ".gemini/antigravity-cli/themes/${slug}.json" {
        text = builtins.toJSON theme;
      })
    themes);

  # agy-cli 没有 Home Manager 模块；只合并声明的字段，保留 /model、/theme 等运行时写入。
  home.activation.antigravityCliSettings = lib.hm.dag.entryAfter ["writeBoundary"] ''
    run ${pkgs.python3}/bin/python ${../../../../scripts/merge-json-settings.py} \
      ${lib.escapeShellArg "${config.home.homeDirectory}/.gemini/antigravity-cli/settings.json"} \
      ${lib.escapeShellArg (builtins.toJSON {
      statusLine = {
        type = "command";
        command = "bash ${statuslinePath}";
      };
      # accept-edits 不自动开终端沙盒(避免 auto 模式下 sandbox-exec 拦 nix zsh)，
      # 配合 always-proceed 让编辑与命令直接在本机免审批运行。
      agentMode = "accept-edits";
      enableTerminalSandbox = false;
      toolPermission = "always-proceed";
    })}
  '';
}
