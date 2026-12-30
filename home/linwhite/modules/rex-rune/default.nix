# rex-rune：Rex 的非官方 Linux 客户端，见 docs/home/rex.md#linux-client。
{
  config,
  inputs,
  lib,
  pkgs,
  ...
}: let
  ghostty = config.programs.ghostty.settings;
  fonts = lib.toList ghostty.font-family;
  # ghostty 模块把标量存成列表，后写的生效。
  last = value: lib.last (lib.toList value);
  palette = import ../flat-white/palette.nix;
  json = pkgs.formats.json {};

  # rex-rune 自带 copy mode，也没有 client.window.close（关窗交给 Hyprland）。
  bindings =
    lib.mapAttrs (_: binding:
      if binding.action == "copy_mode"
      then {action = "pane.copy_mode";}
      else binding)
    (lib.filterAttrs (_: binding: binding.action != "client.window.close")
      (import ../rex/bindings.nix {inherit lib;}));

  # 设置页会改写 workspace.json，所以这里只是首次启动的初始值。
  initialSettings = json.generate "rex-rune-workspace.json" {
    chrome_theme = "custom:flat-white";
    terminal_theme = "follow_chrome";
    font_family = lib.head fonts;
    font_fallbacks = lib.tail fonts;
    font_size = last ghostty.font-size;
    font_size_unit = "pt";
    interface = {
      background_opacity = last ghostty.background-opacity;
      background_opacity_cells = last ghostty.background-opacity-cells;
    };
    terminal.cursor_style = last ghostty.cursor-style;
  };
in {
  home.packages = [inputs.rex-rune.packages.${pkgs.stdenv.hostPlatform.system}.default];

  xdg.configFile = {
    # 应用只读这个文件；在设置页录的快捷键存在 workspace.json，优先级更高。
    "rex-rune/shortcuts.json".source = json.generate "rex-rune-shortcuts.json" {
      shortcuts = lib.mapAttrsToList (keys: binding: {inherit keys;} // binding) bindings;
    };
    "rex-rune/themes/flat-white.json".source = json.generate "rex-rune-flat-white.json" {
      inherit (palette) name;
      appearance = "dark";
      ground = palette.colors.background;
      ink = palette.colors.foreground;
      accent = palette.colors.color4;
      terminal = {
        inherit (palette) ansi;
        inherit (palette.colors) background foreground cursor cursor_text;
        selection_background = palette.colors.selection_bg;
        selection_foreground = palette.colors.selection_fg;
      };
    };
  };

  home.activation.rexRuneSettings = lib.hm.dag.entryAfter ["linkGeneration"] ''
    settings=${lib.escapeShellArg "${config.xdg.configHome}/rex-rune/workspace.json"}
    if [[ ! -e "$settings" ]]; then
      run install -Dm600 ${initialSettings} "$settings"
    fi
  '';
}
