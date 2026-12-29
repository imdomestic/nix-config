# The console on the built-in screen: kmscon, drawn on the GPU.
{
  lib,
  pkgs,
  ...
}: let
  inherit (import ../../home/hank/modules/palettes/kanso-zen.nix) colors;
  rgb = hex: lib.concatMapStringsSep "," (i: toString (lib.fromHexString (builtins.substring i 2 hex))) [1 3 5];
  # The same 16 as hank's ghostty; the palette file lacks three of them.
  palette = lib.mapAttrs' (name: hex: lib.nameValuePair "palette-${name}" (rgb hex)) (with colors; {
    foreground = fg;
    background = zenBg0;
    black = zenBg0;
    red = red3;
    green = green3;
    yellow = yellow3;
    blue = blue3;
    magenta = pink;
    cyan = aqua;
    light-grey = gray2;
    dark-grey = gray5;
    light-red = "#e46876";
    light-green = "#87a987";
    light-yellow = yellow2;
    light-blue = blue;
    light-magenta = violet;
    light-cyan = "#7aa89f";
    white = fg;
  });
in {
  hardware.graphics.enable = true;

  services.kmscon = {
    enable = true;
    # No option sets the default cursor: a steady bar where no program asked for
    # another (nvim still does).
    package = pkgs.kmscon.overrideAttrs (old: {
      postPatch =
        (old.postPatch or "")
        + ''
          substituteInPlace src/render/text.c --replace-fail \
            'style = tsm_screen_get_cursor_style(con);' \
            'style = tsm_screen_get_cursor_style(con);
             if (style == TSM_SCREEN_CURSOR_DEFAULT)
               style = TSM_SCREEN_CURSOR_VBAR_STEADY;'
        '';
    });
    config =
      {
        hwaccel = true;
        font-name = "RecMonoSmCasual Nerd Font Mono";
        # Line height in pixels: 5 mm on this 254 ppi panel, as ghostty's 15 pt is on
        # hank's 24.5" 1080p monitor.
        font-size = 50;
        sb-size = 10000;
        palette = "custom";
      }
      // palette;
  };

  fonts.packages = [
    (pkgs.callPackage ../../pkgs/recursive-mono-cascadia-italic {})
    pkgs.noto-fonts-cjk-sans
  ];
}
