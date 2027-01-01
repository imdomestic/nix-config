# The console on the built-in screen: kmscon, drawn on the GPU.
{lib, ...}: let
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
    config =
      {
        hwaccel = true;
        font-name = "RecMonoSmCasual Nerd Font Mono";
        # Line height in pixels: what ghostty's 15 pt is on a MacBook's own screen.
        font-size = 36;
        sb-size = 10000;
        palette = "custom";
      }
      // palette;
  };
}
