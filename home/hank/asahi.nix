# The top bar around the notch of the built-in screen, which hosts/asahi/desktop.nix
# turns on.
{lib, ...}: {
  imports = [./modules/tight-clock];

  dconf.settings = {
    # As tall as the notch: 74 pixels at 200 %.
    "org/gnome/shell/extensions/just-perfection".panel-size = 37;
    # Nothing in the middle; the clock in the corner, as on macOS.
    "org/gnome/shell/extensions/top-bar-organizer-plus" = {
      center-box-order = lib.mkForce [];
      right-box-order = lib.mkForce [
        "screenRecording"
        "screenSharing"
        "dwellClick"
        "a11y"
        "keyboard"
        "activities"
        "quickSettings"
        "dateMenu"
      ];
    };
  };
}
