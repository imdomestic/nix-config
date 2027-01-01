# What goes with hosts/asahi/desktop.nix: the top bar around the notch of the built-in
# screen, and Zen's share of the trackpad's scroll speed.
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

  # A touchpad's scroll goes 2.5 times as far in Zen as GNOME says, as in GTK programs,
  # and not 4 times. Zen doubles that again, also on macOS. Its profiles aren't ours, so
  # this only adds a line to them, which Zen reads when it starts.
  home.activation.zenTouchpadScroll = lib.hm.dag.entryAfter ["writeBoundary"] ''
    for prefs in "$HOME"/.var/app/app.zen_browser.zen/.zen/*/prefs.js; do
      [ -e "$prefs" ] || continue
      userJs="''${prefs%/*}/user.js"
      if ! grep -qs pixel_delta_mode_multiplier "$userJs"; then
        run sh -c 'echo "user_pref(\"apz.gtk.pangesture.pixel_delta_mode_multiplier\", \"25.0\");" >>"$1"' _ "$userJs"
      fi
    done
  '';
}
