# 268v's desktop, on a machine that is also a server.
{
  config,
  pkgs,
  ...
}: {
  imports = [../268v/desktop.nix];

  # GDM's own idle suspend, for when nobody is logged in.
  services.displayManager.gdm.autoSuspend = false;

  # The strip beside the notch too: 3024x1964, not 3024x1890. home/hank/asahi.nix
  # fits the top bar to it.
  boot.kernelParams = ["appledrm.show_notch=1"];

  # The CPU is too slow to speed up for 120 Hz: a third of an animation's frames came
  # late. So GNOME Shell, and not the programs it starts, never runs on a slow clock.
  # docs/incidents.md#asahi-animation-judder
  systemd.user.services."org.gnome.Shell@".serviceConfig.ExecStartPost = [
    "-${pkgs.util-linux}/bin/uclampset --all-tasks -m 500 -p $MAINPID"
    "-${pkgs.util-linux}/bin/chrt --other --reset-on-fork -p 0 $MAINPID"
  ];

  # Command and Option trade places on the built-in keyboard, so that Alt is next to
  # the space bar. An id of its own replaces the default keyboard, hence its keys here.
  services.keyd.keyboards.internal = {
    ids = ["05ac:0342:89b7fedc"]; # in full: the trackpad is 05ac:0342 too
    settings.main =
      config.services.keyd.keyboards.default.settings.main
      // {
        leftmeta = "layer(alt)";
        leftalt = "layer(meta)";
        rightmeta = "layer(altgr)";
        rightalt = "layer(meta)";
      };
  };
}
