# 268v's desktop, on a machine that is also a server.
{
  config,
  inputs,
  lib,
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

  # The trackpad's pointer and scroll speeds of macOS, in a libinput that only GNOME
  # Shell loads: 268v's preload library pulls it in ahead of the stock one.
  # docs/decisions.md#asahi-trackpad
  programs.wsf.package =
    inputs.wayland-scroll-factor.packages.${pkgs.stdenv.hostPlatform.system}.default.overrideAttrs
    (old: {
      nativeBuildInputs = old.nativeBuildInputs ++ [pkgs.patchelf];
      # It took GNOME Shell's wrapper for GNOME Shell, now that libinput is there too.
      patches = (old.patches or []) ++ [./wsf-launcher.patch];
      postFixup = ''
        ${old.postFixup or ""}
        patchelf --add-needed ${lib.getLib (pkgs.libinput.overrideAttrs (old: {
          patches = (old.patches or []) ++ [./macos-touchpad.patch];
        }))}/lib/libinput.so.10 $out/lib/wayland-scroll-factor/libwsf_preload.so
      '';
    });
  # Unset, they leave the factor to `wsf set`, which works without logging in again.
  systemd.user.services."org.gnome.Shell@".environment = {
    WSF_SCROLL_VERTICAL_FACTOR = lib.mkForce null;
    WSF_SCROLL_HORIZONTAL_FACTOR = lib.mkForce null;
  };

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
