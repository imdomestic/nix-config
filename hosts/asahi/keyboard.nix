# The MacBook's built-in keyboard, also on rhel (the same machine).
{config, ...}: {
  # Command and Option trade places, so that Alt is next to the space bar. An id of
  # its own replaces the default keyboard, hence its keys here.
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
