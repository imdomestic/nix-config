# 268v's desktop, on a machine that is also a server.
{
  imports = [../268v/desktop.nix];

  # GDM's own idle suspend, for when nobody is logged in.
  services.displayManager.gdm.autoSuspend = false;
}
