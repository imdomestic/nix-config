# asahi's home on RHEL 10 (hosts/rhel): what NixOS does for it there, done from here.
{
  lib,
  pkgs,
  ...
}: {
  imports = [./asahi.nix];

  # Session paths, and Mesa for programs from Nix: RHEL's own is for RHEL's programs.
  # A new Mesa needs the `sudo …/non-nixos-gpu-setup` the activation prints.
  targets.genericLinux.enable = true;

  # Homes of kind "home" get no Ghostty (modules/ghostty); RHEL has none to offer.
  programs.ghostty = {
    package = lib.mkForce pkgs.ghostty;
    systemd.enable = lib.mkForce true;
  };

  # system/modules/nerdfonts, as far as this home names them. Noto CJK is RHEL's.
  home.packages = [
    (pkgs.callPackage ../../pkgs/recursive-mono-cascadia-italic {})
    pkgs.dejavu_fonts
    pkgs.noto-fonts-color-emoji
  ];

  dconf.settings = {
    # RHEL's icon themes don't have NixOS's logo.
    "org/gnome/shell/extensions/appmenu".menu-icon = lib.mkForce "start-here";
    # It fights the brightness keys: GNOME Shell 49 jumps between the two values.
    "org/gnome/settings-daemon/plugins/power".ambient-enabled = false;
  };
}
