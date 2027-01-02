# asahi's home on RHEL 10 (hosts/rhel): what NixOS does for it there, done from here.
{
  config,
  lib,
  pkgs,
  ...
}: {
  imports = [./asahi.nix];

  # Session paths, and Mesa for programs from Nix: RHEL's own is for RHEL's programs.
  # A new Mesa needs the `sudo …/non-nixos-gpu-setup` the activation prints.
  targets.genericLinux.enable = true;

  # The login shell is RHEL's zsh, so that logging in doesn't depend on Nix. Its glibc is
  # too old for the compiled plugins, so an interactive one becomes Nix's.
  programs.hankZsh.extraEnv = ''
    # Inherited, it would keep the next zsh from reading this file.
    typeset +x ZDOTDIR
    if [[ -o interactive && "$MODULE_PATH" != /nix/store/* ]]; then
      () {
        local -a flags=(-i)
        [[ -o login ]] && flags+=(-l)
        # After -c "…" comes $0, and only then the arguments.
        (( ''${+ZSH_EXECUTION_STRING} )) && flags+=(-c "$ZSH_EXECUTION_STRING" "$1")
        exec ${lib.getExe config.programs.hankZsh.package} "''${flags[@]}" "''${@:2}"
      } "$0" "$@"
    fi
  '';

  # Homes of kind "home" get no Ghostty (modules/ghostty); RHEL has none to offer.
  programs.ghostty = {
    package = lib.mkForce pkgs.ghostty;
    systemd.enable = lib.mkForce true;
    # Directly: its shell integration doesn't survive the change of zsh above.
    settings.command = lib.getExe config.programs.hankZsh.package;
  };

  home.packages = [
    pkgs.wl-clipboard # gh, among others, copies through wl-copy

    # system/modules/nerdfonts, as far as this home names them. Noto CJK is RHEL's.
    (pkgs.callPackage ../../pkgs/recursive-mono-cascadia-italic {})
    pkgs.dejavu_fonts
    pkgs.noto-fonts-color-emoji
  ];

  # hosts/asahi/desktop.nix: GNOME Shell never on a slow clock, for 120 Hz animations.
  # A drop-in, which Home Manager has no option for; the unit is RHEL's.
  # docs/incidents.md#asahi-animation-judder
  xdg.configFile."systemd/user/org.gnome.Shell@.service.d/uclamp.conf".text = lib.generators.toINI {listsAsDuplicateKeys = true;} {
    Unit.X-SwitchMethod = "keep-old"; # restarting it ends the session
    Service.ExecStartPost = [
      "-/usr/bin/uclampset --all-tasks -m 500 -p $MAINPID"
      "-/usr/bin/chrt --other --reset-on-fork -p 0 $MAINPID"
    ];
  };

  dconf.settings = {
    # Sizes in scaled pixels, as GNOME 51 has them without asking: 49 took asahi.nix's
    # height of the top bar for half of it.
    "org/gnome/mutter".experimental-features = ["scale-monitor-framebuffer" "xwayland-native-scaling"];
    # RHEL's red hat. The extension shows a name without "-logo" in it as text.
    "org/gnome/shell/extensions/appmenu".menu-icon = lib.mkForce "fedora-logo-icon";
    # RHEL's GNOME Shell has that hat here too, in place of the workspace dots.
    "org/gnome/shell/extensions/just-perfection".activities-button = false;
    # It fights the brightness keys: GNOME Shell 49 jumps between the two values.
    "org/gnome/settings-daemon/plugins/power".ambient-enabled = false;
  };
}
