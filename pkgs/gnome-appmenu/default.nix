{
  lib,
  stdenvNoCC,
  fetchFromGitHub,
  glib,
  python3,
}: let
  extensionUuid = "appmenu@ChathurangaBW.github.io";
in
  stdenvNoCC.mkDerivation {
    pname = "gnome-shell-extension-appmenu";
    version = "5.7.1";

    src = fetchFromGitHub {
      owner = "ChathurangaBW";
      repo = "AppMenu";
      rev = "edd9373261995f64d5f7e82a0c3eb74a63768a18";
      hash = "sha256-GVYkH6tVBPw30pecf6yraDWVPrfqcvaqs66KCbMC2Ig=";
    };

    nativeBuildInputs = [glib python3];
    dontConfigure = true;
    # Scope the distro-icon rule so it cannot resize GNOME's status icons.
    postPatch = ''
      substituteInPlace stylesheet.css \
        --replace-fail '.system-status-icon {' '.appmenu-panel-button .system-status-icon {'
    '';
    buildPhase = ''
      runHook preBuild
      glib-compile-schemas --strict schemas
      python3 build-locale.py compile
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      extensionDir="$out/share/gnome-shell/extensions/${extensionUuid}"
      mkdir -p "$extensionDir"
      cp -r *.js *.css metadata.json icons.json actions menus icons locale schemas "$extensionDir/"
      runHook postInstall
    '';

    passthru = {inherit extensionUuid;};
    meta = {
      description = "Application menus in the GNOME top panel, with shortcut fallbacks";
      homepage = "https://github.com/ChathurangaBW/AppMenu";
      license = lib.licenses.gpl3Plus;
      platforms = lib.platforms.linux;
    };
  }
