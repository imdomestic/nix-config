{pkgs, ...}: let
  uuid = "tight-clock@hank";
  tight-clock = pkgs.runCommandLocal "gnome-shell-extension-tight-clock" {passthru.extensionUuid = uuid;} ''
    dir=$out/share/gnome-shell/extensions/${uuid}
    install -Dm444 ${./metadata.json} $dir/metadata.json
    install -Dm444 ${./extension.js} $dir/extension.js
    install -Dm444 ${./stylesheet.css} $dir/stylesheet.css
  '';
in {
  programs.gnome-shell = {
    enable = true;
    extensions = [{package = tight-clock;}];
  };
}
