# hank 在 praxic 上的东西。
{pkgs, ...}: {
  imports = [
    ./modules/postgresql
    ./modules/rex/tailnet-relay.nix
    ./modules/tailscale
  ];

  my.vscode.enable = true;

  programs.hankZsh.extraConfig = ''
    alias matlabcli="/Applications/MATLAB_R2025a.app/bin/matlab -nodesktop -nosplash"
  '';

  # 用来推别的机器,不是这台 Mac 自己要的。
  home.packages = with pkgs; [
    nixos-rebuild
    nixos-rebuild-ng
  ];
}
