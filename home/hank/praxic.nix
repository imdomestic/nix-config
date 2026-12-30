# hank 在 praxic 上的东西。
{
  lib,
  pkgs,
  ...
}: {
  imports = [
    ./modules/postgresql
    ./modules/rex/tailnet-relay.nix
    ./modules/tailscale
  ];

  my.vscode.enable = true;

  # 这台只用 Rex，不装 ghostty。它的 settings 仍要求值：rex 和 vscode 从那里读字体和配色。
  programs.ghostty.enable = lib.mkForce false;
  home.sessionVariables.TERMINAL = lib.mkForce null;

  programs.hankZsh.extraConfig = ''
    alias matlabcli="/Applications/MATLAB_R2025a.app/bin/matlab -nodesktop -nosplash"
  '';

  # Arc 2026-12-22 停服后会清掉登录状态。带着这个变量启动就用本地身份，不去核对账号；
  # 从 Dock 打开的程序只认 launchd 的环境，所以登录时设一次。
  launchd.agents.arc-local-mode = {
    enable = true;
    config = {
      ProgramArguments = ["/bin/launchctl" "setenv" "ARC_E2E_TESTS" "1"];
      RunAtLoad = true;
    };
  };

  # 用来推别的机器,不是这台 Mac 自己要的。
  home.packages = with pkgs; [
    nixos-rebuild
    nixos-rebuild-ng
  ];
}
