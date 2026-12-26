# fendada 在 encore 上的配置：暂时借用 linwhite 的桌面环境与视觉样式。
{
  config,
  lib,
  ...
}: {
  imports = [
    ./modules/sops
    ../linwhite/encore.nix
    ../linwhite/modules/gui/linux.nix
    ../linwhite/modules/ghostty/settings.nix
    ../linwhite/modules/wezterm.nix
    ../linwhite/modules/starship.nix
    ../linwhite/modules/zsh.nix
    ../linwhite/modules/tmux.nix
    ../linwhite/modules/fastfetch.nix
    ../linwhite/modules/yazi
    ../linwhite/modules/flat-white/fzf.nix
    ../linwhite/modules/flat-white/bat.nix
    ../linwhite/modules/flat-white/btop.nix
    ../linwhite/modules/flat-white/yazi.nix
    ../linwhite/modules/flat-white/vicinae.nix
  ];

  # Claude 的 OAuth token:经 sops-nix 渲染成 env 文件,登录 shell 时 source,
  # 不进 nix store。
  sops.secrets."claude_code/oauth_token".sopsFile = ../../secrets/clients/claude-code.yaml;
  sops.templates."claude-code-oauth-token.env".content = "export CLAUDE_CODE_OAUTH_TOKEN=${config.sops.placeholder."claude_code/oauth_token"}";
  home.sessionVariablesExtra = ''
    if [ -r ${lib.escapeShellArg config.sops.templates."claude-code-oauth-token.env".path} ]; then
      . ${lib.escapeShellArg config.sops.templates."claude-code-oauth-token.env".path}
    fi
  '';

  programs.bat.enable = true;
  programs.btop.enable = true;
  programs.wezterm.enable = config.programs.ghostty.enable;
}
