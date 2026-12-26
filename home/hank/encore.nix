# hank 在 encore 上的东西。
{
  config,
  lib,
  ...
}: {
  imports = [./modules/sops];

  # Claude 的 OAuth token:经 sops-nix 渲染成 env 文件,登录 shell 时 source,
  # 不进 nix store。
  sops.secrets."claude_code/oauth_token".sopsFile = ../../secrets/clients/claude-code.yaml;
  sops.templates."claude-code-oauth-token.env".content = "export CLAUDE_CODE_OAUTH_TOKEN=${config.sops.placeholder."claude_code/oauth_token"}";
  home.sessionVariablesExtra = ''
    if [ -r ${lib.escapeShellArg config.sops.templates."claude-code-oauth-token.env".path} ]; then
      . ${lib.escapeShellArg config.sops.templates."claude-code-oauth-token.env".path}
    fi
  '';

  # 休眠的两个键由这台 system.nix 的 dconf 数据库锁定,home 不能再写。
  dconf.settings."org/gnome/settings-daemon/plugins/power" = lib.mkForce {};
}
