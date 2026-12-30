{
  config,
  lib,
  pkgs,
  ...
}: let
  statuslinePath = "${config.home.homeDirectory}/.gemini/antigravity-cli/statusline-command.sh";
in {
  home.file.".gemini/antigravity-cli/statusline-command.sh" = {
    source = ./statusline.sh;
    executable = true;
  };

  # 与 pi 的 terminal.images = "kitty" 和 tmux allow-passthrough 保持一致。
  home.sessionVariables.AGY_CLI_GRAPHICS = "kitty";

  # agy-cli 没有原生 HM 模块；只合并声明的界面字段，保留 /model、权限等运行时写入。
  home.activation.antigravityCliSettings = lib.hm.dag.entryAfter ["writeBoundary"] ''
    run ${pkgs.python3}/bin/python ${../../../../scripts/merge-json-settings.py} \
      ${lib.escapeShellArg "${config.home.homeDirectory}/.gemini/antigravity-cli/settings.json"} \
      ${lib.escapeShellArg (builtins.toJSON {
      statusLine = {
        type = "command";
        command = "bash ${statuslinePath}";
      };
      # 与 pi 的 showHardwareCursor = true 对齐，让 Ghostty 光标与 shader 生效。
      useTerminalCursor = true;
      showTips = false;
      showFeedbackSurvey = false;
    })}
  '';
}
