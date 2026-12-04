# 每 10 分钟把 iCloud 里的 Obsidian vault 提交并推到 GitHub（launchd 标签 org.nixos.vault-backup）。
{...}: let
  user = "hank";
  home = "/Users/${user}";
  logFile = "${home}/Library/Logs/vault-backup.log";
in {
  launchd.user.agents.vault-backup.serviceConfig = {
    # TCC 把 iCloud Drive 的访问算在 launchd 起的那个程序头上（exec 之后也不变），
    # 所以第一个参数必须就是被授予「完全磁盘访问权限」的 /bin/bash：
    # 系统自带、签名稳定，授权不会随 nix 重建失效。
    ProgramArguments = [
      "/bin/bash"
      "-c"
      "/bin/wait4path /nix/store && exec /bin/bash ${./vault-backup.sh}"
    ];
    StartInterval = 600;
    RunAtLoad = true;
    EnvironmentVariables = {
      HOME = home;
      # git 的凭据助手（nix 装的 gh 等）在这里
      PATH = "/etc/profiles/per-user/${user}/bin:/run/current-system/sw/bin:/usr/bin:/bin";
    };
    StandardOutPath = logFile;
    StandardErrorPath = logFile;
  };
}
