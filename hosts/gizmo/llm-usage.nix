{
  config,
  pkgs,
  ...
}: let
  cliproxy = config.services.cliproxy;
  textfiles = config.my.telemetry.textfileDir;
  script = ./llm-usage.py;
  hardening = {
    Type = "oneshot";
    ReadWritePaths = [textfiles];
    ProtectSystem = "strict";
    ProtectHome = true;
    PrivateTmp = true;
    NoNewPrivileges = true;
  };
in {
  # CLIProxy 每个请求的用量进一个队列，管理接口取一条少一条；队列只留一小时，
  # 下面每分钟取一次。见 docs/services/cliproxy.md#usage。
  services.cliproxy.settings = {
    usage-statistics-enabled = true;
    redis-usage-queue-retention-seconds = 3600;
  };

  systemd.services.cliproxy-usage-metrics = {
    after = ["cliproxy.service"];
    serviceConfig =
      hardening
      // {
        StateDirectory = "cliproxy-usage";
        EnvironmentFile = config.sops.templates."cli-proxy-api.env".path;
        ExecStart = "${pkgs.python3}/bin/python3 ${script} usage --url http://${cliproxy.bindAddress}:${toString cliproxy.port}/v0/management/usage-queue --state /var/lib/cliproxy-usage/state.json --output ${textfiles}/cliproxy_usage.prom";
      };
  };
  systemd.timers.cliproxy-usage-metrics = {
    wantedBy = ["timers.target"];
    timerConfig = {
      OnBootSec = "1m";
      OnUnitActiveSec = "1m";
    };
  };

  # agy-proxy 的额度不再定时查：docs/decisions.md#agy-no-quota-polling。

  # 各 Codex 号每个窗口用了多少，用它自己的 token 问 ChatGPT，和 Codex CLI 一样。
  systemd.services.codex-quota-metrics = {
    serviceConfig =
      hardening
      // {
        ReadOnlyPaths = ["/var/lib/cli-proxy-api/auths"];
        ExecStart = "${pkgs.python3}/bin/python3 ${script} quota --auths /var/lib/cli-proxy-api/auths --output ${textfiles}/codex_quota.prom";
      };
  };
  systemd.timers.codex-quota-metrics = {
    wantedBy = ["timers.target"];
    timerConfig = {
      OnBootSec = "3m";
      OnUnitActiveSec = "10m";
    };
  };
}
