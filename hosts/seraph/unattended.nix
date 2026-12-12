# seraph 无人值守：启动出错时自己重启，新的一代连续起不来就退回上一代，
# 卡死交给硬件看门狗。智能插座断电重启是最后一道，不在这里。
{
  config,
  pkgs,
  ...
}: {
  # 新写入的启动项带 +3 计数；健康检查通过（boot-complete.target）才算好，
  # 三次都没通过就被跳过。loader.conf 的 `default nixos-*` 不会落到 Windows 上。
  boot.loader.systemd-boot.bootCounting.enable = true;

  # initrd 里没有可用的紧急 shell（emergencyAccess = false），进了 emergency 只会
  # 停住。boot.panic_on_fail 让 NixOS 自带的 panic-on-fail.service 在那时触发
  # panic，panic=30 再在 30 秒后重启，启动计数接着往下走。
  boot.kernelParams = ["boot.panic_on_fail" "panic=30"];

  # 第二阶段挂载失败时不进 sulogin，跳过它接着启动，sshd 和 tailscale 照常起来。
  systemd.enableEmergencyMode = false;

  # 内核或 PID 1 卡死时由 sp5100_tco 强制重启；关机卡住 10 分钟也强制重启。
  systemd.settings.Manager = {
    RuntimeWatchdogSec = "30s";
    RebootWatchdogSec = "10min";
  };

  # 远程能登录才算启动成功。只被 boot-complete.target 需要，所以只在启动计数
  # 进行中（新的一代还没被确认）时运行；失败就重启，用掉一次计数。
  systemd.services.seraph-boot-healthy = {
    description = "sshd 与 tailscale 就绪才确认这次启动";
    requiredBy = ["boot-complete.target"];
    before = ["boot-complete.target"];
    after = ["sshd.service" "tailscaled.service" "network-online.target"];
    wants = ["network-online.target"];
    path = [pkgs.systemd config.services.tailscale.package];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      TimeoutStartSec = "6min";
    };
    unitConfig.FailureAction = "reboot";
    # 不要求外网通：断网时不该把好的一代判成坏的。tailscale ip 只看本机是否登录着。
    script = ''
      for _ in $(seq 60); do
        if systemctl is-active --quiet sshd.service tailscaled.service \
          && tailscale ip -4 >/dev/null 2>&1; then
          exit 0
        fi
        sleep 5
      done
      systemctl --no-pager status sshd.service tailscaled.service || true
      exit 1
    '';
  };
}
