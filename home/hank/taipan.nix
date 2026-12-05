# hank 在 taipan 上的东西。
#
# Claude 桌面版常驻在一个无头 X 显示上，开机就起（靠 host.nix 里的 linger），
# 手机 app 派任务给它不需要有人登录 GNOME。要看它的窗口：
#   ssh -L 5991:localhost:5991 taipan，再 open vnc://localhost:5991，
#   密码是 sops -d secrets/clients/claude-vnc.yaml 里的那个。
{
  config,
  inputs,
  lib,
  pkgs,
  ...
}: let
  display = ":91";
  # GNOME 里点开的和无头常驻的是同一份 ~/.config/Claude；固定 basic 存储，
  # 两边才都能解开登录凭据（无头那边没有解锁的 gnome-keyring）。
  claude = inputs.llm-agents.packages.${pkgs.stdenv.hostPlatform.system}.claude-desktop.override {
    commandLineArgs = "--password-store=basic";
  };
in {
  imports = [./modules/sops];

  home.packages = [claude];

  # VNC 认证只用前 8 个字符，macOS 自带的屏幕共享不肯连没有密码的 VNC。
  sops.secrets."claude_vnc/password".sopsFile = ../../secrets/clients/claude-vnc.yaml;

  systemd.user.services = {
    claude-xvfb = {
      Unit.Description = "Headless X display ${display} for Claude desktop";
      Service = {
        ExecStart = "${lib.getExe' pkgs.xorg-server "Xvfb"} ${display} -screen 0 1600x1000x24 -nolisten tcp";
        Restart = "on-failure";
      };
    };

    # 登录时 Claude 会在这块显示上开浏览器；没有窗口管理器就切不到它前面。
    claude-wm = {
      Unit = {
        Description = "Window manager for Claude's headless display";
        Requires = ["claude-xvfb.service"];
        After = ["claude-xvfb.service"];
      };
      Service = {
        Environment = ["DISPLAY=${display}"];
        ExecStartPre = "${lib.getExe' pkgs.coreutils "sleep"} 2";
        ExecStart = lib.getExe' pkgs.icewm "icewm";
        Restart = "on-failure";
      };
      Install.WantedBy = ["claude-desktop.service"];
    };

    claude-desktop = {
      Unit = {
        Description = "Claude desktop, headless";
        # home-sync 每小时激活一次；新版本等下次重启再用，别打断手机派来的任务。
        X-RestartIfChanged = false;
        Requires = ["claude-xvfb.service"];
        After = ["claude-xvfb.service"];
      };
      Service = {
        Environment = [
          "DISPLAY=${display}"
          # Cowork 的虚拟机用 PATH 上的 qemu（包里不带）。
          "PATH=${lib.makeBinPath [pkgs.qemu_kvm]}:${config.home.profileDirectory}/bin:/run/wrappers/bin:/run/current-system/sw/bin"
        ];
        # 登进 GNOME 后 user manager 里会有 WAYLAND_DISPLAY，别让它跑到 Wayland 上去。
        UnsetEnvironment = ["WAYLAND_DISPLAY"];
        ExecStartPre = "${lib.getExe' pkgs.coreutils "sleep"} 2";
        ExecStart = "${lib.getExe claude} --ozone-platform=x11";
        Restart = "on-failure";
        RestartSec = 10;
      };
      Install.WantedBy = ["default.target"];
    };

    claude-vnc = {
      Unit = {
        Description = "VNC view of Claude's headless display, localhost only";
        Requires = ["claude-xvfb.service"];
        Wants = ["sops-nix.service"];
        After = ["claude-xvfb.service" "sops-nix.service"];
      };
      Service = {
        ExecStartPre = "${lib.getExe' pkgs.coreutils "sleep"} 2";
        ExecStart = "${lib.getExe pkgs.x11vnc} -display ${display} -localhost -rfbport 5991 -forever -shared -passwdfile ${config.sops.secrets."claude_vnc/password".path} -quiet";
        Restart = "on-failure";
      };
      Install.WantedBy = ["claude-desktop.service"];
    };
  };
}
