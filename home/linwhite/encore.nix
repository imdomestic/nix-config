# linwhite 在 encore(MC 开发机)上的东西:MC 开发的工作流入口。
{
  config,
  lib,
  pkgs,
  ...
}: {
  imports = [
    ./modules/hyprland
    ./modules/rex-rune
    ./modules/sops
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
  # Flathub's build, not nixpkgs': cache.nixos.org has no bambu-studio, and
  # compiling it took tank down (docs/incidents.md#bambu-studio-build-oom).
  services.flatpak = {
    packages = ["com.bambulab.BambuStudio"];
    # Bambu Studio 只暴露 X11（XWayland），默认走核显会跨卡拷贝并闪白屏；
    # 强制走直连 HDMI-A-1 的 NVIDIA 独显，并禁用 WebKit 合成模式以减少重绘闪烁。
    overrides."com.bambulab.BambuStudio".Environment = {
      __NV_PRIME_RENDER_OFFLOAD = "1";
      __NV_PRIME_RENDER_OFFLOAD_PROVIDER = "NVIDIA-G0";
      __GLX_VENDOR_LIBRARY_NAME = "nvidia";
      __VK_LAYER_NV_optimus = "NVIDIA_only";
      WEBKIT_DISABLE_COMPOSITING_MODE = "1";
    };
  };
  # KMS 串流需要活动的屏幕；GNOME 自动熄屏后不会留下可捕获的 framebuffer。
  dconf.settings."org/gnome/desktop/session".idle-delay = lib.hm.gvariant.mkUint32 0;
  home.packages = [
    (pkgs.writeShellScriptBin "mc-build-remote" ''
      set -euo pipefail
      host="''${MC_SERVER_HOST:-seraph}"
      root="$(git rev-parse --show-toplevel)"
      # 构建与服务端使用独立副本，避免同步覆盖正在运行的服务端。
      rsync -az --delete --exclude '.git/' --exclude '.gradle/' \
        --exclude 'build/' --exclude 'runs/' --exclude '.direnv/' --exclude '.devenv/' \
        "$root/" "$host:chorus-build/"
      if (( $# == 0 )); then set -- build; fi
      printf -v tasks ' %q' "$@"
      ssh "$host" "cd ~/chorus-build && nix develop --no-pure-eval --max-jobs 2 --cores 4 --command ./gradlew --max-workers=8 $tasks"
    '')
    (pkgs.writeShellScriptBin "mc-client" ''
      #!/usr/bin/env bash
      # mc-client —— 在 encore 上（从 SSH / tmux 里）启动 Fabric 开发客户端。
      # 窗口会开在 encore 已登录的桌面会话上，你在 Mac 上用 Moonlight 看和操作。
      #
      #   mc-client            正常启动
      #   mc-client --debug    启动后停在 5005 端口等调试器；在 nvim 里 <leader>dc 选
      #                        "Attach: encore 本机客户端" 后游戏才继续加载
      #
      # 环境变量：
      #   MC_DGPU=0            不用独显（默认走 NVIDIA PRIME offload）
      set -euo pipefail

      root="$(git rev-parse --show-toplevel 2>/dev/null)" || {
        echo "mc-client: 请在 chorus 仓库里运行" >&2
        exit 1
      }
      cd "$root"

      # 1) SSH 会话里没有 DISPLAY / WAYLAND_DISPLAY，从 systemd 用户会话里借过来
      #    （桌面环境启动时会把这些变量导入 systemd --user）
      while IFS= read -r line; do
        case "$line" in
          DISPLAY=* | WAYLAND_DISPLAY=* | XAUTHORITY=* | XDG_SESSION_TYPE=*) export "''${line?}" ;;
        esac
      done < <(systemctl --user show-environment 2>/dev/null || true)
      export XDG_RUNTIME_DIR="''${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

      if [[ -z "''${DISPLAY:-}''${WAYLAND_DISPLAY:-}" ]]; then
        echo "mc-client: encore 上没有找到已登录的图形会话（检查 autoLogin，或先在本机登录一次）" >&2
        exit 1
      fi

      # 2) 笔记本混合显卡：让 MC 跑在 RTX 上而不是核显
      if [[ "''${MC_DGPU:-1}" == 1 ]]; then
        export __NV_PRIME_RENDER_OFFLOAD=1
        export __NV_PRIME_RENDER_OFFLOAD_PROVIDER=NVIDIA-G0
        export __GLX_VENDOR_LIBRARY_NAME=nvidia
        export __VK_LAYER_NV_optimus=NVIDIA_only
      fi

      # 3) 确保 devenv 已加载（JDK 25 + NixOS 运行库）。
      #    在 direnv 已生效的 shell 里直接跑；否则临时进一次 dev shell。
      args=(:fabric:runClient)
      if [[ "''${1:-}" == "--debug" ]]; then
        args+=(--debug-jvm)
        echo "mc-client: 等待调试器连接 127.0.0.1:5005 ……"
      fi

      if [[ -n "''${DEVENV_STATE:-}" ]]; then
        exec ./gradlew "''${args[@]}"
      else
        exec nix develop --no-pure-eval --command ./gradlew "''${args[@]}"
      fi
    '')
    (pkgs.writeShellScriptBin "mc-server-remote" ''
      #!/usr/bin/env bash
      # mc-server-remote —— 在 encore 上运行：同步工作副本到 seraph，运行 Fabric 服务端。
      # 用来测“真·客户端/服务端分离”：客户端在 encore，服务端在另一台机器，走 tailscale。
      #
      #   mc-server-remote           同步代码 →（停掉旧服务端）→ 启动 → 跟随日志（Ctrl-C 只退出日志，服务端继续跑）
      #   mc-server-remote --debug   服务端停在 5005 等调试器；建立 encore:5006 → seraph:5005 隧道。
      #   mc-server-remote stop      停掉远端服务端
      #
      # 客户端（mc-client）里：多人游戏 → 添加服务器 → <MC_SERVER_HOST>:25565
      set -euo pipefail

      HOST="''${MC_SERVER_HOST:-seraph}"
      REMOTE_DIR="''${MC_SERVER_DIR:-chorus-worker}" # 专用副本，禁止在这里维护提交
      SESSION="chorus-server"
      LOG=".cache/chorus-server.log" # 远端 $HOME 下；放在仓库外，免得被 rsync --delete 删掉

      stop_remote() {
        # 先发 stop 让服务端正常存档退出，20 秒还没退就强制结束
        ssh "$HOST" "
          if tmux has-session -t $SESSION 2>/dev/null; then
            tmux send-keys -t $SESSION stop Enter
            for i in \$(seq 20); do tmux has-session -t $SESSION 2>/dev/null || break; sleep 1; done
            tmux kill-session -t $SESSION 2>/dev/null || true
          fi"
      }

      if [[ "''${1:-}" == "stop" ]]; then
        stop_remote
        echo "已停止 $HOST 上的服务端"
        exit 0
      fi

      root="$(git rev-parse --show-toplevel 2>/dev/null)" || {
        echo "mc-server-remote: 请在 chorus 仓库里运行" >&2
        exit 1
      }
      cd "$root"

      stop_remote
      echo "→ 同步代码到 $HOST:~/$REMOTE_DIR"
      rsync -az --delete \
        --exclude '.gradle/' --exclude 'build/' --exclude 'bin/' --exclude 'runs/' \
        --exclude '.direnv/' --exclude '.devenv/' --exclude '.git/' \
        ./ "$HOST:$REMOTE_DIR/"

      debug_flag=""
      if [[ "''${1:-}" == "--debug" ]]; then
        debug_flag="--debug-jvm"
        if ssh -fN -o ExitOnForwardFailure=yes -L 5006:127.0.0.1:5005 "$HOST" 2>/dev/null; then
          echo "→ 调试隧道 encore:5006 → $HOST:5005 已建立"
        else
          echo "无法建立调试隧道；请先检查 5006 端口和 SSH 连接。" >&2
          exit 1
        fi
      fi

      echo "→ 重启远端服务端"

      # 首次运行：同意 EULA；关掉正版验证（开发客户端用的是离线账号，不关进不去服）
      ssh "$HOST" bash -s -- "$REMOTE_DIR" <<'EOF'
      set -e
      run="$HOME/$1/fabric/runs/server"
      props="$run/server.properties"
      mkdir -p "$run" "$HOME/.cache"
      echo "eula=true" > "$run/eula.txt"
      if [ -f "$props" ] && grep -q '^online-mode=' "$props"; then
        sed -i 's/^online-mode=.*/online-mode=false/' "$props"
      else
        echo "online-mode=false" >> "$props"
      fi
      EOF

      # 远端用不挂载的 tmux 会话跑（避免和 encore 上的 tmux 嵌套），输出同时写进日志文件
      ssh "$HOST" "tmux new-session -d -s $SESSION \
        'cd ~/$REMOTE_DIR && nix develop --no-pure-eval --max-jobs 2 --cores 4 --command ./gradlew --max-workers=8 :fabric:runServer $debug_flag 2>&1 | tee ~/$LOG'"

      echo "→ 服务端已在 $HOST 启动（tmux 会话 $SESSION），下面是日志；Ctrl-C 只退出日志"
      [[ -n "$debug_flag" ]] && echo "   服务端在等调试器：nvim 里 <leader>dc → Attach: seraph 服务端"
      sleep 1
      exec ssh "$HOST" "tail -n 50 -F ~/$LOG"
    '')
  ];
}
