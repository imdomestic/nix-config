# hank 的 OmniWM,由 ../profiles/gui-darwin.nix 加载。快捷键照搬以前 Linux 上
# niri 的 binds(Mod = Option),换掉 AeroSpace 是为了 macOS 原生 tab:
# OmniWM 把一个 tab 组当成一个窗口管。
{
  lib,
  pkgs-unstable,
  ...
}: let
  # chord → action id。没列出的全局动作一律不绑定(hotkeys 是全量清单),
  # id 写错或重复会让 OmniWM 拒掉整个文件、全部回到默认值。
  # Option+Return 故意不绑:留给 Rex 的 quick terminal(../modules/rex)。
  binds =
    {
      "Option+H" = "focus.left";
      "Option+L" = "focus.right";
      "Option+J" = "focusWindowOrWorkspaceDown";
      "Option+K" = "focusWindowOrWorkspaceUp";
      "Option+Shift+H" = "moveColumn.left";
      "Option+Shift+L" = "moveColumn.right";
      "Option+Shift+J" = "moveWindowDownOrToWorkspaceDown";
      "Option+Shift+K" = "moveWindowUpOrToWorkspaceUp";
      "Option+N" = "focusColumnFirst";
      "Option+M" = "focusColumnLast";
      "Option+Shift+N" = "moveColumnToFirst";
      "Option+Shift+M" = "moveColumnToLast";

      # OmniWM 只有 上一个/下一个 显示器,没有按方向的 focus-monitor。
      "Option+Control+H" = "focusMonitorPrevious";
      "Option+Control+L" = "focusMonitorNext";
      "Option+Shift+Control+H" = "moveWindowToMonitor.left";
      "Option+Shift+Control+J" = "moveWindowToMonitor.down";
      "Option+Shift+Control+K" = "moveWindowToMonitor.up";
      "Option+Shift+Control+L" = "moveWindowToMonitor.right";

      "Option+U" = "switchWorkspace.next";
      "Option+I" = "switchWorkspace.previous";
      "Option+Control+U" = "moveColumnToWorkspaceDown";
      "Option+Control+I" = "moveColumnToWorkspaceUp";

      # niri 的 consume-or-expel-window-left/right 在 OmniWM 里不许绑键;
      # 横向 Niri 下 move.left/right 就是跨列 consume/expel。
      "Option+Left Bracket" = "move.left";
      "Option+Right Bracket" = "move.right";
      "Option+Comma" = "consumeWindowIntoColumn";
      "Option+Period" = "expelWindowFromColumn";

      "Option+R" = "cycleWindowPrimarySpanForward";
      "Option+Shift+R" = "cycleWindowSecondarySpanForward";
      "Option+Control+R" = "resetWindowSecondarySpan";
      "Option+F" = "toggleContainerFullPrimarySpan";
      "Option+Shift+F" = "toggleFullscreen";
      "Option+Control+F" = "expandContainerToAvailablePrimarySpan";
      "Option+C" = "alignColumn.center";
      "Option+Control+C" = "centerVisibleColumns";

      "Option+Left Arrow" = "resizeContainerPrimarySpan.shrink";
      "Option+Right Arrow" = "resizeContainerPrimarySpan.grow";
      "Option+Down Arrow" = "resizeWindowSecondarySpan.shrink";
      "Option+Up Arrow" = "resizeWindowSecondarySpan.grow";

      "Option+Shift+Space" = "toggleFocusedWindowFloating";
      "Option+W" = "toggleColumnTabbed";
      "Option+O" = "toggleOverview";
      "Option+Q" = "closeFocusedWindow";
    }
    # switchWorkspace.N / moveColumnToWorkspace.N 的 N 从 0 起:.0 是工作区 1。
    // lib.listToAttrs (lib.concatMap (n: [
      (lib.nameValuePair "Option+${toString n}" "switchWorkspace.${toString (n - 1)}")
      (lib.nameValuePair "Option+Shift+${toString n}" "moveColumnToWorkspace.${toString (n - 1)}")
    ]) (lib.range 1 9));

  # 整个应用都浮动:尺寸或宽高比固定,或者会弹出一堆小窗口。
  # Ghostty 和 Finder 在 AeroSpace 下浮动是因为原生 tab 会被拆成多个窗口,这里改回平铺。
  floatingApps = [
    "com.apple.Passwords"
    "com.apple.ScreenContinuity" # iPhone Mirroring
    "com.apple.systempreferences"
    "com.apple.calculator"
    "com.moonlight-stream.Moonlight"
    "com.apple.ScreenSharing"
    "com.apple.QuickTimePlayerX"
    "com.apple.FaceTime"
    "com.tencent.meeting" # 腾讯会议
    "com.tencent.tencentmeeting" # VooV Meeting
    "org.localsend.localsendApp"
    "com.macpaw.site.theunarchiver"
    "com.valvesoftware.steam"
  ];

  # Minecraft 的 Java 进程可能没有 bundle ID;appNameSubstring 不是正则,所以拆成两条。
  minecraft = name: {
    bundleId = "";
    appNameSubstring = name;
    titleRegex = "^Minecraft(\\s|$)";
    layout = "float";
  };

  settings = {
    general = {
      defaultLayoutType = "niri";
      # 版本由 nixpkgs 管,不让它自己提示更新。
      updateChecksEnabled = false;
    };

    # macOS 不许窗口完全出屏,停放的窗口会在屏幕右缘露 1pt。OmniWM 用来盖它
    # 的遮罩是两条 1pt 宽的纯黑窗口(左右各一条),比露出来的窗口边更显眼。
    focus.parkingEdgeMasksEnabled = false;

    # 不画焦点窗口的边框。
    borders.enabled = false;

    # 菜单栏保持 macOS 原样:不叠 OmniWM 的工作区栏,也不藏别的应用的图标。
    # 菜单栏里只剩 OmniWM 自己的状态图标。
    workspaceBar.enabled = false;
    hiddenBar.enabled = false;

    # 与 AeroSpace / niri 一样 8px;edgeGaps 关掉,屏幕边缘只留 outer,不再叠一层 inner。
    gaps = {
      size = 8;
      # 独占一个工作区的窗口也留 outer gap,不贴满屏。
      fullscreenUsesOuterGaps = true;
      outer = {
        left = 8;
        right = 8;
        # top 从屏幕物理顶边量、先扣掉菜单栏:内置屏(刘海)菜单栏 34pt,
        # 34 + 8 才是菜单栏下 8px。菜单栏矮的外接屏上会大一些。
        top = 42;
        bottom = 8;
      };
    };

    niri = {
      edgeGaps = false;
      centerFocusedColumn = "never";
      containerPrimarySpanPresets = [0.33333 0.5 0.66667];
      defaultContainerPrimarySpan = 0.5;
    };

    hotkeys = lib.mapAttrsToList (binding: id: {inherit binding id;}) binds;

    appRules =
      map (id: {
        bundleId = id;
        layout = "float";
      })
      floatingApps
      ++ [
        {
          # 微信只浮动图片/视频查看器,标题按界面语言有英文/简体/繁体三种。
          bundleId = "com.tencent.xinWeChat";
          titleRegex = "^(Photos and Videos|图片和视频|圖片和影片)$";
          layout = "float";
        }
        (minecraft "java")
        (minecraft "Minecraft")
      ];
  };
in {
  programs.omniwm = {
    enable = true;
    # 26.11 的 omniwm 是 0.8(TOML 配置);0.9 起改用 settings.luau。
    package = pkgs-unstable.omniwm;
  };

  # programs.omniwm.settings 只会生成 0.8 的 settings.toml,所以 Luau 从同一份
  # attrset 生成。链接到 store 是只读的,Settings 窗口改不了它,改这里。
  xdg.configFile."omniwm/settings.luau" = {
    text = "return ${lib.generators.toLua {} settings}\n";
    force = true;
  };
}
