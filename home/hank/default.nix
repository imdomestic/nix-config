{
  config,
  lib,
  inputs,
  pkgs,
  ...
}: let
  brewPrefix =
    if pkgs.stdenv.hostPlatform.isAarch64
    then "/opt/homebrew"
    else "/usr/local";
in {
  imports = [
    inputs.zsh.homeModules.default
    ./modules/vscode
    ./modules/ghostty/neovide-cursor.nix
    ./modules/yazi
    ./modules/fzf.nix
    ./modules/helix
  ];

  # macOS shader redraw cost: docs/incidents.md#ghostty-shader-vsync.
  my.ghostty.neovideCursor.enable = false;

  programs.git = {
    enable = true;
    settings = {
      user.name = "Hank Hogan";
      user.email = "hankchogan@gmail.com";
      push.autoSetupRemote = true;
      gpg.format = "ssh";
      user.signingkey = "~/.ssh/id_ed25519.pub";
      commit.gpgsign = true;
      column.ui = "auto";
    };
  };

  programs.jujutsu = {
    enable = true;
    settings = {
      aliases = {
        tug = ["bookmark" "move" "--from" "heads(::@- & bookmarks())" "--to" "@-"];
        rebase-all = ["rebase" "-s" "all:roots(trunk()..mutable())" "-d" "trunk()"];
      };
      ui = {
        diff-formatter = "git";
        paginate = "never";
        default-command = "log";
      };
      revset-aliases = {
        at = "@";
        "user(x)" = "author(x) | committer(x)";
      };
      user = {
        email = "hankchogan@gmail.com";
        name = "Hank Hogan";
      };
    };
  };

  programs.tmux = {
    enable = true;
    terminal = "tmux-256color";
    mouse = true;
    clock24 = true;
    keyMode = "vi";
    escapeTime = 0;
    focusEvents = true;
    historyLimit = 50000;
    baseIndex = 1;
    plugins = with pkgs.tmuxPlugins; [
      {
        plugin = dotbar;
        # dotbar 是 run-shell 时把 @tmux-dotbar-* 读成普通字符串、烤进
        # window-status-format 的,所以这些 set 必须排在插件加载**之前**。
        # home-manager 正好把插件自己的 extraConfig 放在它的 run-shell 前面
        # (modules/programs/tmux.nix);而 programs.tmux.extraConfig 是 mkAfter,
        # 排在所有插件后面 —— 写在那儿就晚了,dotbar 已经读完了。
        extraConfig = ''
          # 右半边默认是关的(@tmux-dotbar-right false),打开后 dotbar 会渲染
          # time_component —— 而 -status-right-text 正是塞进那个组件里的文本,
          # 所以走这个选项就能白拿它的配色,不用自己硬写 #[bg=...,fg=...]。
          # (直接覆盖 @tmux-dotbar-status-right 的话样式得自己重写一遍。)
          #
          # host_short 是 **跑 tmux server 的那台机器**。和 dotbar 自带的 ssh 窗口
          # 名正好互补:窗口列表告诉你每个窗口 ssh 到了哪儿(它会去 pane_title 里
          # 抠 host),右下角告诉你这个 tmux 本身在哪台机器上。
          # 所以 `ssh 过去再开 tmux` 和 `本地 tmux 里 ssh` 两种用法都不会认错机器。
          set -g @tmux-dotbar-right true
          set -g @tmux-dotbar-status-right-text ' #{host_short} '
        '';
      }

      # 存/取整个会话布局。**手动**:prefix C-s 存,prefix C-r 取。
      #
      # 故意不带 continuum:那个每 15 分钟自动存 + tmux 启动时自动恢复,代价是
      # 你开一个新 tmux 就会被塞回上次的布局。要自动化随时把下面这段注释解开:
      #   { plugin = continuum; extraConfig = ''
      #       set -g @continuum-restore 'on'
      #       set -g @continuum-save-interval '15'
      #     ''; }
      #
      # 没写 @resurrect-strategy-nvim 'session':那个只在 pane 目录下存在
      # Session.vim 时才有用(要靠 vim-obsession 之类维护),这边的 nixvim 没有,
      # 写了也是空转。
      {
        plugin = resurrect;
        extraConfig = ''
          set -g @resurrect-capture-pane-contents 'on'
        '';
      }

      # vimium 式的提示复制:按 prefix Space,屏幕上所有路径 / URL / git SHA /
      # IP / UUID / docker 镜像 / 十六进制色值旁边浮出字母提示,按字母就抓走
      # —— 不进 copy-mode、不用移动光标。
      #
      # 占掉了默认的 `prefix Space`(next-layout)。真要切布局还有 `prefix M-1`
      # 到 `M-7` 直接选。
      #
      # **必须覆盖 @thumbs-command,默认的抓不到系统剪贴板。** 它默认是
      # `tmux set-buffer -- {}`,只填 tmux 内部的 paste buffer;而 set-buffer
      # 不带 -w 时不发 OSC 52,所以 ssh 过来的时候本机剪贴板里什么都没有。
      # (鼠标选和 prefix [ 之所以正常,是因为那两条走 copy-mode 通路,会遵守
      # 上面的 `set -g set-clipboard on` 发 OSC 52。)
      #
      # 加 -w 就是让它走同一条已经验证可用的通路:man 里写 "If -w is given,
      # the buffer is also sent to the clipboard for target-client using the
      # xterm(1) escape sequence"。
      #
      # 另一条路是 `set -g @thumbs-osc52 1`(让 thumbs 自己吐 OSC 52),没用它
      # —— 复用 tmux 已经跑通的机制比再引入一份实现可靠。
      {
        plugin = tmux-thumbs;
        extraConfig = ''
          set -g @thumbs-key space
          # 相同文本共用一个提示,省字母(默认 disabled)
          set -g @thumbs-unique enabled
          # 提示从靠近光标处开始编号,常用的落在单字母上(默认 disabled)
          set -g @thumbs-reverse enabled

          set -g @thumbs-command 'tmux set-buffer -w -- {} && tmux display-message "已复制 {}"'
          # 大写提示 = 复制并直接粘到当前 pane
          set -g @thumbs-upcase-command 'tmux set-buffer -w -- {} && tmux paste-buffer && tmux display-message "已粘贴 {}"'
        '';
      }
    ];
    extraConfig = ''
      set-option -ga terminal-overrides ",*256col*:Tc"
      set -ga terminal-overrides ',*:Ss=\E[%p1%d q:Se=\E[6 q'

      set -g allow-passthrough on
      set -s extended-keys on
      # tmux 默认发 xterm 的 modifyOtherKeys(^[[27;6;65~),pi 两种都解析但
      # csi-u(^[[65;6u)才是它的一等公民,带修饰的可打印键走的是打磨较少的分支。
      set -s extended-keys-format csi-u
      set -as terminal-features 'xterm*:extkeys'
      set -ga update-environment TERM
      set -ga update-environment TERM_PROGRAM

      setw -g xterm-keys on
      # escape-time / focus-events / history-limit / base-index 挪到 Nix 侧原生选项了;
      # status-utf8 / utf8 两行删除的原因见 docs/decisions.md#tmux-dead-settings。
      set -sg repeat-time 300
      set -sg exit-empty on

      set -g visual-activity off
      setw -g monitor-activity off
      setw -g monitor-bell off

      set -g set-clipboard on
      # tmux 只在外层终端的 terminfo 里有 `Ms` 时才肯发 OSC 52(man:
      # "if there is an Ms entry in the terminfo description")。而 ghostty 和
      # kitty 的条目(xterm-ghostty / xterm-kitty)在不少机器上压根没安装 ——
      # ssh 过去 TERM 落不到带 Ms 的条目上,set-clipboard 和 `set-buffer -w`
      # 就一起静默失效,剪贴板里什么都没有还不报错。
      #
      # 直接对所有终端声明这个能力。ghostty / kitty / wezterm / iTerm 都支持
      # OSC 52;万一碰上不支持的,它只会把这段转义序列忽略掉,没有副作用。
      set -ga terminal-overrides ',*:Ms=\E]52;%p1%s;%p2%s\007'

      set-option -g renumber-windows on

      # 窗口自动命名取的是 pane_current_command,而 nix 的 wrapProgram 会把真二进制
      # 改名成 .foo-wrapped、在 foo 位置放一个 exec 它的壳脚本 —— 于是状态栏上一排
      # .claude-wrapped / .nvim-wrapped。这里在默认格式的基础上剥掉前导 `.` 和结尾
      # `-wrapped`,没被包过的名字原样透出。
      #
      # 默认值是 `#{?pane_in_mode,[tmux],#{pane_current_command}}#{?pane_dead,[dead],}`,
      # 两个分支标记都留着,只把中间那个变量套了两层 #{s|re|repl|:...}。
      # 注意 s|| 的第三段必须是格式变量,塞字面量展开出来是空的。
      set -g automatic-rename-format '#{?pane_in_mode,[tmux],#{s|-wrapped$||:#{s|^\.||:#{pane_current_command}}}}#{?pane_dead,[dead],}'

      # 应用通过 OSC 0/2 设的标题会落在 pane_title,tmux 一直在收但默认不往外传
      # (set-titles 默认 off)。透传给外层终端:长而多变的东西放标题栏,dotbar 里
      # 保持干净的窗口名。Claude Code 的 pane_title 是 spinner + 当前任务摘要,
      # 正适合这里 —— 但正因为它一直在变、还很长,不能拿去当窗口名。
      #
      # 顺带一提 allow-rename(默认 off)是另一条路:让应用用 ESC k 直接改窗口名。
      # 不开 —— 那等于 pane 里流过的任何字节都能改窗口名,cat 个文件都行。
      set -g set-titles on
      set -g set-titles-string '#{pane_title}'

      bind r source-file ~/.config/tmux/tmux.conf \; display '~/.config/tmux/tmux.conf sourced'

      # 小写 h/j/k/l 移动焦点,大写 H/J/K/L 搬动 pane。
      #
      # swap-pane 不加 -d(焦点跟着自己的 pane 走),swap-window 必须补
      # select-window(否则窗口挪了人没跟过去);两处的实测过程和 `-t -` 与
      # `-t -1` 的辨析见 docs/incidents.md#tmux-swap-focus。
      #
      # `<` / `>` 覆盖 tmux 3.6 默认的 display-menu,那两个菜单鼠标右键还能出来,不算真丢。
      bind -r h select-pane -L
      bind -r j select-pane -D
      bind -r k select-pane -U
      bind -r l select-pane -R

      bind -r H swap-pane -s '{left-of}'
      bind -r J swap-pane -s '{down-of}'
      bind -r K swap-pane -s '{up-of}'
      bind -r L swap-pane -s '{right-of}'

      # 小写 l 抢走了默认的 last-window,挪到 Tab —— 语义上也更像 alt-tab。
      # 别加 -r:重复模式下按 Tab 会在两个窗口之间反复横跳。
      bind Tab last-window

      bind -r < swap-window -t - \; select-window -t -
      bind -r > swap-window -t + \; select-window -t +

      # resize 从 HJKL 让位到方向键。方向键的默认绑定 select-pane 被顶掉了,
      # 但那个职责已经由上面的小写 hjkl 接手,没有净损失。
      bind -r Up    resize-pane -U 5
      bind -r Down  resize-pane -D 5
      bind -r Left  resize-pane -L 5
      bind -r Right resize-pane -R 5

      # 无参 swap-pane = 跟 `select-pane -m` 标记的那个交换,和上面不冲突,留着。
      bind | swap-pane

      # i3 式 scratchpad:所有 session 共用一个叫 scratch 的 session,prefix g
      # 弹成浮窗;在浮窗里再按一次就 detach,浮窗随之关闭,里面的东西都还在。
      # TMUX= 绕过嵌套检查;socket 从 $TMUX 的第一段取,保证连回同一个 server
      # —— display-popup 不展开 #{socket_path},写它会拿字面路径另起一个 server。
      bind g if -F '#{==:#{session_name},scratch}' {
        detach-client
      } {
        display-popup -E -w 80% -h 75% -b rounded -T ' scratch ' \
          'TMUX= tmux -S "''${TMUX%%,*}" new-session -A -s scratch \; set status off'
      }

      bind -T copy-mode-vi v send-keys -X begin-selection
      bind -T copy-mode-vi y send-keys -X copy-selection-and-cancel

      # 每个滚轮事件滚动 2 行，降低默认 5 行的步长。
      bind -T copy-mode WheelUpPane select-pane \; send-keys -X -N 2 scroll-up
      bind -T copy-mode WheelDownPane select-pane \; send-keys -X -N 2 scroll-down
      bind -T copy-mode-vi WheelUpPane select-pane \; send-keys -X -N 2 scroll-up
      bind -T copy-mode-vi WheelDownPane select-pane \; send-keys -X -N 2 scroll-down

      bind -T root C-g \
        set prefix None \;\
        set key-table off \;\
        set status-style 'fg=colour245,bg=colour238' \;\
        if -F '#{pane_in_mode}' 'send-keys -X cancel' \;\
        refresh-client -S \

      bind -T off C-g \
        set -u prefix \;\
        set -u key-table \;\
        set -u status-style \;\
        refresh-client -S
    '';
  };

  # Zsh 配置迁入独立仓库 github:HCHogan/zsh(在 profiles/shell.nix 中启用 programs.hankZsh)。

  # 为的是 ~/.profile:登录 bash 靠它读 hm-session-vars.sh,没有它的话
  # home.sessionVariables / sessionPath 只有 zsh 拿得到(不是从 zsh 里起的 bash 全没有)。
  programs.bash.enable = true;

  # git diff / show / log -p / blame 走 delta,取代原来的 diff.tool = nvimdiff。
  #
  # 没配 syntax-theme,用 delta 自带的默认。token 那套配色试过一轮不合用,
  # 见 my.theme.token(默认关着)。
  #
  # jujutsu 那边**没**开:delta 的 jj 集成会写 ui.diff-formatter = ":git",
  # 和下面 programs.jujutsu 里那句 "git" 撞;而且 ui.paginate = "never" 意味
  # 着 pager 根本不会启动,接上去也不生效。要用得先把那两项一起改。
  programs.delta = {
    enable = true;
    enableGitIntegration = true;
  };

  programs.emacs = {
    enable = false;
  };

  programs.starship = {
    enable = true;
    enableZshIntegration = false;
    settings = {
      add_newline = false;
    };
  };

  # 导出 XDG_*_HOME,同时让 HM 模块在 darwin 上也写 ~/.config;两者必须出自这一处,
  # 否则 lazygit 这类模块写进 Library,程序却按环境变量读 ~/.config。
  xdg.enable = true;

  xdg.configFile = {
    # darwin 上装的是 macchina(见 profiles/interactive.nix)。
    fastfetch = lib.mkIf (!pkgs.stdenv.hostPlatform.isDarwin) {
      source = ./modules/fastfetch;
      recursive = true;
    };
  };

  # Claude Code 的状态栏脚本。只托管脚本,不托管 settings.json:
  # /model、/effort 会在运行时写回 settings.json,那个文件一旦变成 store 里的
  # 只读软链,这些斜杠命令就存不下来了。settings.json 里按这个路径引用:
  #   "statusLine": {
  #     "type": "command",
  #     "command": "bash /home/hank/.claude/statusline-command.sh"
  #   }
  # 全部内容都是左对齐、按调用顺序依次追加的,不读终端宽度,所以不需要
  # refreshInterval 之类的定时重绘 —— 每次渲染跑一遍就够了。
  home.file.".claude/statusline-command.sh" = {
    source = ./modules/claude-code/statusline.sh;
    executable = true;
  };

  # snacks.image 靠终端名判断能不能画图:它拿到终端名后剥掉 `xterm-` 前缀,再去
  # match kitty/ghostty/wezterm。ghostty 默认的 xterm-ghostty 剥完正好是 ghostty,
  # 但我们在 modules/ghostty 里把 term 设成了 xterm-256color(远端没有 ghostty 的
  # terminfo,不这么设 ssh 过去就一团糟),剥完变成 "256color",match 不上 —— 于是
  # supports_terminal() 恒为 false,本地和 ssh 都画不出图。
  #
  # 而且这条路径在我们这儿是绕不开的:tmux 开了 extended-keys 之后 nvim 的
  # TermResponse 不触发,snacks 只能改问 tmux 要 client_termname(也就是 TERM),
  # 拿不到真正的 XTVERSION 应答。见 snacks/image/terminal.lua 与 folke/snacks.nvim#2332。
  #
  # SNACKS_<NAME> 是 snacks 内置的检测覆盖。设在这里而不是 nixvim 模块里,是因为
  # 这是"我坐在 ghostty 前面"这个事实,只对 hank 成立,不该替别的用户断言;而且它
  # 会被每台 nix 管的机器写进 shell 环境,ssh 过去自然生效,不用折腾 SendEnv。
  home.sessionVariables =
    {
      EDITOR = "nvim";
      SNACKS_GHOSTTY = "1";

      # KUBECONFIG 在 modules/kube 里,只有导入 dev.nix 的机器有。
      TERMINAL = "ghostty";

      LESS = "--RAW-CONTROL-CHARS";
      MANPAGER = "less -s -M +Gg";

      # LESS_TERMCAP_* 留在 HCHogan/zsh 的 conf.d/00-options.zsh(需要真正的 ESC 字节)。
    }
    # 这就是 `brew shellenv` 的输出,写成常量:eval 它每开一个 shell 要 fork 两次
    # (~55ms),它调的 path_helper 还会把 /usr/bin 顶到 nix 前面。
    // lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
      HOMEBREW_PREFIX = brewPrefix;
      HOMEBREW_CELLAR = "${brewPrefix}/Cellar";
      HOMEBREW_REPOSITORY = brewPrefix;
      INFOPATH = "${brewPrefix}/share/info:\${INFOPATH:-}";
    }
    // lib.optionalAttrs (pkgs.stdenv.hostPlatform.isDarwin && config.my.host.inChina) {
      HOMEBREW_BOTTLE_DOMAIN = "https://mirror.sjtu.edu.cn/homebrew-bottles";
    };

  # 这几个目录不是每台机器都有(.moon / .ghcup / .cargo 在这台 mac 上就没有),
  # 不存在的 PATH 项只是每次查找多一次 stat,留着比按 host 分叉省事。
  home.sessionPath =
    lib.optional (pkgs.stdenv.hostPlatform.isDarwin && pkgs.stdenv.hostPlatform.isAarch64) "/opt/homebrew/opt/rustup/bin"
    ++ lib.optionals pkgs.stdenv.hostPlatform.isDarwin ["${brewPrefix}/bin" "${brewPrefix}/sbin"]
    ++ [
      "${config.home.homeDirectory}/.moon/bin"
      "${config.home.homeDirectory}/.ghcup/bin"
      "${config.home.homeDirectory}/.local/bin"
      "${config.home.homeDirectory}/.cargo/bin"
    ];

  home.packages = [
    inputs.nvim.packages.${pkgs.stdenv.hostPlatform.system}.default

    # snacks.image 的转换在 **nvim 所在的机器** 上跑,所以 ssh 过去看图要求远端也有
    # 这两个。它们本来只在 profiles/dev.nix 里,而 hank 没开 dev profile 的机器
    # ssh 过去 magick 不在,图就是出不来。
    # 提到这里 = 每台有 hank 的机器都能看图,又不用把整套 dev 工具链背过去。
    # tectonic 仍然只在 dev profile —— 它是真的重。
    pkgs.imagemagick
    pkgs.ghostscript
  ];
  # 只在某一台上用的单机工具在那台的 <host>.nix 里(./tank.nix 之类)。
}
