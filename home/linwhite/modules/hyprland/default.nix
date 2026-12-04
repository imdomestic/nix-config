{
  lib,
  pkgs,
  ...
}: let
  clamshell = pkgs.writeShellScript "hyprland-clamshell" ''
    if grep -q "closed" /proc/acpi/button/lid/*/state 2>/dev/null; then
      external=$(${pkgs.hyprland}/bin/hyprctl -j monitors | ${pkgs.jq}/bin/jq -r '[.[] | select(.name != "eDP-1")][0].name // empty')
      if [ -n "$external" ]; then
        ${pkgs.hyprland}/bin/hyprctl eval 'hl.monitor({output="eDP-1", disabled=true})'
        ${pkgs.hyprland}/bin/hyprctl dispatch "hl.dsp.focus({monitor=\"$external\"})"
      fi
    else
      ${pkgs.hyprland}/bin/hyprctl eval 'hl.monitor({output="eDP-1", disabled=false, mode="highrr", position="auto", scale=1})'
    fi
  '';
  lua = lib.generators.mkLuaInline;
  toLua = lib.generators.toLua {};
  bind = key: dispatcher: flags: {_args = [key (lua dispatcher) flags];};
  exec = command: "hl.dsp.exec_cmd(${toLua command})";
  start = commands: lua "function() ${lib.concatMapStringsSep " " (command: "hl.exec_cmd(${toLua command});") commands} end";
in {
  wayland.windowManager.hyprland = {
    enable = true;
    xwayland.enable = true;
    configType = "lua"; # docs/incidents.md#encore-hyprland-lua
    settings = {
      monitor = [
        {
          output = "HDMI-A-1";
          mode = "2560x1440@120.00";
          position = "auto";
          scale = 1;
        }
        {
          output = "";
          mode = "highrr";
          position = "auto";
          scale = 1;
        }
      ];

      # card0 为 NVIDIA，card1 为 Intel；设备编号可能随启动变化。
      env = map (args: {_args = args;}) [
        ["AQ_DRM_DEVICES" "/dev/dri/card0:/dev/dri/card1"]
        ["NIXOS_OZONE_WL" "1"]
        ["ELECTRON_OZONE_PLATFORM_HINT" "auto"]
        ["QT_QPA_PLATFORM" "wayland;xcb"]
        ["QT_WAYLAND_DISABLE_WINDOWDECORATION" "1"]
        ["GDK_BACKEND" "wayland,x11,*"]
        ["SDL_VIDEODRIVER" "wayland"]
        ["CLUTTER_BACKEND" "wayland"]
        ["XDG_CURRENT_DESKTOP" "Hyprland"]
        ["XDG_SESSION_TYPE" "wayland"]
        ["XDG_SESSION_DESKTOP" "Hyprland"]
        ["XCURSOR_SIZE" "24"]
        # GTK4 使用原生 text-input-v3，避免设置 GTK_IM_MODULE 影响 Ghostty。
        ["QT_IM_MODULE" "fcitx"]
        ["XMODIFIERS" "@im=fcitx"]
      ];

      on = [
        # Verification has no active monitor; do not spawn commands there.
        {_args = ["config.reloaded" (lua "function() if hl.get_active_monitor() then hl.exec_cmd(${toLua "${clamshell}"}) end end")];}
        {
          _args = [
            "hyprland.start"
            (start [
              "${clamshell}"
              "dbus-update-activation-environment --systemd WAYLAND_DISPLAY XDG_CURRENT_DESKTOP"
              "systemctl --user import-environment WAYLAND_DISPLAY XDG_CURRENT_DESKTOP"
              "/run/current-system/sw/bin/fcitx5 -d --replace"
              "${pkgs.waybar}/bin/waybar"
              "${pkgs.mako}/bin/mako"
              "${pkgs.polkit_gnome}/libexec/polkit-gnome-authentication-agent-1"
            ])
          ];
        }
      ];

      config = {
        general = {
          gaps_in = 4;
          gaps_out = 8;
          border_size = 2;
          col.active_border = {
            colors = ["rgba(7aa2f7ee)" "rgba(bb9af7ee)"];
            angle = 45;
          };
          col.inactive_border = "rgba(414868aa)";
          layout = "dwindle";
        };

        decoration = {
          rounding = 8;
          blur = {
            enabled = true;
            size = 4;
            passes = 2;
          };
          shadow = {
            enabled = true;
            range = 12;
            render_power = 3;
            color = "rgba(1a1b2688)";
          };
        };

        animations.enabled = true;

        dwindle = {
          preserve_split = true;
        };

        input = {
          kb_layout = "us";
          follow_mouse = 1;
          touchpad = {
            natural_scroll = true;
            tap_to_click = true;
          };
          sensitivity = 0;
        };
      };

      curve._args = [
        "easeOutQuint"
        {
          type = "bezier";
          points = [[0.23 1] [0.32 1]];
        }
      ];
      animation = [
        {
          leaf = "windows";
          enabled = true;
          speed = 4;
          bezier = "easeOutQuint";
        }
        {
          leaf = "windowsOut";
          enabled = true;
          speed = 4;
          bezier = "default";
          style = "popin 80%";
        }
        {
          leaf = "border";
          enabled = true;
          speed = 6;
          bezier = "default";
        }
        {
          leaf = "fade";
          enabled = true;
          speed = 4;
          bezier = "default";
        }
        {
          leaf = "workspaces";
          enabled = true;
          speed = 4;
          bezier = "default";
        }
      ];

      bind =
        [
          (bind "SUPER + Return" (exec (lib.getExe pkgs.ghostty)) {})
          (bind "SUPER + Space" (exec "vicinae toggle || ${lib.getExe pkgs.rofi} -show drun") {})
          (bind "SUPER + D" (exec "${lib.getExe pkgs.rofi} -show drun") {})
          (bind "SUPER + B" (exec "${lib.getExe pkgs.flatpak} run com.google.Chrome") {})
          (bind "SUPER + W" "hl.dsp.window.close()" {})
          (bind "SUPER + Q" "hl.dsp.window.close()" {})
          (bind "SUPER + M" "hl.dsp.exit()" {})
          (bind "ALT + F" ''hl.dsp.window.fullscreen({ mode = "fullscreen" })'' {})
          (bind "ALT + SHIFT + Space" ''hl.dsp.window.float({ action = "toggle" })'' {})
          (bind "ALT + P" "hl.dsp.window.pseudo()" {})
          (bind "ALT + S" ''hl.dsp.layout("togglesplit")'' {})
          (bind "ALT + H" ''hl.dsp.focus({ direction = "left" })'' {})
          (bind "ALT + L" ''hl.dsp.focus({ direction = "right" })'' {})
          (bind "ALT + K" ''hl.dsp.focus({ direction = "up" })'' {})
          (bind "ALT + J" ''hl.dsp.focus({ direction = "down" })'' {})
          (bind "ALT + SHIFT + H" ''hl.dsp.window.move({ direction = "left" })'' {})
          (bind "ALT + SHIFT + L" ''hl.dsp.window.move({ direction = "right" })'' {})
          (bind "ALT + SHIFT + K" ''hl.dsp.window.move({ direction = "up" })'' {})
          (bind "ALT + SHIFT + J" ''hl.dsp.window.move({ direction = "down" })'' {})
          (bind "ALT + Tab" ''hl.dsp.focus({ workspace = "previous" })'' {})
          (bind "SUPER + Tab" ''hl.dsp.focus({ workspace = "previous" })'' {})
          (bind "SUPER + SHIFT + S" (exec "${lib.getExe pkgs.grimblast} copy area") {})
          (bind "Print" (exec "${lib.getExe pkgs.grimblast} copy output") {})
          (bind "SUPER + mouse:272" "hl.dsp.window.drag()" {mouse = true;})
          (bind "SUPER + mouse:273" "hl.dsp.window.resize()" {mouse = true;})
          (bind "ALT + mouse:272" "hl.dsp.window.drag()" {mouse = true;})
          (bind "ALT + mouse:273" "hl.dsp.window.resize()" {mouse = true;})
        ]
        ++ (lib.concatMap (n: let
          key = toString (
            if n == 10
            then 0
            else n
          );
          workspace = toString n;
        in [
          (bind "ALT + ${key}" "hl.dsp.focus({ workspace = ${workspace}, on_current_monitor = true })" {})
          (bind "ALT + SHIFT + ${key}" "hl.dsp.window.move({ workspace = ${workspace} })" {})
        ]) (lib.range 1 10))
        ++ (map (entry:
          bind entry.key (exec entry.command) {
            locked = true;
            repeating = true;
          }) [
          {
            key = "XF86AudioRaiseVolume";
            command = "${pkgs.wireplumber}/bin/wpctl set-volume -l 1.5 @DEFAULT_AUDIO_SINK@ 5%+";
          }
          {
            key = "XF86AudioLowerVolume";
            command = "${pkgs.wireplumber}/bin/wpctl set-volume @DEFAULT_AUDIO_SINK@ 5%-";
          }
          {
            key = "XF86AudioMute";
            command = "${pkgs.wireplumber}/bin/wpctl set-mute @DEFAULT_AUDIO_SINK@ toggle";
          }
          {
            key = "XF86AudioMicMute";
            command = "${pkgs.wireplumber}/bin/wpctl set-mute @DEFAULT_AUDIO_SOURCE@ toggle";
          }
          {
            key = "XF86MonBrightnessUp";
            command = "${pkgs.brightnessctl}/bin/brightnessctl set 5%+";
          }
          {
            key = "XF86MonBrightnessDown";
            command = "${pkgs.brightnessctl}/bin/brightnessctl set 5%-";
          }
        ])
        ++ (map (entry: bind entry.key (exec entry.command) {locked = true;}) [
          {
            key = "switch:on:Lid Switch";
            command = "${clamshell}";
          }
          {
            key = "switch:off:Lid Switch";
            command = "${clamshell}";
          }
          {
            key = "XF86AudioNext";
            command = "${lib.getExe pkgs.playerctl} next";
          }
          {
            key = "XF86AudioPause";
            command = "${lib.getExe pkgs.playerctl} play-pause";
          }
          {
            key = "XF86AudioPlay";
            command = "${lib.getExe pkgs.playerctl} play-pause";
          }
          {
            key = "XF86AudioPrev";
            command = "${lib.getExe pkgs.playerctl} previous";
          }
        ]);

      window_rule = [
        {
          match.class = ".*";
          suppress_event = "maximize";
        }
        {
          match.class = "^(pavucontrol)$";
          float = true;
        }
        {
          match.class = "^(nm-connection-editor)$";
          float = true;
        }
        {
          match.class = "^(blueman-manager)$";
          float = true;
        }
        {
          match.class = "^(org.gnome.FileRoller)$";
          float = true;
        }
        {
          match.class = "^(vicinae)$";
          float = true;
        }
        {
          match = {
            class = "^(com.tencent.xinWeChat)$";
            title = "negative:^(微信|WeChat).*";
          };
          float = true;
        }
        {
          match.title = "^(Open File|Save File|Choose Folder|Select File).*";
          float = true;
        }
      ];
    };
  };

  programs.waybar = {
    enable = true;
    systemd.enable = false;
    settings = {
      mainBar = {
        layer = "top";
        position = "top";
        height = 36;
        spacing = 6;
        modules-left = [
          "hyprland/workspaces"
          "hyprland/window"
        ];
        modules-center = [
          "clock"
        ];
        modules-right = [
          "pulseaudio"
          "backlight"
          "battery"
          "cpu"
          "memory"
          "tray"
        ];
        "hyprland/workspaces" = {
          format = "{name}";
          on-click = "activate";
          all-outputs = true;
        };
        "hyprland/window" = {
          max-length = 40;
          separate-outputs = true;
        };
        tray = {
          spacing = 10;
        };
        clock = {
          format = "{:%Y-%m-%d  %H:%M}";
          tooltip-format = "<tt><small>{calendar}</small></tt>";
        };
        cpu = {
          format = " {usage}%";
          tooltip = true;
        };
        memory = {
          format = " {}%";
        };
        backlight = {
          format = "{icon} {percent}%";
          format-icons = ["󰃞" "󰃟" "󰃠"];
        };
        battery = {
          states = {
            warning = 30;
            critical = 15;
          };
          format = "{icon} {capacity}%";
          format-charging = "󰂄 {capacity}%";
          format-plugged = " {capacity}%";
          format-icons = ["󰂃" "󰁺" "󰁻" "󰁼" "󰁽" "󰁾" "󰁿" "󰂀" "󰂁" "󰂂" "󰁹"];
        };
        pulseaudio = {
          format = "{icon} {volume}%";
          format-bluetooth = "{icon} {volume}%";
          format-muted = "󰝟 muted";
          format-icons = {
            headphone = "";
            default = ["" "" ""];
          };
          on-click = "${pkgs.pavucontrol}/bin/pavucontrol";
        };
      };
    };
    style = ''
      * {
        border: none;
        border-radius: 0;
        font-family: "JetBrainsMono Nerd Font", monospace;
        font-size: 13px;
        min-height: 0;
      }
      window#waybar {
        background-color: rgba(26, 27, 38, 0.88);
        color: #c0caf5;
        border-bottom: 2px solid rgba(122, 162, 247, 0.35);
      }
      #workspaces button {
        padding: 0 8px;
        color: #7982a9;
        background: transparent;
        border-radius: 4px;
        margin: 4px 2px;
      }
      #workspaces button.active {
        color: #ffffff;
        background-color: #3b4261;
        font-weight: bold;
      }
      #workspaces button.urgent {
        background-color: #f7768e;
        color: #1a1b26;
      }
      #window {
        color: #bb9af7;
        font-weight: 500;
        padding: 0 10px;
      }
      #clock, #battery, #cpu, #memory, #backlight, #pulseaudio, #tray {
        padding: 0 10px;
        margin: 4px 2px;
        border-radius: 6px;
        background-color: #24283b;
        color: #a9b1d6;
      }
      #pulseaudio.muted {
        background-color: #f7768e;
        color: #1a1b26;
      }
      #battery.charging, #battery.plugged {
        color: #9ece6a;
      }
      #battery.warning:not(.charging) {
        color: #e0af68;
      }
      #battery.critical:not(.charging) {
        background-color: #f7768e;
        color: #1a1b26;
      }
    '';
  };

  services.mako = {
    enable = true;
    settings = {
      font = "JetBrainsMono Nerd Font 10";
      background-color = "#1a1b26ee";
      text-color = "#c0caf5";
      border-color = "#7aa2f7";
      border-radius = 8;
      border-size = 2;
      default-timeout = 5000;
    };
  };

  programs.rofi = {
    enable = true;
  };

  home.packages = with pkgs; [
    brightnessctl
    polkit_gnome
    libnotify
    wireplumber
  ];
}
