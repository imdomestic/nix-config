# 不是模块，是 linwhite 的 Rex 键位；Mac 的 init.lua 和 Linux 的 rex-rune 共用。
{lib}: let
  bind = action: {inherit action;};
  directions = {
    h = "left";
    j = "down";
    k = "up";
    l = "right";
  };
in
  lib.concatMapAttrs (key: direction: {
    "ctrl+a>${key}" = {
      action = "pane.focus";
      args = {inherit direction;};
    };
    "ctrl+a>${direction}" = {
      action = "pane.focus";
      args = {inherit direction;};
    };
    "ctrl+a>ctrl+${direction}" = {
      action = "pane.resize";
      args = {
        inherit direction;
        amount = 5;
      };
    };
    "ctrl+shift+${key}" = {
      action = "pane.focus";
      args = {inherit direction;};
    };
  })
  directions
  // builtins.listToAttrs (map (index: {
    name = "ctrl+a>${toString index}";
    value = {
      action = "client.tab.goto";
      args = {inherit index;};
    };
  }) (lib.range 1 9))
  // {
    "ctrl+a>c" = bind "client.tab.new";
    "ctrl+a>n" = bind "client.tab.next";
    "ctrl+a>p" = bind "client.tab.previous";
    "ctrl+a>," = bind "client.tab.rename";
    "ctrl+a>[Comma]" = bind "client.tab.rename";
    "ctrl+a>shift+\\" = {
      action = "pane.split";
      args.direction = "right";
    };
    "ctrl+a>shift+[Backslash]" = {
      action = "pane.split";
      args.direction = "right";
    };
    "ctrl+a>shift+5" = {
      action = "pane.split";
      args.direction = "right";
    };
    "ctrl+a>-" = {
      action = "pane.split";
      args.direction = "down";
    };
    "ctrl+a>shift+'" = {
      action = "pane.split";
      args.direction = "down";
    };
    "ctrl+a>shift+[Quote]" = {
      action = "pane.split";
      args.direction = "down";
    };
    "ctrl+a>[" = bind "copy_mode";
    "ctrl+a>[BracketLeft]" = bind "copy_mode";
    "ctrl+a>z" = bind "pane.zoom";
    "ctrl+a>o" = bind "pane.focus_next";
    "ctrl+a>x" = bind "pane.close";
    "ctrl+a>s" = bind "session.switch";
    "ctrl+a>shift+4" = bind "session.rename";
    "ctrl+a>shift+;" = bind "client.palette.toggle";
    "ctrl+a>shift+[Semicolon]" = bind "client.palette.toggle";
    "ctrl+a>d" = bind "client.window.close";
    "ctrl+a>r" = bind "client.config.reload";
    "ctrl+a>ctrl+a" = {
      action = "pane.send_key";
      args.key = "ctrl+a";
    };
    "ctrl+a>a" = {
      action = "pane.send_key";
      args.key = "ctrl+a";
    };
  }
