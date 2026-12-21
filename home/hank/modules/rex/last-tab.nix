# ctrl+b tab: back to the session's previously active tab, like tmux's last-window.
# init.lua is never sent events, so a `rex do` script tracks the tabs and init.lua reads its file.
{
  config,
  pkgs,
  ...
}: let
  stateDir = "${config.xdg.stateHome}/rex";
  state = "${stateDir}/last-tab.json";
  log = "${config.home.homeDirectory}/Library/Logs/rex-last-tab.log";
  rex = "${config.home.homeDirectory}/Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex";
  start = pkgs.writeShellScript "rex-last-tab" ''
    set -eu
    mkdir -p ${stateDir}
    exec "${rex}" --autostart=false do ${./last-tab.lua} state=${state} --all
  '';
in {
  programs.rex = {
    bindings."ctrl+b>tab".action = "tab_last";
    extraConfig = ''
      rex.action{
        name = "tab_last",
        title = "Show Last Used Tab",
        category = "Tab",
        run = function(ctx)
          local file = io.open("${state}")
          if not file then return end
          local ok, previous = pcall(rex.json.decode, file:read("*a"))
          file:close()
          local target = ok and type(previous) == "table" and previous[ctx.session_id]
          if not target then return end
          -- The tab may have been closed since.
          local view = rex.session.view{}
          for _, window in ipairs(view and view.windows or {}) do
            if window.window_id == target then
              -- session.focus_window moves only the server's active tab, not the app's.
              rex.client.queue("session.select", { session_id = ctx.session_id, window_id = target })
              return
            end
          end
        end,
      }
    '';
  };

  # Exits when the Rex server goes away; KeepAlive brings it back with the server.
  launchd.agents.rex-last-tab = {
    enable = true;
    config = {
      ProgramArguments = ["${start}"];
      RunAtLoad = true;
      KeepAlive = true;
      ThrottleInterval = 30;
      StandardOutPath = log;
      StandardErrorPath = log;
    };
  };
}
