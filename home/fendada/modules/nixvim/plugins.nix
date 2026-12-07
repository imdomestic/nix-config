{
  lib,
  pkgs,
  ...
}: let
  raw = lib.nixvim.mkRaw;
  luaMap = mode: key: action: {
    inherit mode key;
    action = raw action;
  };
in {
  extraPackages = with pkgs; [git ripgrep fd lazygit htop zellij];

  plugins = {
    mini = {
      enable = true;
      modules = {
        pairs = {};
        statusline = {};
        tabline = {
          show_icons = false;
          tabpage_section = "right";
        };
      };
    };

    snacks = {
      enable = true;
      settings = {
        dashboard = {
          enabled = true;
          # The default "startup" section unconditionally requires lazy.nvim's
          # `lazy.stats`, which a nixvim setup does not ship. Without lazy.nvim
          # the dashboard errors during UIEnter and Neovim falls back to its
          # intro page, so drop that section and keep banner + key list (which
          # is what the Windows config, where lazy.nvim exists, effectively shows).
          sections = [
            {section = "header";}
            {
              section = "keys";
              gap = 1;
              padding = 1;
            }
          ];
        };
        image.enabled = true;
        picker = {
          enabled = true;
          ui_select = true;
          sources.explorer.layout.layout.width = 30;
        };
        input.enabled = true;
        lazygit.enabled = true;
        indent.enabled = true;
        terminal = {
          enabled = true;
          win = {
            height = 10;
            position = "bottom";
            style = "minimal";
          };
        };
        explorer = {
          enabled = true;
          replace_netrw = true;
        };
        words.enabled = true;
      };
    };

    blink-cmp = {
      enable = true;
      settings = {
        keymap = {
          preset = "none";
          "<C-Space>" = ["show" "show_documentation" "hide_documentation"];
          "<Up>" = ["select_prev" "fallback"];
          "<Down>" = ["select_next" "fallback"];
          "<C-N>" = ["select_next" "show"];
          "<C-P>" = ["select_prev" "show"];
          "<C-J>" = ["select_next" "fallback"];
          "<C-K>" = ["select_prev" "fallback"];
          "<C-U>" = ["scroll_documentation_up" "fallback"];
          "<C-D>" = ["scroll_documentation_down" "fallback"];
          "<C-e>" = ["hide" "fallback"];
          "<CR>" = ["accept" "fallback"];
          "<Tab>" = [
            "select_next"
            "snippet_forward"
            (raw ''
              function(cmp)
                local line, col = unpack(vim.api.nvim_win_get_cursor(0))
                local before = vim.api.nvim_buf_get_lines(0, line - 1, line, true)[1]:sub(col, col)
                if (col ~= 0 and not before:match("%s")) or vim.api.nvim_get_mode().mode == "c" then
                  return cmp.show()
                end
              end
            '')
            "fallback"
          ];
          "<S-Tab>" = [
            "select_prev"
            "snippet_backward"
            (raw ''function(cmp) if vim.api.nvim_get_mode().mode == "c" then return cmp.show() end end'')
            "fallback"
          ];
        };
        completion = {
          list.selection = {
            preselect = false;
            auto_insert = true;
          };
          menu = {
            auto_show = raw ''function(ctx) return ctx.mode ~= "cmdline" end'';
            border = "rounded";
            winhighlight = "Normal:NormalFloat,FloatBorder:FloatBorder,CursorLine:PmenuSel,Search:None";
            draw.treesitter = ["lsp"];
          };
          accept.auto_brackets.enabled = true;
          documentation = {
            auto_show = true;
            auto_show_delay_ms = 0;
            window = {
              border = "rounded";
              winhighlight = "Normal:NormalFloat,FloatBorder:FloatBorder,CursorLine:PmenuSel,Search:None";
            };
          };
        };
        signature.window = {
          border = "rounded";
          winhighlight = "Normal:NormalFloat,FloatBorder:FloatBorder";
        };
        appearance.nerd_font_variant = "mono";
        sources.default = ["lsp" "path" "snippets" "buffer"];
        fuzzy.implementation = "prefer_rust_with_warning";
      };
    };

    sidekick = {
      enable = true;
      settings = {
        # Upstream has no Copilot provider; keep CLI integration without NES.
        nes.enabled = false;
        cli.mux = {
          backend = "zellij";
          enabled = true;
        };
      };
    };

    gitsigns = {
      enable = true;
      settings = {
        current_line_blame = true;
        signs = {
          add.text = "";
          change.text = "";
          delete.text = "";
          topdelete.text = "";
          changedelete.text = "";
          untracked.text = "★";
        };
      };
    };
  };

  keymaps = [
    (luaMap ["n" "t"] "<leader>tf" ''      function() require('snacks').terminal.toggle(vim.o.shell, {
            id = 'float-term', win = { position = 'float', width = 0.7, height = 0.6, border = 'rounded' }
          }) end'')
    (luaMap "n" "<leader>f<space>" "function() require('snacks').picker.smart() end")
    (luaMap "n" "<leader>ff" "function() require('snacks').picker.files() end")
    (luaMap "n" "<leader>fw" "function() require('snacks').picker.grep() end")
    (luaMap "n" "<leader>g" "function() require('snacks').lazygit() end")
    (luaMap "n" "<leader>e" "function() require('snacks').explorer() end")
    (luaMap ["n" "t"] "<C-\\>" "function() require('snacks').terminal.toggle() end")
    (luaMap "n" "<leader>ft" "function() require('snacks').terminal('htop') end")
    ((luaMap "n" "<Tab>" ''function() if not require('sidekick').nes_jump_or_apply() then return '<Tab>' end end'') // {options.expr = true;})
    (luaMap ["n" "v"] "<leader>aa" "function() require('sidekick.cli').toggle() end")
    (luaMap "n" "<leader>as" "function() require('sidekick.cli').select() end")
    (luaMap "v" "<leader>as" "function() require('sidekick.cli').send({ selection = true }) end")
    (luaMap ["n" "v"] "<leader>ap" "function() require('sidekick.cli').prompt() end")
    (luaMap ["n" "x" "i" "t"] "<C-.>" "function() require('sidekick.cli').focus() end")
    (luaMap ["n" "v"] "<leader>ac" "function() require('sidekick.cli').toggle({ name = 'claude', focus = true }) end")
    (luaMap "n" "]c" ''      function()
            if vim.wo.diff then vim.cmd.normal({ ']c', bang = true })
            else require('gitsigns').nav_hunk('next') end
          end'')
    (luaMap "n" "[c" ''      function()
            if vim.wo.diff then vim.cmd.normal({ '[c', bang = true })
            else require('gitsigns').nav_hunk('prev') end
          end'')
    (luaMap "v" "<leader>hs" "function() require('gitsigns').stage_hunk({ vim.fn.line('.'), vim.fn.line('v') }) end")
    (luaMap "v" "<leader>hr" "function() require('gitsigns').reset_hunk({ vim.fn.line('.'), vim.fn.line('v') }) end")
    (luaMap "n" "<leader>hs" "function() require('gitsigns').stage_hunk() end")
    (luaMap "n" "<leader>hr" "function() require('gitsigns').reset_hunk() end")
    (luaMap "n" "<leader>hS" "function() require('gitsigns').stage_buffer() end")
    (luaMap "n" "<leader>hu" "function() require('gitsigns').undo_stage_hunk() end")
    (luaMap "n" "<leader>hR" "function() require('gitsigns').reset_buffer() end")
    (luaMap "n" "<leader>hp" "function() require('gitsigns').preview_hunk() end")
    (luaMap "n" "<leader>hb" "function() require('gitsigns').blame_line() end")
    (luaMap "n" "<leader>hd" "function() require('gitsigns').diffthis() end")
    (luaMap "n" "<leader>hD" "function() require('gitsigns').diffthis('@') end")
    (luaMap "n" "<leader>tb" "function() require('gitsigns').toggle_current_line_blame() end")
    (luaMap "n" "<leader>tD" "function() require('gitsigns').preview_hunk_inline() end")
  ];
}
