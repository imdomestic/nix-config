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
  extraPackages = with pkgs; [
    git
    ripgrep
    fd
    lazygit
    htop
    zellij
    stylua
  ];

  plugins = {
    mini = {
      enable = true;
      modules = {
        ai.n_lines = 500;
        icons = {};
        pairs = {};
        statusline.use_icons = true;
        surround = {};
      };
    };

    snacks = {
      enable = true;
      settings = {
        dashboard = {
          enabled = true;
          # Snacks' default startup section requires lazy.nvim, absent from nixvim.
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
            border = "rounded";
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
        keymap.preset = "enter";
        appearance.nerd_font_variant = "mono";
        completion.documentation = {
          auto_show = false;
          auto_show_delay_ms = 500;
        };
        sources = {
          default = ["lsp" "path" "snippets" "lazydev"];
          providers.lazydev = {
            module = "lazydev.integrations.blink";
            score_offset = 100;
          };
        };
        snippets.preset = "luasnip";
        fuzzy.implementation = "lua";
        signature.enabled = true;
      };
    };

    luasnip.enable = true;

    lazydev = {
      enable = true;
      settings.library = [
        {
          path = "\${3rd}/luv/library";
          words = ["vim%.uv"];
        }
      ];
    };

    render-markdown = {
      enable = true;
      settings = {
        enabled = true;
        exclude.buftypes = ["terminal"];
        heading = {
          enabled = true;
          sign = true;
          position = "overlay";
          icons = ["󰲡 " "󰲣 " "󰲥 " "󰲧 " "󰲩 " "󰲫 "];
          backgrounds = [
            "RenderMarkdownH1Bg"
            "RenderMarkdownH2Bg"
            "RenderMarkdownH3Bg"
            "RenderMarkdownH4Bg"
            "RenderMarkdownH5Bg"
            "RenderMarkdownH6Bg"
          ];
        };
        code = {
          enabled = true;
          sign = false;
          style = "full";
          position = "left";
          width = "block";
          left_pad = 2;
          right_pad = 2;
        };
        table = {
          enabled = true;
          style = "full";
          cell = "padded";
        };
        checkbox = {
          enabled = true;
          unchecked.icon = "󰄱 ";
          checked.icon = "󰄵 ";
          custom.todo = {
            raw = "[-]";
            rendered = "󰥔 ";
            highlight = "RenderMarkdownTodo";
          };
        };
        link = {
          enabled = true;
          image = "󰥶 ";
          email = "󰂓 ";
        };
      };
    };

    todo-comments = {
      enable = true;
      settings.signs = false;
    };

    which-key = {
      enable = true;
      settings = {
        delay = 0;
        icons = {
          mappings = true;
          keys = {};
        };
        spec = [
          {
            __unkeyed = "<leader>s";
            group = "[S]earch";
          }
          {
            __unkeyed = "<leader>t";
            group = "[T]oggle";
          }
          {
            __unkeyed = "<leader>h";
            group = "Git [H]unk";
            mode = ["n" "v"];
          }
        ];
      };
    };

    sidekick = {
      enable = true;
      settings = {
        # Windows' config leaves NES at the plugin default; nixvim requires a Copilot provider.
        nes.enabled = false;
        cli.mux = {
          backend = "zellij";
          enabled = false;
        };
      };
    };

    gitsigns = {
      enable = true;
      settings.signs = {
        add.text = "+";
        change.text = "~";
        delete.text = "_";
        topdelete.text = "‾";
        changedelete.text = "~";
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
    (luaMap ["n" "t" "i" "x"] "<C-.>" "function() require('sidekick.cli').toggle() end")
    (luaMap "n" "<leader>aa" "function() require('sidekick.cli').toggle() end")
    (luaMap "n" "<leader>as" "function() require('sidekick.cli').select() end")
    (luaMap "n" "<leader>ad" "function() require('sidekick.cli').close() end")
    (luaMap ["n" "x"] "<leader>at" "function() require('sidekick.cli').send({ msg = '{this}' }) end")
    (luaMap "n" "<leader>af" "function() require('sidekick.cli').send({ msg = '{file}' }) end")
    (luaMap "x" "<leader>av" "function() require('sidekick.cli').send({ msg = '{selection}' }) end")
    (luaMap ["n" "x"] "<leader>ap" "function() require('sidekick.cli').prompt() end")
    (luaMap "n" "<leader>ac" "function() require('sidekick.cli').toggle({ name = 'claude', focus = true }) end")
  ];
}
