{lib, ...}: let
  raw = lib.nixvim.mkRaw;
  map = mode: key: action: {inherit mode key action;};
in {
  keymaps = [
    (map "n" "<Esc>" "<Cmd>nohlsearch<CR>")
    (map "i" "jk" "<Esc>")
    (map "n" ";" ":")
    (map "n" "<leader>q" (raw "vim.diagnostic.setloclist"))
    (map "t" "<Esc><Esc>" "<C-\\><C-n>")
    (map "n" "<C-h>" "<C-w><C-h>")
    (map "n" "<C-l>" "<C-w><C-l>")
    (map "n" "<C-j>" "<C-w><C-j>")
    (map "n" "<C-k>" "<C-w><C-k>")
  ];

  autoGroups = {
    highlight-yank.clear = true;
    windows-nvim-treesitter.clear = true;
    windows-nvim-indent.clear = true;
  };

  autoCmd = [
    {
      event = "TextYankPost";
      group = "highlight-yank";
      callback = raw "function() vim.hl.on_yank() end";
    }
    {
      event = "FileType";
      group = "windows-nvim-treesitter";
      callback = raw ''
        function(event)
          local ft = vim.bo[event.buf].filetype
          local lang = vim.treesitter.language.get_lang(ft)
          if lang then pcall(vim.treesitter.start, event.buf) end
        end
      '';
    }
    {
      event = "FileType";
      pattern = ["haskell" "lua"];
      group = "windows-nvim-indent";
      callback = raw ''
        function()
          vim.opt_local.expandtab = true
          vim.opt_local.shiftwidth = 2
          vim.opt_local.tabstop = 2
          vim.opt_local.softtabstop = 2
        end
      '';
    }
  ];

  diagnostic.settings = {
    severity_sort = true;
    float = {
      border = "rounded";
      source = "if_many";
    };
    underline.severity = raw "vim.diagnostic.severity.ERROR";
    signs = {
      text = ["󰅚 " "󰀪 " "󰋽 " "󰌶 "];
    };
    virtual_text = {
      source = "if_many";
      spacing = 2;
      format = raw ''
        function(diagnostic)
          return diagnostic.message
        end
      '';
    };
  };
}
