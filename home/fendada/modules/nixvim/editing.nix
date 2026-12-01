{lib, ...}: let
  raw = lib.nixvim.mkRaw;
  map = mode: key: action: {inherit mode key action;};
  luaMap = mode: key: action: map mode key (raw action);
in {
  keymaps = [
    (map "n" "<Esc>" "<Cmd>nohlsearch<CR>")
    (map "n" "[b" "<Cmd>bprev<CR>")
    (map "n" "]b" "<Cmd>bnext<CR>")
    ((map "n" "<leader>/" "gcc") // {options.remap = true;})
    ((map "v" "<leader>/" "gc") // {options.remap = true;})
    (map "n" "<leader>q" "<Cmd>q<CR>")
    (map "n" "<leader>Q" "<Cmd>qa!<CR>")
    (map "i" "jk" "<Esc>")
    (map "v" "J" "5j")
    (map "n" "<leader>w" "<Cmd>w<CR>")
    (map ["n" "x"] "j" "gj")
    (map ["n" "x"] "k" "gk")
    (map "n" ";" ":")
    (map "t" "<Esc><Esc>" "<C-\\><C-n>")
    (map "n" "<C-h>" "<C-w><C-h>")
    (map "n" "<C-j>" "<C-w><C-j>")
    (map "n" "<C-k>" "<C-w><C-k>")
    (map "n" "<C-l>" "<C-w><C-l>")
    (luaMap "n" "<leader>ui" ''
      function()
        local ok, input = pcall(vim.fn.input, "Set indent value (>0 expandtab, <=0 noexpandtab): ")
        local indent = ok and tonumber(input)
        if not indent or indent == 0 then return end
        vim.bo.expandtab = indent > 0
        indent = math.abs(indent)
        vim.bo.tabstop = indent
        vim.bo.softtabstop = indent
        vim.bo.shiftwidth = indent
      end
    '')
  ];

  autoGroups = {
    highlight-yank.clear = true;
    fendada-indent.clear = true;
    terminal-cursor.clear = true;
  };
  autoCmd = [
    {
      event = "TextYankPost";
      group = "highlight-yank";
      callback = raw "function() vim.highlight.on_yank() end";
    }
    {
      event = "FileType";
      pattern = ["cmake" "cpp" "lua" "moonbit"];
      group = "fendada-indent";
      callback = raw ''
        function()
          vim.bo.expandtab = true
          vim.bo.tabstop = 2
          vim.bo.softtabstop = 2
          vim.bo.shiftwidth = 2
        end
      '';
    }
    {
      event = "FileType";
      pattern = ["go" "haskell" "rust"];
      group = "fendada-indent";
      callback = raw ''
        function()
          vim.bo.expandtab = true
          vim.bo.tabstop = 4
          vim.bo.softtabstop = 4
          vim.bo.shiftwidth = 4
        end
      '';
    }
    {
      event = "VimLeave";
      pattern = "*";
      group = "terminal-cursor";
      callback = raw ''
        function()
          vim.o.guicursor = ""
          vim.fn.chansend(vim.v.stderr, "\x1b[ q]")
        end
      '';
    }
  ];

  diagnostic.settings = {
    virtual_lines = false;
    virtual_text = true;
    severity_sort = true;
    float = {
      border = "rounded";
      source = "if_many";
    };
    underline.severity = raw "vim.diagnostic.severity.ERROR";
    signs = {
      text = ["" "" "" ""];
      numhl = ["DiagnosticError" "DiagnosticWarn" "DiagnosticInfo" "DiagnosticHint"];
    };
  };
}
