{lib, ...}: let
  raw = lib.nixvim.mkRaw;
in {
  plugins.lspconfig.enable = true;

  lsp = {
    servers = {
      "*".config.capabilities = raw "require('blink.cmp').get_lsp_capabilities()";
      lua_ls = {
        enable = true;
        config.settings.Lua.completion.callSnippet = "Replace";
      };
      clangd = {
        enable = true;
        # Supplied by the Linux home profile; on macOS use Apple's /usr/bin/clangd.
        package = null;
      };
      rust_analyzer = {
        enable = true;
        package = null;
      };
      hls = {
        enable = true;
        package = null;
      };
      pyright = {
        enable = true;
        package = null;
      };
    };

    keymaps = map (mapping: {mode = "n";} // mapping) [
      {
        key = "rn";
        lspBufAction = "rename";
      }
      {
        key = "gra";
        lspBufAction = "code_action";
        mode = ["n" "x"];
      }
      {
        key = "gd";
        lspBufAction = "definition";
      }
      {
        key = "gD";
        lspBufAction = "declaration";
      }
    ];
  };

  autoGroups = {
    windows-nvim-lsp-highlight.clear = false;
    windows-nvim-lsp-detach.clear = true;
  };

  autoCmd = [
    {
      event = "LspAttach";
      group = "windows-nvim-lsp-highlight";
      callback = raw ''
        function(event)
          local client = vim.lsp.get_client_by_id(event.data.client_id)
          if not client then return end
          if client:supports_method(vim.lsp.protocol.Methods.textDocument_documentHighlight, event.buf) then
            vim.api.nvim_create_autocmd({ "CursorHold", "CursorHoldI" }, {
              buffer = event.buf,
              group = "windows-nvim-lsp-highlight",
              callback = vim.lsp.buf.document_highlight,
            })
            vim.api.nvim_create_autocmd({ "CursorMoved", "CursorMovedI" }, {
              buffer = event.buf,
              group = "windows-nvim-lsp-highlight",
              callback = vim.lsp.buf.clear_references,
            })
            vim.api.nvim_create_autocmd("LspDetach", {
              group = "windows-nvim-lsp-detach",
              callback = function(detach_event)
                vim.lsp.buf.clear_references()
                vim.api.nvim_clear_autocmds({ group = "windows-nvim-lsp-highlight", buffer = detach_event.buf })
              end,
            })
          end
          if client:supports_method(vim.lsp.protocol.Methods.textDocument_inlayHint, event.buf) then
            vim.keymap.set("n", "<leader>th", function()
              vim.lsp.inlay_hint.enable(not vim.lsp.inlay_hint.is_enabled({ bufnr = event.buf }))
            end, { buffer = event.buf, desc = "LSP: [T]oggle inlay [H]ints" })
          end
        end
      '';
    }
  ];

  plugins.conform-nvim = {
    enable = true;
    settings = {
      formatters_by_ft = {
        lua = ["stylua"];
        cpp = ["clangd"];
        haskell = ["fourmolu"];
        python = ["ruff_format"];
        rust = ["rustfmt"];
      };
      format_on_save = {
        timeout_ms = 500;
        lsp_format = "fallback";
      };
    };
  };
}
