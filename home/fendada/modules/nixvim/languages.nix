{
  lib,
  pkgs,
  ...
}: let
  raw = lib.nixvim.mkRaw;
in {
  plugins.lspconfig.enable = true;
  lsp = {
    servers = {
      "*".config.capabilities = raw "require('blink.cmp').get_lsp_capabilities()";
      clangd = {
        enable = true;
        config = {
          cmd = ["clangd" "--background-index"];
          root_markers = [".clangd" "compile_commands.json"];
          filetypes = ["c" "cpp"];
          single_file_support = true;
          capabilities = {
            offsetEncoding = ["utf-8"];
            textDocument = {
              completion.editsNearCursor = true;
              semanticTokens.multilineTokenSupport = true;
            };
          };
        };
      };
      lua_ls = {
        enable = true;
        config = {
          root_markers = [".git"];
          settings.Lua = {
            runtime.version = "LuaJIT";
            workspace = {
              checkThirdParty = false;
              library = raw ''vim.api.nvim_get_runtime_file("", true)'';
            };
          };
        };
      };
      basedpyright = {
        enable = true;
        config = {
          root_markers = ["pyproject.toml" "requirements.txt"];
          settings.basedpyright.analysis = {
            autoSearchPaths = true;
            diagnosticMode = "openFilesOnly";
            useLibraryCodeForTypes = true;
          };
        };
      };
      rust_analyzer = {
        enable = true;
        config.root_markers = ["Cargo.toml"];
      };
    };

    keymaps = map (mapping: {mode = "n";} // mapping) [
      {
        key = "<leader>ld";
        action = raw "vim.diagnostic.open_float";
      }
      {
        key = "<leader>lr";
        lspBufAction = "rename";
      }
      {
        key = "<leader>la";
        lspBufAction = "code_action";
      }
      {
        key = "gd";
        lspBufAction = "definition";
      }
      {
        key = "gr";
        lspBufAction = "references";
      }
      {
        key = "gD";
        lspBufAction = "declaration";
      }
      {
        key = "gi";
        lspBufAction = "implementation";
      }
      {
        key = "gh";
        lspBufAction = "typehierarchy";
      }
      {
        key = "K";
        action = raw "function() vim.lsp.buf.hover({ border = 'rounded' }) end";
      }
      {
        key = "<leader>lH";
        action = raw ''          function()
                    local bufnr = vim.api.nvim_get_current_buf()
                    vim.lsp.inlay_hint.enable(not vim.lsp.inlay_hint.is_enabled({ bufnr = bufnr }), { bufnr = bufnr })
                  end'';
      }
    ];
  };

  plugins.conform-nvim = {
    enable = true;
    autoInstall.enable = true;
    settings = {
      formatters_by_ft =
        {
          typst = ["typstyle"];
          # clangd is an LSP server, not a standalone Conform formatter.
          cpp = ["clang_format"];
          json = ["biome"];
          html = ["biome"];
          css = ["biome"];
          markdown = ["biome"];
          lua = ["stylua"];
          haskell = ["ormolu"];
          python = ["ruff"];
          nix = ["alejandra"];
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {swift = ["swiftformat"];};
      format_on_save = {
        timeout_ms = 500;
        lsp_format = "fallback";
      };
    };
  };

  plugins.lint = {
    enable = true;
    autoInstall.enable = true;
    autoCmd = {
      event = ["BufEnter" "BufWritePost" "InsertLeave"];
      group = "lint";
    };
    lintersByFt =
      {
        python = ["ruff"];
        haskell = ["hlint"];
      }
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {swift = ["swiftlint"];};
  };
  autoGroups.lint.clear = true;
}
