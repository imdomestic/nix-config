{
  inputs,
  pkgs,
  config,
  ...
}: {
  imports = [inputs.nixvim.homeModules.nixvim];

  programs.nixvim = {
    imports = [
      ./editing.nix
      ./plugins.nix
      ./languages.nix
    ];

    enable = true;
    enableMan = false;
    defaultEditor = true;
    nixpkgs.pkgs = pkgs;
    withRuby = false;
    withPython3 = false;
    withNodeJs = false;

    globals = {
      mapleader = " ";
      maplocalleader = "\\";
    };

    opts = {
      number = true;
      mouse = "a";
      showmode = false;
      breakindent = true;
      undofile = true;
      ignorecase = true;
      smartcase = true;
      signcolumn = "yes:1";
      updatetime = 125;
      timeoutlen = 300;
      splitright = true;
      splitbelow = true;
      inccommand = "split";
      cursorline = true;
      scrolloff = 10;
      laststatus = 3;
      fillchars.eob = " ";
      cmdheight = 0;
    };

    colorschemes.kanagawa = {
      enable = true;
      settings = {
        compile = false;
        undercurl = true;
        commentStyle.italic = true;
        keywordStyle.italic = true;
        statementStyle.bold = true;
        transparent = false;
        dimInactive = false;
        terminalColors = true;
        theme = "wave";
        background = {
          dark = "wave";
          light = "lotus";
        };
      };
    };

    plugins.treesitter = {
      enable = true;
      highlight.enable = true;
      indent.enable = true;
      grammarPackages = with config.programs.nixvim.plugins.treesitter.package.builtGrammars; [
        bash
        c
        cmake
        cpp
        css
        go
        haskell
        html
        javascript
        json
        lua
        markdown
        markdown_inline
        nix
        python
        rust
        toml
        tsx
        typescript
        vim
        vimdoc
        vue
        yaml
      ];
    };
  };
}
