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
      maplocalleader = " ";
      have_nerd_font = true;
    };

    opts = {
      number = true;
      relativenumber = true;
      mouse = "a";
      showmode = false;
      clipboard = "unnamedplus";
      breakindent = true;
      undofile = true;
      ignorecase = true;
      smartcase = true;
      signcolumn = "yes";
      updatetime = 250;
      timeoutlen = 300;
      splitright = true;
      splitbelow = true;
      tabstop = 4;
      shiftwidth = 4;
      softtabstop = 4;
      list = true;
      inccommand = "split";
      cursorline = true;
      scrolloff = 10;
      confirm = true;
    };

    colorschemes.tokyonight = {
      enable = true;
      settings = {
        style = "moon";
        transparent = true;
        styles = {
          sidebars = "transparent";
          floats = "transparent";
        };
      };
    };

    plugins.treesitter = {
      enable = true;
      highlight.enable = true;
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

    extraConfigLuaPost = ''
      require("mini.statusline").section_location = function()
        return "%2l:%-2v"
      end
    '';
  };
}
