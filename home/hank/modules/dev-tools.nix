{
  pkgs,
  pkgs-unstable,
  inputs,
  lib,
  config,
  system,
  ...
}: {
  home.packages = with pkgs;
    [
      # Nix configuration and deployment
      just
      nix-output-monitor
      sops
      nil
      alejandra
      hydra-check

      # Network diagnostics and operations
      iperf3

      # neovim dependencies
      codesnap
      lua51Packages.lua
      lua51Packages.luarocks
      ruff
      # ty 还是 0.0.x beta,发版很密;stable 跟不上上游。
      pkgs-unstable.ty
      typst
      tinymist
      taplo
      yaml-language-server
      vtsls
      tailwindcss-language-server
      vscode-langservers-extracted
      typstyle
      # marksman
      markdownlint-cli
      prettierd
      pkgs-unstable.biome
      lua-language-server
      bash-language-server
      # sqlite
      # sqlite-interactive
      imagemagick
      ghostscript
      fd
      tectonic
      resvg
      # texliveTeTeX

      cachix

      wasmtime
      git-filter-repo
      duckdb
      tree-sitter
      usql
      gnumake
      gh
      elan
      rustup
      lazygit

      # utils
      hyperfine
      xh
      fselect
      rusty-man
      delta
      tokei
      mprocs

      pandoc
      # whisper-cpp pulls in llama-cpp 1.0.0, whose test-quant-type-selection
      # fails on aarch64-darwin in 26.11, so Hydra has no binary for it there.
      (
        if stdenv.hostPlatform.isDarwin
        then ffmpeg-full.override {withWhisper = false;}
        else ffmpeg-full
      )
      yq-go
      jq
      posting
      tldr
      jujutsu
      deploy-rs

      # networking
      mtr
      dnsutils
      ldns
      aria2
      socat
      nmap
      ipcalc
      tshark

      #misc
      cowsay
      gnused
      gnutar
      gawk
      gnupg

      # devops
      kubectl
      k9s
      kubernetes-helm

      # android
      android-tools

      # agents
      inputs.llm-agents.packages.${pkgs.stdenv.hostPlatform.system}.claude-code
      inputs.llm-agents.packages.${pkgs.stdenv.hostPlatform.system}.codex
      inputs.llm-agents.packages.${pkgs.stdenv.hostPlatform.system}.pi
      inputs.llm-agents.packages.${pkgs.stdenv.hostPlatform.system}.antigravity-cli
      # inputs.llm-agents.packages.${pkgs.stdenv.hostPlatform.system}.dsh
      # inputs.llm-agents.packages.${pkgs.stdenv.hostPlatform.system}.hermes-agent
      # inputs.llm-agents.packages.${pkgs.stdenv.hostPlatform.system}.hermes-desktop
    ]
    ++ lib.optionals (lib.hasInfix "linux" system) [
      iproute2
      nerdctl
      multipath-tools
      bubblewrap

      # C / 内核构建。原本在 taipan / gpd / encore / tank 四台的
      # environment.systemPackages 里各抄一份 —— 编译是人干的活,不是机器要的。
      # 只给 linux:elfutils / libelf 在 darwin 上是 unsupported,放外面会让
      # 两台 Mac 的 home 直接求值失败。
      gcc
      pkg-config
      flex
      bison
      elfutils
      libelf
    ]
    ++ lib.optionals (lib.hasInfix "darwin" system) [
      iproute2mac
    ];

  programs.direnv = {
    enable = true;
    enableZshIntegration = true;
    enableBashIntegration = true;
    nix-direnv.enable = true;
    enableNushellIntegration = true;
  };

  programs.nh = {
    enable = true;
    clean.enable = false;
    clean.extraArgs = "--keep-since 4d --keep 3";
    flake = "${config.home.homeDirectory}/.config/nix-config";
  };
}
