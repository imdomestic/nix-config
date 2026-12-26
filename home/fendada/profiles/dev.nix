{
  inputs,
  lib,
  pkgs,
  ...
}: {
  imports = [../modules/pi];

  # Shared by WSL and macOS; only the native C/C++ compiler/debugger differ.
  # Claude Code 本体也在下面:登录靠各主机 .nix 里的 sops token(encore 已有),不给它配 settings。
  home.packages = with pkgs;
    [
      inputs.llm-agents.packages.${pkgs.stdenv.hostPlatform.system}.claude-code

      # C/C++ build tools
      cmake
      ninja
      pkg-config
      gnumake
      ccache

      # Rust
      rustc
      cargo
      rustfmt
      clippy
      rust-analyzer

      # Haskell
      ghc
      cabal-install
      haskell-language-server
      haskellPackages.hlint
      haskellPackages.fourmolu

      # Python
      python3
      uv
      ruff
      pyright
    ]
    ++ lib.optionals pkgs.stdenv.hostPlatform.isLinux [
      # 不装 clang:它和 gcc 的 wrapper 都提供 bin/cc,buildEnv 会冲突;clangd 由 default.nix 的 clang-tools 提供。
      gcc
      gdb
    ];
}
