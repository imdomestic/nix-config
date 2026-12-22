{
  lib,
  pkgs,
  ...
}: {
  imports = [../modules/pi];

  # Shared by WSL and macOS; only the native C/C++ compiler/debugger differ.
  home.packages = with pkgs;
    [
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
      clang
      gcc
      gdb
    ];
}
