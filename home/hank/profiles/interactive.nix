# interactive 档以上加载。
{pkgs, ...}: {
  home.packages = with pkgs; [
    bat
    # darwin 上的 fastfetch 把 rpath 指向 apple-sdk,一个人占约 480 MiB;
    # macchina 只要 ~2 MiB。fastfetch.minimal 也带着那条 rpath,不顶用。
    (
      if stdenv.hostPlatform.isDarwin
      then macchina
      else fastfetch
    )
    eza
    duf
    btop
  ];

  # 默认参数在 ../modules/fzf.nix;Zsh 侧集成统一由 github:HCHogan/zsh 接管。
  programs.fzf = {
    enable = true;
    enableZshIntegration = false;
  };

  programs.zoxide = {
    enable = true;
    enableZshIntegration = false;
  };

  programs.atuin = {
    enable = true;
    enableBashIntegration = false;
    enableZshIntegration = false;
    forceOverwriteSettings = true;
    settings = {
      auto_sync = false;
      style = "compact";
      inline_height = 20;
    };
  };

  programs.television = {
    enable = true;
    enableZshIntegration = false;
  };
}
