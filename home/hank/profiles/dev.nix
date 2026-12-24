{pkgs, ...}: {
  # hank 的 dev profile:共享工具链与开发期工具(Neovim 本体统一由 hank/default.nix 提供)。
  # 账户到 dev 档时由 flake/builders/homes.nix 加载(见 ../user.nix)。
  imports = [
    ../modules/dev-tools.nix
    ../modules/claude-code
    ../modules/antigravity-cli
    # kubectl/k9s 在 modules/dev-tools.nix 里,kubeconfig 跟着走,不往路由器上解密集群 token。
    ../modules/kube
    ../modules/lazygit
    ../modules/pgcli.nix
    ../modules/codex
    ../modules/pi
    ../modules/fx
  ];

  home.sessionVariables = {
    LAKE_ARTIFACT_CACHE = "1";
    LAKE_RESTORE_ARTIFACTS = "0";
  };

  # postgres_lsp / jdtls 的可执行文件。只有 hank 在用,不放共享的
  # modules/dev-tools.nix(那份 linwhite 也有一份),免得她也背上这些包。
  home.packages = [pkgs.postgres-language-server pkgs.jdt-language-server];
}
