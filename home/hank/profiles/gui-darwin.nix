# 有 gui role 的 Mac 上加载。
{
  imports = [
    ../modules/gui/darwin.nix
    ../modules/aerospace.nix
    ../modules/rex
    # ../modules/safari-mru.nix # 暂时停用
    ../modules/spotlight.nix
  ];
}
